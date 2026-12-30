//! Per-incident intelligence: enrichment, ATT&CK mapping, explainable risk, related events.

use std::net::IpAddr;

use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::app::AppState;
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::error::AppError;
use crate::events::{EventOut, db_err};
use crate::incidents::{fetch, lock_open, log, timeline};
use crate::intel::{self, IntelResult, is_public};
use crate::users::model::Role;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/incidents/{id}/enrich", post(enrich))
        .route("/api/incidents/{id}/analysis", get(analysis))
}

/// Most IPs enriched per request, to keep provider quotas predictable.
const MAX_IPS: usize = 20;

async fn linked(st: &AppState, id: Uuid) -> Result<Vec<EventOut>, AppError> {
    sqlx::query_as::<_, EventOut>(
        "SELECT e.id, e.source, e.source_event_id, e.occurred_at, e.received_at, e.severity, e.category,
                e.title, e.host, host(e.src_ip) AS src_ip, host(e.dst_ip) AS dst_ip, e.username, e.raw
         FROM incident_events ie JOIN events e ON e.id = ie.event_id
         WHERE ie.incident_id = $1 ORDER BY e.occurred_at, e.id",
    )
    .bind(id)
    .fetch_all(&st.db)
    .await
    .map_err(db_err)
}

/// Distinct IPs of the linked events, split into public (sendable) and the rest.
fn ips_of(events: &[EventOut]) -> (Vec<IpAddr>, Vec<IpAddr>) {
    let mut all: Vec<IpAddr> = events
        .iter()
        .flat_map(|e| [&e.src_ip, &e.dst_ip])
        .filter_map(|ip| ip.as_deref()?.parse().ok())
        .collect();
    all.sort();
    all.dedup();
    all.into_iter().partition(|ip| is_public(*ip))
}

pub(crate) async fn enrich(
    State(st): State<AppState>,
    ClientIp(client): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    {
        let mut tx = st.db.begin().await.map_err(db_err)?;
        lock_open(&mut tx, id).await?; // 404 / 409 before any provider is called
    }
    let (public, skipped) = ips_of(&linked(&st, id).await?);
    let mut out = Vec::new();
    for ip in public.iter().take(MAX_IPS) {
        out.push(json!({ "ip": ip.to_string(), "results": intel::lookup_ip(&st, *ip).await? }));
    }
    let ips: Vec<String> = public.iter().take(MAX_IPS).map(IpAddr::to_string).collect();
    let skipped: Vec<String> = skipped.iter().map(IpAddr::to_string).collect();
    let mut tx = st.db.begin().await.map_err(db_err)?;
    lock_open(&mut tx, id).await?;
    let data = json!({ "ips": ips, "skipped_non_public": skipped });
    let body = format!("{} IP address(es) enriched", ips.len());
    timeline(&mut tx, id, &caller, "enriched", &body, data.clone()).await?;
    log(&mut tx, &caller, client, "incident_enriched", id, data).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(
        json!({ "enriched": out, "skipped_non_public": skipped }),
    ))
}

#[derive(Serialize)]
struct Factor {
    factor: &'static str,
    points: i64,
    reason: String,
    available: bool,
}

fn factor(factor: &'static str, points: i64, reason: String) -> Factor {
    Factor {
        factor,
        points,
        reason,
        available: true,
    }
}

#[derive(Serialize)]
struct Technique {
    id: String,
    name: String,
    events: usize,
}

/// ATT&CK ids look like T1110 or T1110.001; anything else is not turned into a link.
fn valid_technique(id: &str) -> bool {
    let b = id.as_bytes();
    let base = b.len() >= 5 && b[0] == b'T' && b[1..5].iter().all(u8::is_ascii_digit);
    base && (b.len() == 5
        || (b.len() == 9 && b[5] == b'.' && b[6..].iter().all(u8::is_ascii_digit)))
}

/// Reads Wazuh-style `rule.mitre` (ids and technique names aligned; tactics listed separately).
fn attack_of(events: &[EventOut]) -> (Vec<Technique>, Vec<String>) {
    let mut techniques: Vec<Technique> = Vec::new();
    let mut tactics: Vec<String> = Vec::new();
    let strs = |v: &Value| -> Vec<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    for e in events {
        let m = &e.raw["rule"]["mitre"];
        let names = strs(&m["technique"]);
        let mut seen_here = Vec::new();
        for (i, id) in strs(&m["id"]).into_iter().enumerate() {
            if !valid_technique(&id) || seen_here.contains(&id) {
                continue;
            }
            match techniques.iter_mut().find(|t| t.id == id) {
                Some(t) => t.events += 1,
                None => techniques.push(Technique {
                    name: names.get(i).cloned().unwrap_or_default(),
                    id: id.clone(),
                    events: 1,
                }),
            }
            seen_here.push(id);
        }
        for t in strs(&m["tactic"]) {
            if !tactics.contains(&t) {
                tactics.push(t);
            }
        }
    }
    (techniques, tactics)
}

fn risk(
    severity: &str,
    confidence: Option<i16>,
    indicators: &[(String, Vec<IntelResult>)],
    techniques: usize,
    linked: usize,
) -> Value {
    let mut f = Vec::new();
    let base = match severity {
        "critical" => 70,
        "high" => 50,
        "medium" => 30,
        _ => 10,
    };
    f.push(factor("severity", base, format!("Severity is {severity}")));
    f.push(match confidence {
        Some(c) => factor(
            "confidence",
            (i64::from(c) - 50) / 5,
            format!("Analyst confidence is {c}/100"),
        ),
        None => Factor {
            factor: "confidence",
            points: 0,
            reason: "No analyst confidence set".into(),
            available: false,
        },
    });
    let worst = |v: &str| {
        indicators
            .iter()
            .flat_map(|(ip, rs)| rs.iter().map(move |r| (ip, r)))
            .find(|(_, r)| r.status == "ok" && r.verdict.as_deref() == Some(v))
    };
    f.push(if let Some((ip, r)) = worst("malicious") {
        factor(
            "threat_intel",
            20,
            format!("{} rates {ip} malicious", r.provider),
        )
    } else if let Some((ip, r)) = worst("suspicious") {
        factor(
            "threat_intel",
            10,
            format!("{} rates {ip} suspicious", r.provider),
        )
    } else {
        let any = indicators
            .iter()
            .any(|(_, rs)| rs.iter().any(|r| r.status == "ok"));
        let reason = if any {
            "No provider flags the incident's IPs"
        } else {
            "No threat-intel results yet"
        };
        Factor {
            factor: "threat_intel",
            points: 0,
            reason: reason.into(),
            available: any,
        }
    });
    f.push(factor(
        "attack",
        (5 * techniques as i64).min(10),
        format!("{techniques} ATT&CK technique(s) mapped"),
    ));
    f.push(factor(
        "linked_events",
        (2 * linked.saturating_sub(1) as i64).min(10),
        format!("{linked} linked event(s)"),
    ));
    f.push(Factor {
        factor: "asset_criticality",
        points: 0,
        reason: "No asset inventory yet".into(),
        available: false,
    });
    let score = f.iter().map(|x| x.points).sum::<i64>().clamp(0, 100);
    let level = match score {
        80.. => "critical",
        60.. => "high",
        35.. => "medium",
        _ => "low",
    };
    json!({ "score": score, "level": level, "factors": f })
}

#[derive(sqlx::FromRow)]
struct RelatedRow {
    #[sqlx(flatten)]
    event: EventOut,
    same_ip: bool,
    same_host: bool,
    same_user: bool,
}

/// Unlinked events within 24 h of the incident's events that share an IP, host or user.
/// shortcut: three fixed signals, a 24 h window and a scan of all events; add an index-backed
/// time filter and configurable signals once real alert volume shows cost or noise.
async fn related(st: &AppState, id: Uuid) -> Result<Vec<Value>, AppError> {
    let rows = sqlx::query_as::<_, RelatedRow>(
        "WITH l AS (SELECT e.* FROM incident_events ie JOIN events e ON e.id = ie.event_id
                    WHERE ie.incident_id = $1)
         SELECT e.id, e.source, e.source_event_id, e.occurred_at, e.received_at, e.severity, e.category,
                e.title, e.host, host(e.src_ip) AS src_ip, host(e.dst_ip) AS dst_ip, e.username, e.raw,
                n.same_ip, n.same_host, n.same_user
         FROM events e
         -- Compare only with linked events within 24 h of this one, so a long-running incident
         -- does not pull in everything that happened between its first and last event.
         CROSS JOIN LATERAL (
             SELECT COALESCE(bool_or(l.src_ip = e.src_ip), false) AS same_ip,
                    COALESCE(bool_or(l.host = e.host), false) AS same_host,
                    COALESCE(bool_or(l.username = e.username), false) AS same_user
             FROM l WHERE abs(extract(epoch FROM l.occurred_at - e.occurred_at)) <= 86400
         ) n
         WHERE e.id NOT IN (SELECT id FROM l)
           AND (n.same_ip OR n.same_host OR n.same_user)
         ORDER BY e.occurred_at DESC LIMIT 50",
    )
    .bind(id)
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let e = &r.event;
            let mut reasons = Vec::new();
            if r.same_ip {
                reasons.push(format!(
                    "same source IP {}",
                    e.src_ip.as_deref().unwrap_or("")
                ));
            }
            if r.same_host {
                reasons.push(format!("same host {}", e.host.as_deref().unwrap_or("")));
            }
            if r.same_user {
                reasons.push(format!("same user {}", e.username.as_deref().unwrap_or("")));
            }
            json!({ "event": r.event, "reasons": reasons })
        })
        .collect())
}

async fn analysis(
    State(st): State<AppState>,
    _caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    let inc = {
        let mut c = st.db.acquire().await.map_err(db_err)?;
        fetch(&mut c, id).await?
    };
    let events = linked(&st, id).await?;
    let (public, _) = ips_of(&events);
    let ips: Vec<String> = public.iter().map(IpAddr::to_string).collect();
    let indicators = intel::latest(&st.db, &ips).await?;
    let (techniques, tactics) = attack_of(&events);
    let risk = risk(
        &inc.severity,
        inc.confidence,
        &indicators,
        techniques.len(),
        events.len(),
    );
    let indicators: Vec<Value> = indicators
        .into_iter()
        .map(|(ip, results)| json!({ "ip": ip, "results": results }))
        .collect();
    Ok(Json(json!({
        "risk": risk,
        "attack": { "techniques": techniques, "tactics": tactics },
        "indicators": indicators,
        "related": related(&st, id).await?,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn technique_ids() {
        for ok in ["T1110", "T1110.001"] {
            assert!(valid_technique(ok));
        }
        for bad in ["T111", "T1110.01", "X1110", "T1110/../x", "javascript:"] {
            assert!(!valid_technique(bad), "{bad}");
        }
    }

    #[test]
    fn risk_without_inputs_is_low_and_says_why() {
        let r = risk("low", None, &[], 0, 0);
        assert_eq!(
            (r["score"].as_i64(), r["level"].as_str()),
            (Some(10), Some("low"))
        );
        assert_eq!(
            r["factors"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|f| f["available"] == false)
                .count(),
            3
        );
        let r = risk("critical", Some(100), &[], 4, 20);
        assert_eq!(r["score"].as_i64(), Some(100)); // 70 + 10 + 0 + 10 + 10 = 100, clamped
    }
}
