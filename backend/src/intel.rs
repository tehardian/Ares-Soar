//! IP enrichment from VirusTotal, AlienVault OTX and AbuseIPDB.

use std::net::IpAddr;

use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::config::IntelProvider;
use crate::error::AppError;
use crate::events::{db_err, limit_of};
use crate::users::model::Role;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/intel/lookup", post(lookup))
        .route("/api/intel/enrichments", get(history))
}

/// Only globally routable addresses leave ARES; lab and reserved ranges are never sent to providers.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, ..] = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_documentation()
                || a == 0
                || a >= 240
                || (a == 100 && (64..128).contains(&b)))
        }
        IpAddr::V6(v) => {
            let first = v.segments()[0];
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (first & 0xfe00) == 0xfc00 // unique local
                || (first & 0xffc0) == 0xfe80 // link local
                || (first == 0x2001 && v.segments()[1] == 0x0db8)) // documentation
        }
    }
}

/// One provider's answer for one IP, as the API returns it.
#[derive(Serialize, Clone)]
pub struct IntelResult {
    pub provider: &'static str,
    /// ok, error, rate_limited or not_configured.
    pub status: &'static str,
    pub verdict: Option<String>,
    pub score: Option<i16>,
    pub summary: Value,
    pub error: Option<String>,
    pub looked_up_at: Option<DateTime<Utc>>,
    pub cached: bool,
}

enum Answer {
    Ok {
        verdict: &'static str,
        score: i16,
        summary: Value,
    },
    RateLimited,
    Error(String),
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

/// Maps a provider's JSON to a verdict; None if the shape is not what the provider documents.
fn interpret(provider: &str, b: &Value) -> Option<Answer> {
    match provider {
        "abuseipdb" => {
            let d = b.get("data")?;
            let score = d.get("abuseConfidenceScore")?.as_u64()?.min(100) as i16;
            let verdict = match score {
                75.. => "malicious",
                25.. => "suspicious",
                _ => "harmless",
            };
            let summary = json!({ "country": d["countryCode"], "isp": d["isp"], "total_reports": d["totalReports"] });
            Some(Answer::Ok {
                verdict,
                score,
                summary,
            })
        }
        "virustotal" => {
            let a = b.get("data")?.get("attributes")?;
            let s = a.get("last_analysis_stats")?.as_object()?;
            let total: u64 = s.values().map(n).sum();
            let (mal, sus) = (n(&s["malicious"]), n(&s["suspicious"]));
            let flagged = mal + sus;
            let (verdict, score) = if total == 0 {
                ("unknown", 0)
            } else {
                let score = ((flagged * 100) as f64 / total as f64).round() as i16;
                let v = if mal >= 3 {
                    "malicious"
                } else if flagged >= 1 {
                    "suspicious"
                } else {
                    "harmless"
                };
                (v, score)
            };
            let summary = json!({
                "country": a["country"], "as_owner": a["as_owner"], "reputation": a["reputation"],
                "malicious": mal, "suspicious": sus, "engines": total,
            });
            Some(Answer::Ok {
                verdict,
                score,
                summary,
            })
        }
        "otx" => {
            let pulses = b.get("pulse_info")?.get("count")?.as_u64()?;
            // A pulse is a community report, not a verdict: OTX alone never says malicious.
            let verdict = if pulses > 0 { "suspicious" } else { "harmless" };
            let summary =
                json!({ "pulses": pulses, "country": b["country_name"], "asn": b["asn"] });
            Some(Answer::Ok {
                verdict,
                score: (pulses * 10).min(100) as i16,
                summary,
            })
        }
        _ => None,
    }
}

async fn ask(http: &reqwest::Client, p: &IntelProvider, key: &str, ip: IpAddr) -> Answer {
    let base = &p.base_url;
    let req = match p.name {
        "virustotal" => http
            .get(format!("{base}/api/v3/ip_addresses/{ip}"))
            .header("x-apikey", key),
        "otx" => {
            let family = if ip.is_ipv4() { "IPv4" } else { "IPv6" };
            http.get(format!("{base}/api/v1/indicators/{family}/{ip}/general"))
                .header("X-OTX-API-KEY", key)
        }
        _ => http
            .get(format!("{base}/api/v2/check"))
            .query(&[("ipAddress", ip.to_string()), ("maxAgeInDays", "90".into())])
            .header("Key", key)
            .header("Accept", "application/json"),
    };
    // Errors are rebuilt from status codes only: reqwest's messages can echo request details.
    let res = match req.send().await {
        Ok(r) => r,
        Err(e) if e.is_timeout() => return Answer::Error("timeout".into()),
        Err(_) => return Answer::Error("connection failed".into()),
    };
    match res.status().as_u16() {
        429 => return Answer::RateLimited,
        401 | 403 => {
            return Answer::Error(format!("HTTP {}: check the API key", res.status().as_u16()));
        }
        s if !(200..300).contains(&s) => return Answer::Error(format!("HTTP {s}")),
        _ => {}
    }
    match res
        .json::<Value>()
        .await
        .ok()
        .and_then(|b| interpret(p.name, &b))
    {
        Some(a) => a,
        None => Answer::Error("unexpected response".into()),
    }
}

#[derive(sqlx::FromRow)]
struct Row {
    verdict: Option<String>,
    score: Option<i16>,
    summary: Value,
    error: Option<String>,
    status: String,
    looked_up_at: DateTime<Utc>,
}

fn status_str(s: &str) -> &'static str {
    match s {
        "ok" => "ok",
        "rate_limited" => "rate_limited",
        _ => "error",
    }
}

fn from_row(provider: &'static str, r: Row, cached: bool) -> IntelResult {
    IntelResult {
        provider,
        status: status_str(&r.status),
        verdict: r.verdict,
        score: r.score,
        summary: r.summary,
        error: r.error,
        looked_up_at: Some(r.looked_up_at),
        cached,
    }
}

/// One provider: a successful answer from the last 24 h is reused; otherwise ask and record.
async fn one(
    db: PgPool,
    http: reqwest::Client,
    p: IntelProvider,
    ip: IpAddr,
) -> Result<IntelResult, AppError> {
    if !p.enabled || p.key.is_none() {
        return Ok(IntelResult {
            provider: p.name,
            status: if p.enabled {
                "not_configured"
            } else {
                "disabled"
            },
            verdict: None,
            score: None,
            summary: json!({}),
            error: None,
            looked_up_at: None,
            cached: false,
        });
    };
    let cached = sqlx::query_as::<_, Row>(
        "SELECT verdict, score, summary, error, status, looked_up_at FROM enrichments
         WHERE indicator = $1::inet AND provider = $2 AND status = 'ok'
           AND looked_up_at > now() - interval '24 hours'
         ORDER BY looked_up_at DESC LIMIT 1",
    )
    .bind(ip.to_string())
    .bind(p.name)
    .fetch_optional(&db)
    .await
    .map_err(db_err)?;
    if let Some(r) = cached {
        return Ok(from_row(p.name, r, true));
    }
    fresh(&db, &http, &p, ip).await
}

/// Asks the provider now (no cache) and records the answer. `p` must have a key.
pub(crate) async fn fresh(
    db: &PgPool,
    http: &reqwest::Client,
    p: &IntelProvider,
    ip: IpAddr,
) -> Result<IntelResult, AppError> {
    let key = p
        .key
        .as_ref()
        .ok_or_else(|| AppError::BadRequest(format!("{} has no API key", p.name)))?;
    let (status, verdict, score, summary, error) = match ask(http, p, key.expose(), ip).await {
        Answer::Ok {
            verdict,
            score,
            summary,
        } => ("ok", Some(verdict), Some(score), summary, None),
        Answer::RateLimited => ("rate_limited", None, None, json!({}), None),
        Answer::Error(e) => ("error", None, None, json!({}), Some(e)),
    };
    let r = sqlx::query_as::<_, Row>(
        "INSERT INTO enrichments (indicator, provider, status, verdict, score, summary, error)
         VALUES ($1::inet, $2, $3, $4, $5, $6, $7)
         RETURNING verdict, score, summary, error, status, looked_up_at",
    )
    .bind(ip.to_string())
    .bind(p.name)
    .bind(status)
    .bind(verdict)
    .bind(score)
    .bind(summary)
    .bind(error)
    .fetch_one(db)
    .await
    .map_err(db_err)?;
    Ok(from_row(p.name, r, false))
}

/// Asks every provider about one public IP, concurrently. The caller checks `is_public` first.
pub async fn lookup_ip(st: &AppState, ip: IpAddr) -> Result<Vec<IntelResult>, AppError> {
    let mut set = tokio::task::JoinSet::new();
    for p in crate::settings::providers(st).await? {
        set.spawn(one(st.db.clone(), st.http.clone(), p, ip));
    }
    let mut out = Vec::new();
    while let Some(r) = set.join_next().await {
        out.push(r.map_err(|e| AppError::Internal(e.into()))??);
    }
    let order = |name: &str| st.config.intel.iter().position(|p| p.name == name);
    out.sort_by_key(|r| order(r.provider));
    Ok(out)
}

/// The newest stored result per provider for each IP (any status), for incident views.
pub async fn latest(
    db: &PgPool,
    ips: &[String],
) -> Result<Vec<(String, Vec<IntelResult>)>, AppError> {
    #[derive(sqlx::FromRow)]
    struct L {
        ip: String,
        provider: String,
        #[sqlx(flatten)]
        row: Row,
    }
    let rows = sqlx::query_as::<_, L>(
        "SELECT DISTINCT ON (indicator, provider) host(indicator) AS ip, provider,
                verdict, score, summary, error, status, looked_up_at
         FROM enrichments WHERE indicator = ANY($1::inet[])
         ORDER BY indicator, provider, looked_up_at DESC",
    )
    .bind(ips)
    .fetch_all(db)
    .await
    .map_err(db_err)?;
    let mut out: Vec<(String, Vec<IntelResult>)> =
        ips.iter().map(|i| (i.clone(), Vec::new())).collect();
    for l in rows {
        let provider = match l.provider.as_str() {
            "virustotal" => "virustotal",
            "otx" => "otx",
            _ => "abuseipdb",
        };
        if let Some((_, v)) = out.iter_mut().find(|(ip, _)| *ip == l.ip) {
            v.push(from_row(provider, l.row, true));
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
struct LookupReq {
    ip: String,
}

async fn lookup(
    State(st): State<AppState>,
    ClientIp(client): ClientIp,
    caller: AuthUser,
    Json(r): Json<LookupReq>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    let ip: IpAddr =
        r.ip.trim()
            .parse()
            .map_err(|_| AppError::BadRequest("ip must be an IPv4 or IPv6 address".into()))?;
    if !is_public(ip) {
        return Err(AppError::BadRequest(
            "only public IP addresses are sent to threat-intel providers".into(),
        ));
    }
    let results = lookup_ip(&st, ip).await?;
    let statuses: Value = results
        .iter()
        .map(|r| (r.provider.to_string(), json!(r.status)))
        .collect();
    audit::record(
        &st.db,
        AuditEntry {
            actor_user_id: caller.user_id(),
            actor_username: &caller.username,
            action: "intel_lookup",
            target_type: Some("ip"),
            target_id: Some(ip.to_string()),
            outcome: Outcome::Success,
            source_ip: Some(client),
            details: statuses,
        },
    )
    .await?;
    Ok(Json(json!({ "ip": ip.to_string(), "results": results })))
}

#[derive(Deserialize)]
struct HistoryQ {
    limit: Option<i64>,
    before: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
struct HistoryRow {
    id: i64,
    ip: String,
    provider: String,
    looked_up_at: DateTime<Utc>,
    status: String,
    verdict: Option<String>,
    score: Option<i16>,
    summary: Value,
    error: Option<String>,
}

async fn history(
    State(st): State<AppState>,
    caller: AuthUser,
    Query(q): Query<HistoryQ>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    let limit = limit_of(q.limit);
    let items = sqlx::query_as::<_, HistoryRow>(
        "SELECT id, host(indicator) AS ip, provider, looked_up_at, status, verdict, score, summary, error
         FROM enrichments WHERE ($1::bigint IS NULL OR id < $1) ORDER BY id DESC LIMIT $2",
    )
    .bind(q.before)
    .bind(limit)
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    let next = (items.len() as i64 == limit)
        .then(|| items.last().map(|r| r.id))
        .flatten();
    Ok(Json(json!({ "items": items, "next_before": next })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_filter() {
        for ip in ["8.8.8.8", "45.1.2.66", "2606:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "203.0.113.7",
            "198.51.100.1",
            "192.0.2.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn verdicts() {
        let v = |p: &str, b: Value| match interpret(p, &b) {
            Some(Answer::Ok { verdict, score, .. }) => Some((verdict, score)),
            _ => None,
        };
        assert_eq!(
            v("abuseipdb", json!({"data": {"abuseConfidenceScore": 30}})),
            Some(("suspicious", 30))
        );
        assert_eq!(v("abuseipdb", json!({"data": {}})), None);
        let stats = |m: u64, s: u64, h: u64| json!({"data": {"attributes": {"last_analysis_stats": {"malicious": m, "suspicious": s, "harmless": h}}}});
        assert_eq!(v("virustotal", stats(0, 0, 0)), Some(("unknown", 0)));
        assert_eq!(v("virustotal", stats(1, 0, 99)), Some(("suspicious", 1)));
        assert_eq!(v("virustotal", stats(3, 0, 97)), Some(("malicious", 3)));
        assert_eq!(
            v("otx", json!({"pulse_info": {"count": 20}})),
            Some(("suspicious", 100))
        );
    }
}
