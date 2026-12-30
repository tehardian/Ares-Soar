//! Wazuh alert intake: Wazuh's integrator pushes each alert here (see integrations/wazuh/).

use std::net::IpAddr;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::app::AppState;
use crate::connector_settings;
use crate::error::AppError;
use crate::events::{self, EventOut, NewEvent};

pub fn router() -> Router<AppState> {
    Router::new().route("/api/integrations/wazuh/alerts", post(receive))
}

/// Compares digests so the comparison time doesn't depend on how much of the token matched.
fn token_ok(headers: &HeaderMap, expected: &[u8; 32]) -> bool {
    let given = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    Sha256::digest(given.as_bytes()).as_slice() == expected
}

async fn receive(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(alert): Json<Value>,
) -> Result<(StatusCode, Json<EventOut>), AppError> {
    let Some(expected) = connector_settings::wazuh_token_hash(&st).await? else {
        return Err(AppError::Unavailable("wazuh integration not configured"));
    };
    if !token_ok(&headers, &expected) {
        tracing::warn!("wazuh alert rejected: bad or missing token");
        return Err(AppError::Unauthorized);
    }
    let ev = normalize(alert)?;
    let (status, out) = events::store(&st.db, &ev, None).await?;
    Ok((status, Json(out)))
}

/// Wazuh rule level (0–15) → ARES event severity.
fn severity(level: u64) -> &'static str {
    match level {
        0..=3 => "info",
        4..=6 => "low",
        7..=9 => "medium",
        10..=12 => "high",
        _ => "critical",
    }
}

/// Wazuh writes "2026-12-07T01:02:03.456+0000"; RFC 3339 is accepted too.
fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f%z")
        .or_else(|_| DateTime::parse_from_rfc3339(s))
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

fn text(v: &Value) -> Option<String> {
    v.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// An IP address; IPv4 written as IPv6 (`::ffff:192.0.2.1`, common on Windows) becomes IPv4.
fn ip(v: &Value) -> Option<IpAddr> {
    let ip: IpAddr = v.as_str()?.trim().parse().ok()?;
    Some(ip.to_canonical())
}

fn normalize(alert: Value) -> Result<NewEvent, AppError> {
    let id = text(&alert["id"]).ok_or_else(|| AppError::BadRequest("alert has no id".into()))?;
    let rule = &alert["rule"];
    let title = text(&rule["description"]).unwrap_or_else(|| "Wazuh alert".into());
    let data = &alert["data"];
    // Windows Event Channel alerts keep their fields here (Security log and Sysmon names).
    let win = &data["win"]["eventdata"];
    Ok(NewEvent {
        source: "wazuh".into(),
        source_event_id: id,
        occurred_at: alert["timestamp"]
            .as_str()
            .and_then(parse_time)
            .unwrap_or_else(Utc::now),
        severity: severity(rule["level"].as_u64().unwrap_or(0)).into(),
        category: text(&rule["groups"][0]).map_or("wazuh".into(), |g| g.chars().take(64).collect()),
        title: title.chars().take(300).collect(),
        host: text(&alert["agent"]["name"]),
        src_ip: ip(&data["srcip"])
            .or_else(|| ip(&win["ipAddress"]))
            .or_else(|| ip(&win["sourceIp"])),
        dst_ip: ip(&data["dstip"]).or_else(|| ip(&win["destinationIp"])),
        username: text(&data["srcuser"])
            .or_else(|| text(&data["dstuser"]))
            // Windows writes "-" for "no account".
            .or_else(|| text(&win["targetUserName"]).filter(|u| u != "-")),
        raw: Some(alert),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_map_to_severity() {
        let got: Vec<_> = [0, 3, 4, 6, 7, 9, 10, 12, 13, 15].map(severity).into();
        assert_eq!(
            got,
            [
                "info", "info", "low", "low", "medium", "medium", "high", "high", "critical",
                "critical"
            ]
        );
    }

    #[test]
    fn wazuh_and_rfc3339_timestamps_parse() {
        let a = parse_time("2026-12-07T01:02:03.456+0000").unwrap();
        let b = parse_time("2026-12-07T08:02:03.456+07:00").unwrap();
        assert_eq!(a, b);
        assert!(parse_time("yesterday").is_none());
    }
}
