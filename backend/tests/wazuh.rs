mod common;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode};
use common::{WAZUH_TOKEN, get_with, send, session_for};
use serde_json::Value;

const URI: &str = "/api/integrations/wazuh/alerts";

fn alert() -> Value {
    let mut v: Value =
        serde_json::from_str(include_str!("fixtures/wazuh_sshd_bruteforce.json")).unwrap();
    v["id"] = Value::String(format!(
        "{}.{}",
        uuid::Uuid::new_v4().as_u128() % 1_000_000_000,
        42
    ));
    v
}

fn post(body: &Value, token: Option<&str>) -> Request<Body> {
    let mut b = Request::post(URI).header("content-type", "application/json");
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    b.body(Body::from(body.to_string())).unwrap()
}

#[tokio::test]
async fn token_required() {
    let (app, _) = common::test_app().await;
    assert_eq!(
        send(&app, post(&alert(), None)).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&app, post(&alert(), Some("wrong-token"))).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn alert_is_normalized_and_deduplicated() {
    let (app, _) = common::test_app().await;
    let a = alert();
    let (s, _, e) = send(&app, post(&a, Some(WAZUH_TOKEN))).await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    assert_eq!(e["source"], "wazuh");
    assert_eq!(e["source_event_id"], a["id"]);
    assert_eq!(e["severity"], "high");
    assert_eq!(e["category"], "syslog");
    assert_eq!(e["title"], a["rule"]["description"]);
    assert_eq!(e["host"], "web-01");
    assert_eq!(e["src_ip"], "203.0.113.7");
    assert_eq!(e["username"], "root");
    assert_eq!(e["occurred_at"], "2026-12-07T01:02:03.456Z");
    assert_eq!(e["raw"]["rule"]["id"], "5763");
    let (s, _, again) = send(&app, post(&a, Some(WAZUH_TOKEN))).await;
    assert_eq!((s, &again["id"]), (StatusCode::OK, &e["id"]));
}

/// Windows Event Channel alerts carry the address and account under data.win.eventdata.
#[tokio::test]
async fn windows_alerts_keep_address_and_account() {
    let (app, _) = common::test_app().await;
    let cases = [
        // Failed logon (4625), as sent by a real agent.
        (
            serde_json::json!({ "targetUserName": "alice", "ipAddress": "203.0.113.9" }),
            (Some("203.0.113.9"), None, Some("alice")),
        ),
        // IPv4 written as IPv6 is stored as IPv4, so it matches other sources.
        (
            serde_json::json!({ "targetUserName": "alice", "ipAddress": "::ffff:203.0.113.9" }),
            (Some("203.0.113.9"), None, Some("alice")),
        ),
        // Windows writes "-" for "none".
        (
            serde_json::json!({ "targetUserName": "-", "ipAddress": "-" }),
            (None, None, None),
        ),
        // Sysmon network connection.
        (
            serde_json::json!({ "sourceIp": "192.0.2.4", "destinationIp": "198.51.100.8" }),
            (Some("192.0.2.4"), Some("198.51.100.8"), None),
        ),
    ];
    for (eventdata, want) in cases {
        let mut a = alert();
        a["data"] = serde_json::json!({ "win": { "eventdata": eventdata } });
        let (s, _, e) = send(&app, post(&a, Some(WAZUH_TOKEN))).await;
        assert_eq!(s, StatusCode::CREATED, "{e}");
        assert_eq!(
            (
                e["src_ip"].as_str(),
                e["dst_ip"].as_str(),
                e["username"].as_str()
            ),
            want
        );
    }
}

#[tokio::test]
async fn sparse_or_bad_alerts() {
    let (app, _) = common::test_app().await;
    let mut a = alert();
    a.as_object_mut().unwrap().remove("id");
    assert_eq!(
        send(&app, post(&a, Some(WAZUH_TOKEN))).await.0,
        StatusCode::BAD_REQUEST
    );
    // Minimal alert: no agent, no data, odd timestamp, bad IP → still accepted with fallbacks.
    let mut a = alert();
    for k in ["agent", "timestamp"] {
        a.as_object_mut().unwrap().remove(k);
    }
    a["data"] = serde_json::json!({ "srcip": "not-an-ip" });
    a["rule"] = serde_json::json!({ "level": 3, "description": "x".repeat(400) });
    let (s, _, e) = send(&app, post(&a, Some(WAZUH_TOKEN))).await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    assert_eq!(
        (e["severity"].as_str(), e["category"].as_str()),
        (Some("info"), Some("wazuh"))
    );
    assert!(e["src_ip"].is_null() && e["host"].is_null());
    assert_eq!(e["title"].as_str().unwrap().chars().count(), 300);
}

#[tokio::test]
async fn not_configured_answers_503() {
    let st = common::test_state().await;
    let mut cfg = (*st.config).clone();
    cfg.wazuh_webhook_token = None;
    let st = ares_backend::app::AppState {
        config: Arc::new(cfg),
        ..st
    };
    let app: Router = ares_backend::app::router(st).layer(MockConnectInfo(
        std::net::SocketAddr::from(([127, 0, 0, 1], 40000)),
    ));
    assert_eq!(
        send(&app, post(&alert(), Some(WAZUH_TOKEN))).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn health_and_stats_reflect_ingest() {
    let (app, st) = common::test_app().await;
    send(&app, post(&alert(), Some(WAZUH_TOKEN))).await;
    let (_, _, c) = session_for(&app, &st, "read_only").await;
    let (_, _, list) = send(&app, get_with("/api/integrations", &c)).await;
    let w = list
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "wazuh")
        .unwrap()
        .clone();
    assert_eq!(w["status"], "configured");
    assert!(w["last_event_at"].is_string(), "{w}");
    let (s, _, stats) = send(&app, get_with("/api/events/stats", &c)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(stats["last_24h"].as_i64().unwrap() >= 1);
}
