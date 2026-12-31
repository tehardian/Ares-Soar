mod common;
use std::sync::Arc;

use axum::Router;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::StatusCode;
use common::{get_with, intel_hits, json_req, public_ip, send, session_for};
use serde_json::{Value, json};

async fn lookup(app: &Router, c: &str, ip: &str) -> (StatusCode, Value) {
    let (s, _, b) = send(
        app,
        json_req(
            "POST",
            "/api/intel/lookup",
            Some(c),
            &json!({ "ip": ip }).to_string(),
        ),
    )
    .await;
    (s, b)
}

fn by_provider<'a>(b: &'a Value, p: &str) -> &'a Value {
    b["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["provider"] == p)
        .unwrap()
}

#[tokio::test]
async fn lookup_reports_each_provider_without_leaking_keys() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let ip = public_ip(66);
    let (s, b) = lookup(&app, &c, &ip).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["results"].as_array().unwrap().len(), 3);
    let a = by_provider(&b, "abuseipdb");
    assert_eq!(
        (
            a["status"].as_str(),
            a["verdict"].as_str(),
            a["score"].as_i64()
        ),
        (Some("ok"), Some("malicious"), Some(90))
    );
    let v = by_provider(&b, "virustotal");
    assert_eq!(
        (v["verdict"].as_str(), v["score"].as_i64()),
        (Some("malicious"), Some(7))
    );
    let o = by_provider(&b, "otx");
    assert_eq!(
        (o["verdict"].as_str(), o["score"].as_i64()),
        (Some("suspicious"), Some(30))
    );
    let text = b.to_string();
    assert!(!text.contains("k-vt") && !text.contains("k-otx") && !text.contains("k-abuse"));
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'intel_lookup' AND target_id = $1",
    )
    .bind(&ip)
    .fetch_one(&st.db)
    .await
    .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn successful_results_are_cached_failures_are_not() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let good = public_ip(1);
    lookup(&app, &c, &good).await;
    let (_, b) = lookup(&app, &c, &good).await;
    assert!(
        b["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["cached"] == true),
        "{b}"
    );
    assert_eq!(intel_hits("virustotal", &good), 1);

    let flaky = public_ip(9);
    let (_, b) = lookup(&app, &c, &flaky).await;
    assert_eq!(by_provider(&b, "abuseipdb")["status"], "rate_limited");
    assert_eq!(by_provider(&b, "virustotal")["status"], "error");
    assert_eq!(by_provider(&b, "otx")["status"], "ok");
    lookup(&app, &c, &flaky).await;
    assert_eq!(
        intel_hits("abuseipdb", &flaky),
        2,
        "failures are retried, not cached"
    );
    assert_eq!(intel_hits("otx", &flaky), 1);
}

#[tokio::test]
async fn non_public_ips_are_never_sent() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    for ip in [
        "10.1.2.3",
        "127.0.0.1",
        "192.168.1.66",
        "203.0.113.66",
        "100.64.0.66",
        "fe80::1",
        "not-an-ip",
    ] {
        assert_eq!(
            lookup(&app, &c, ip).await.0,
            StatusCode::BAD_REQUEST,
            "{ip}"
        );
    }
    assert_eq!(intel_hits("virustotal", "192.168.1.66"), 0);
}

#[tokio::test]
async fn missing_keys_report_not_configured() {
    let st = common::test_state().await;
    let mut cfg = (*st.config).clone();
    for p in &mut cfg.intel {
        p.key = None;
    }
    let st = ares_backend::app::AppState {
        config: Arc::new(cfg),
        ..st
    };
    let app = ares_backend::app::router(st.clone()).layer(MockConnectInfo(
        std::net::SocketAddr::from(([127, 0, 0, 1], 40000)),
    ));
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let ip = public_ip(66);
    let (s, b) = lookup(&app, &c, &ip).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        b["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["status"] == "not_configured"),
        "{b}"
    );
    assert_eq!(intel_hits("virustotal", &ip), 0);
}

#[tokio::test]
async fn read_only_cannot_lookup_but_analysts_read_history() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "read_only").await;
    assert_eq!(
        lookup(&app, &c, &public_ip(1)).await.0,
        StatusCode::FORBIDDEN
    );
    let (_, _, a) = session_for(&app, &st, "analyst").await;
    let (s, _, b) = send(&app, get_with("/api/intel/enrichments?limit=5", &a)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b["items"].is_array());
}

async fn event(app: &Router, c: &str, body: Value) -> String {
    let (s, _, b) = send(
        app,
        json_req("POST", "/api/events", Some(c), &body.to_string()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    b["id"].as_str().unwrap().to_string()
}

fn ev(host: &str, ip: Option<&str>, at: &str) -> Value {
    json!({
        "source": "test-intel", "source_event_id": uuid::Uuid::new_v4().to_string(), "occurred_at": at,
        "severity": "high", "category": "auth", "title": "ssh brute force", "host": host, "src_ip": ip,
        "raw": { "rule": { "mitre": { "id": ["T1110"], "technique": ["Brute Force"], "tactic": ["Credential Access"] } } }
    })
}

#[tokio::test]
async fn incident_analysis_explains_risk_attack_and_related() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let host = format!("host-{}", uuid::Uuid::new_v4().simple());
    let bad = public_ip(66);
    let e1 = event(&app, &c, ev(&host, Some(&bad), "2026-12-07T01:00:00Z")).await;
    let e2 = event(&app, &c, ev(&host, Some(&bad), "2026-12-07T01:05:00Z")).await;
    let near = event(&app, &c, ev(&host, None, "2026-12-07T06:00:00Z")).await;
    let far = event(&app, &c, ev(&host, None, "2026-12-11T06:00:00Z")).await;
    // A linked event days later must not widen the window over the gap in between (where `far` sits).
    let e3 = event(&app, &c, ev(&host, None, "2026-12-14T01:00:00Z")).await;
    let body =
        json!({ "title": "x", "severity": "high", "confidence": 70, "event_ids": [e1, e2, e3] });
    let (_, _, inc) = send(
        &app,
        json_req("POST", "/api/incidents", Some(&c), &body.to_string()),
    )
    .await;
    let id = inc["id"].as_str().unwrap();

    let (s, _, en) = send(
        &app,
        json_req(
            "POST",
            &format!("/api/incidents/{id}/enrich"),
            Some(&c),
            "{}",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{en}");
    let (_, _, d) = send(&app, get_with(&format!("/api/incidents/{id}"), &c)).await;
    assert!(
        d["timeline"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["kind"] == "enriched")
    );

    let (s, _, a) = send(&app, get_with(&format!("/api/incidents/{id}/analysis"), &c)).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    // high 50 + confidence 70 → +4 + malicious intel 20 + one technique 5 + two extra events 4 = 83.
    assert_eq!(
        (a["risk"]["score"].as_i64(), a["risk"]["level"].as_str()),
        (Some(83), Some("critical")),
        "{a}"
    );
    let factors = a["risk"]["factors"].as_array().unwrap();
    assert!(
        factors
            .iter()
            .any(|f| f["factor"] == "asset_criticality" && f["available"] == false)
    );
    assert_eq!(a["attack"]["techniques"][0]["id"], "T1110");
    assert_eq!(a["attack"]["tactics"][0], "Credential Access");
    assert_eq!(a["indicators"][0]["ip"], bad.as_str());
    let related = a["related"].as_array().unwrap();
    assert_eq!(related.len(), 1, "{related:?}");
    assert_eq!(related[0]["event"]["id"], near.as_str());
    assert!(related[0]["reasons"][0].as_str().unwrap().contains(&host));
    assert!(related.iter().all(|r| r["event"]["id"] != far.as_str()));
}

#[tokio::test]
async fn closed_incident_cannot_be_enriched() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let (_, _, inc) = send(
        &app,
        json_req(
            "POST",
            "/api/incidents",
            Some(&c),
            r#"{"title":"x","severity":"low"}"#,
        ),
    )
    .await;
    let id = inc["id"].as_str().unwrap();
    for s in ["resolved", "closed"] {
        send(
            &app,
            json_req(
                "PATCH",
                &format!("/api/incidents/{id}"),
                Some(&c),
                &json!({ "status": s }).to_string(),
            ),
        )
        .await;
    }
    let (s, _, _) = send(
        &app,
        json_req(
            "POST",
            &format!("/api/incidents/{id}/enrich"),
            Some(&c),
            "{}",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
}
