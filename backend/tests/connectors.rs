mod common;
use axum::http::StatusCode;
use common::{get_with, json_req, rand_ip, send, session_for};
use serde_json::{Value, json};

async fn incident_with_ip(app: &axum::Router, c: &str, ip: &str) -> String {
    let ev = json!({
        "source": "conn-test", "source_event_id": uuid::Uuid::new_v4().to_string(),
        "occurred_at": "2026-12-07T01:02:03Z", "severity": "high", "category": "auth",
        "title": "x", "src_ip": ip, "raw": {}
    });
    let (s, _, e) = send(
        app,
        json_req("POST", "/api/events", Some(c), &ev.to_string()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let body = json!({ "title": "connectors", "severity": "high", "event_ids": [e["id"]] });
    let (s, _, inc) = send(
        app,
        json_req("POST", "/api/incidents", Some(c), &body.to_string()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{inc}");
    inc["id"].as_str().unwrap().to_string()
}

fn post(path: &str, c: &str, body: Value) -> axum::http::Request<axum::body::Body> {
    json_req("POST", path, Some(c), &body.to_string())
}

#[tokio::test]
async fn thehive_cortex_and_shuffle_record_on_the_timeline() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let ip = rand_ip();
    let inc = incident_with_ip(&app, &c, &ip).await;

    let (s, _, h) = send(
        &app,
        post(&format!("/api/incidents/{inc}/thehive"), &c, json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{h}");
    assert_eq!(h["case_number"], 7);
    let (s, _, _) = send(
        &app,
        post(&format!("/api/incidents/{inc}/thehive"), &c, json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "exported once");

    let (s, _, x) = send(
        &app,
        post(
            &format!("/api/incidents/{inc}/cortex"),
            &c,
            json!({ "ip": ip }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{x}");
    assert_eq!(x["status"], "Success");
    assert_eq!(x["taxonomies"][0]["level"], "malicious");
    let (s, _, _) = send(
        &app,
        post(
            &format!("/api/incidents/{inc}/cortex"),
            &c,
            json!({ "ip": "198.51.100.1" }),
        ),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "only the incident's own IPs leave ARES"
    );

    let (s, _, w) = send(
        &app,
        post(&format!("/api/incidents/{inc}/shuffle"), &c, json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{w}");
    assert_eq!(w["execution_id"], "ex-1");

    let (_, _, d) = send(&app, get_with(&format!("/api/incidents/{inc}"), &c)).await;
    let conns: Vec<&str> = d["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["kind"] == "connector")
        .map(|t| t["data"]["connector"].as_str().unwrap())
        .collect();
    assert_eq!(conns, ["thehive", "cortex", "shuffle"]);
}

#[tokio::test]
async fn read_only_cannot_send_and_disposition_is_validated() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let (_, _, ro) = session_for(&app, &st, "read_only").await;
    let inc = incident_with_ip(&app, &c, &rand_ip()).await;
    let (s, _, _) = send(
        &app,
        post(&format!("/api/incidents/{inc}/shuffle"), &ro, json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let path = format!("/api/incidents/{inc}");
    let (s, _, _) = send(
        &app,
        json_req("PATCH", &path, Some(&c), r#"{"disposition":"maybe"}"#),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, i) = send(
        &app,
        json_req(
            "PATCH",
            &path,
            Some(&c),
            r#"{"disposition":"false_positive"}"#,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{i}");
    assert_eq!(i["disposition"], "false_positive");

    let (_, _, m) = send(&app, get_with("/api/metrics", &c)).await;
    assert!(m["false_positive_rate"]["value"].as_f64().unwrap() > 0.0);
    assert!(m["false_positive_rate"]["n"].as_i64().unwrap() >= 1);
}
