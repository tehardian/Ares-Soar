mod common;
use axum::http::StatusCode;
use common::{get_with, json_req, rand_ip, send, session_for};
use serde_json::{Value, json};

fn find<'a>(v: &'a Value, list: &str, key: &str, want: &str) -> Option<&'a Value> {
    v[list].as_array().unwrap().iter().find(|i| i[key] == want)
}

#[tokio::test]
async fn hosts_ips_and_graph_come_from_linked_events() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let host = format!("inv-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    let ip = rand_ip();
    let ev = json!({
        "source": "inv-test", "source_event_id": host, "occurred_at": chrono::Utc::now(),
        "severity": "high", "category": "auth", "title": "Failed SSH login",
        "host": host, "src_ip": ip, "dst_ip": "10.0.0.5", "raw": {}
    });
    let (s, _, e) = send(
        &app,
        json_req("POST", "/api/events", Some(&c), &ev.to_string()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let body = json!({ "title": "inv", "severity": "high", "event_ids": [e["id"]] }).to_string();
    let (s, _, inc) = send(&app, json_req("POST", "/api/incidents", Some(&c), &body)).await;
    assert_eq!(s, StatusCode::CREATED, "{inc}");

    let (s, _, h) = send(&app, get_with("/api/inventory/hosts", &c)).await;
    assert_eq!(s, StatusCode::OK);
    let row = find(&h, "items", "host", &host).expect("host listed");
    assert_eq!(row["events"], 1);
    assert_eq!(row["incidents"], 1);
    assert_eq!(row["worst_severity"], "high");

    let (_, _, i) = send(&app, get_with("/api/inventory/ips", &c)).await;
    let row = find(&i, "items", "ip", &ip).expect("ip listed");
    assert_eq!(row["as_source"], 1);
    assert_eq!(row["as_destination"], 0);
    assert_eq!(row["blocked_dry_run"], false);

    let (_, _, g) = send(&app, get_with("/api/graph", &c)).await;
    let edge = find(&g, "edges", "incident_id", inc["id"].as_str().unwrap()).expect("edge");
    assert_eq!(edge["host"], host.as_str());
    assert_eq!(edge["src_ip"], ip.as_str());

    let (s, _, sm) = send(&app, get_with("/api/summaries", &c)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(sm["configured"], false);
}
