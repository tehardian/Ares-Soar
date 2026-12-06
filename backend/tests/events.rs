mod common;
use axum::http::StatusCode;
use common::{get_with, json_req, send, session_for};
use serde_json::json;

pub fn event(source: &str, id: &str, severity: &str) -> String {
    json!({
        "source": source, "source_event_id": id, "occurred_at": "2026-12-07T01:02:03Z",
        "severity": severity, "category": "auth", "title": "Failed SSH login",
        "host": "web-01", "src_ip": "203.0.113.7", "username": "root", "raw": { "rule": 5710 }
    })
    .to_string()
}

fn src() -> String {
    format!("test-{}", &uuid::Uuid::new_v4().simple().to_string()[..12])
}

#[tokio::test]
async fn ingest_creates_then_dedups() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let body = event(&src(), "a-1", "high");
    let (s1, _, e1) = send(&app, json_req("POST", "/api/events", Some(&c), &body)).await;
    assert_eq!(s1, StatusCode::CREATED, "{e1}");
    let (s2, _, e2) = send(&app, json_req("POST", "/api/events", Some(&c), &body)).await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(e1["id"], e2["id"]);
    assert_eq!(e1["src_ip"], "203.0.113.7");
    assert_eq!(e1["raw"]["rule"], 5710);
}

#[tokio::test]
async fn ingest_validates_fields() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let (s, _, _) = send(
        &app,
        json_req(
            "POST",
            "/api/events",
            Some(&c),
            &event("Bad Source", "x", "high"),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = send(
        &app,
        json_req(
            "POST",
            "/api/events",
            Some(&c),
            &event(&src(), "x", "bogus"),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let mut v: serde_json::Value = serde_json::from_str(&event(&src(), "x", "low")).unwrap();
    v["title"] = json!("");
    let (s, _, _) = send(
        &app,
        json_req("POST", "/api/events", Some(&c), &v.to_string()),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn read_only_lists_but_cannot_ingest() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "read_only").await;
    let (s, _, _) = send(
        &app,
        json_req("POST", "/api/events", Some(&c), &event(&src(), "x", "low")),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(
        send(&app, get_with("/api/events", &c)).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn list_filters_and_paginates() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let s = src();
    for (i, sev) in ["low", "high", "high"].iter().enumerate() {
        send(
            &app,
            json_req(
                "POST",
                "/api/events",
                Some(&c),
                &event(&s, &format!("e{i}"), sev),
            ),
        )
        .await;
    }
    let (_, _, b) = send(
        &app,
        get_with(&format!("/api/events?source={s}&severity=high"), &c),
    )
    .await;
    assert_eq!(b["items"].as_array().unwrap().len(), 2);
    let (_, _, p1) = send(
        &app,
        get_with(&format!("/api/events?source={s}&limit=2"), &c),
    )
    .await;
    assert_eq!(p1["items"].as_array().unwrap().len(), 2);
    let next = p1["next_before"].as_str().expect("cursor").to_string();
    let (_, _, p2) = send(
        &app,
        get_with(&format!("/api/events?source={s}&limit=2&before={next}"), &c),
    )
    .await;
    let p2 = p2["items"].as_array().unwrap();
    assert_eq!(p2.len(), 1);
    assert!(
        p1["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["id"] != p2[0]["id"])
    );
}

#[tokio::test]
async fn events_are_append_only() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    send(
        &app,
        json_req("POST", "/api/events", Some(&c), &event(&src(), "x", "low")),
    )
    .await;
    assert!(
        sqlx::query("UPDATE events SET title = 'x'")
            .execute(&st.db)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM events")
            .execute(&st.db)
            .await
            .is_err()
    );
}
