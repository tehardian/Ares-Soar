mod common;
use axum::http::StatusCode;
use common::{get_with, send, session_for};

#[tokio::test]
async fn audit_pagination() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    let (s, _, p1) = send(&app, get_with("/api/audit?limit=2", &c)).await;
    assert_eq!(s, StatusCode::OK, "{p1}");
    let items = p1["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let next = p1["next_before_id"].as_i64().expect("next_before_id");
    let (_, _, p2) = send(
        &app,
        get_with(&format!("/api/audit?limit=2&before_id={next}"), &c),
    )
    .await;
    let ids1: Vec<i64> = items.iter().map(|i| i["id"].as_i64().unwrap()).collect();
    let ids2: Vec<i64> = p2["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_i64().unwrap())
        .collect();
    assert!(ids1.iter().all(|i| !ids2.contains(i)));
    assert!(ids2.iter().all(|i| *i < next));
    assert!(ids1[0] > ids1[1], "newest first");
}

#[tokio::test]
async fn audit_limit_capped() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    let (_, _, b) = send(&app, get_with("/api/audit?limit=10000", &c)).await;
    assert!(b["items"].as_array().unwrap().len() <= 200);
}

#[tokio::test]
async fn audit_view_is_audited() {
    let (app, st) = common::test_app().await;
    let (_, name, c) = session_for(&app, &st, "analyst").await;
    send(&app, get_with("/api/audit", &c)).await;
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE actor_username = $1 AND action = 'audit_viewed'",
    )
    .bind(&name)
    .fetch_one(&st.db)
    .await
    .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn integration_status_follows_test_config() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "read_only").await;
    let (s, _, b) = send(&app, get_with("/api/integrations", &c)).await;
    assert_eq!(s, StatusCode::OK);
    let list = b.as_array().unwrap();
    assert_eq!(list.len(), 8);
    for i in list {
        let on = [
            "wazuh",
            "virustotal",
            "otx",
            "abuseipdb",
            "shuffle",
            "thehive",
            "cortex",
        ];
        let want = if on.iter().any(|n| i["name"] == *n) {
            "configured"
        } else {
            "not_configured"
        };
        assert_eq!(i["status"], want, "{i}");
    }
}

#[tokio::test]
async fn integrations_require_login() {
    let (app, _) = common::test_app().await;
    assert_eq!(
        send(&app, common::get("/api/integrations")).await.0,
        StatusCode::UNAUTHORIZED
    );
}
