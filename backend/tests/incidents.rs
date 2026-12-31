mod common;
use axum::Router;
use axum::http::StatusCode;
use common::{get_with, json_req, send, session_for};
use serde_json::{Value, json};

async fn create(app: &Router, c: &str, body: Value) -> (StatusCode, Value) {
    let (s, _, b) = send(
        app,
        json_req("POST", "/api/incidents", Some(c), &body.to_string()),
    )
    .await;
    (s, b)
}

async fn patch(app: &Router, c: &str, id: &str, body: Value) -> (StatusCode, Value) {
    let uri = format!("/api/incidents/{id}");
    let (s, _, b) = send(app, json_req("PATCH", &uri, Some(c), &body.to_string())).await;
    (s, b)
}

async fn detail(app: &Router, c: &str, id: &str) -> Value {
    send(app, get_with(&format!("/api/incidents/{id}"), c))
        .await
        .2
}

fn kinds(d: &Value) -> Vec<String> {
    d["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["kind"].as_str().unwrap().to_string())
        .collect()
}

async fn new_event(app: &Router, c: &str) -> String {
    let body = json!({
        "source": "test-inc", "source_event_id": uuid::Uuid::new_v4().to_string(),
        "occurred_at": "2026-12-07T01:02:03Z", "severity": "high", "category": "auth", "title": "x"
    });
    let (s, _, b) = send(
        app,
        json_req("POST", "/api/events", Some(c), &body.to_string()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    b["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn create_links_events_and_records_timeline_and_audit() {
    let (app, st) = common::test_app().await;
    let (_, name, c) = session_for(&app, &st, "analyst").await;
    let ev = new_event(&app, &c).await;
    let (s, inc) = create(&app, &c, json!({ "title": "Brute force on web-01", "severity": "high", "confidence": 70, "event_ids": [ev] })).await;
    assert_eq!(s, StatusCode::CREATED, "{inc}");
    assert_eq!(inc["status"], "open");
    assert!(inc["number"].as_i64().unwrap() > 0);
    assert_eq!(inc["created_by_username"], name);
    let id = inc["id"].as_str().unwrap();
    let d = detail(&app, &c, id).await;
    assert_eq!(kinds(&d), ["created", "event_linked"]);
    assert_eq!(d["events"][0]["id"], ev.as_str());
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'incident_created' AND target_id = $1",
    )
    .bind(id)
    .fetch_one(&st.db)
    .await
    .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn create_validates_input() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    for bad in [
        json!({ "title": "", "severity": "high" }),
        json!({ "title": "x", "severity": "info" }),
        json!({ "title": "x", "severity": "low", "confidence": 101 }),
        json!({ "title": "x", "severity": "low", "event_ids": [uuid::Uuid::new_v4()] }),
    ] {
        assert_eq!(
            create(&app, &c, bad.clone()).await.0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
}

#[tokio::test]
async fn read_only_can_read_but_not_write() {
    let (app, st) = common::test_app().await;
    let (_, _, a) = session_for(&app, &st, "analyst").await;
    let (_, _, r) = session_for(&app, &st, "read_only").await;
    let (_, inc) = create(&app, &a, json!({ "title": "x", "severity": "low" })).await;
    let id = inc["id"].as_str().unwrap();
    assert_eq!(
        create(&app, &r, json!({ "title": "x", "severity": "low" }))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        patch(&app, &r, id, json!({ "status": "investigating" }))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (s, _, _) = send(
        &app,
        json_req(
            "POST",
            &format!("/api/incidents/{id}/comments"),
            Some(&r),
            r#"{"body":"hi"}"#,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(
        send(&app, get_with("/api/incidents", &r)).await.0,
        StatusCode::OK
    );
    assert_eq!(detail(&app, &r, id).await["incident"]["id"], id);
}

#[tokio::test]
async fn status_machine_enforced() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let (_, inc) = create(&app, &c, json!({ "title": "x", "severity": "low" })).await;
    let id = inc["id"].as_str().unwrap();
    assert_eq!(
        patch(&app, &c, id, json!({ "status": "contained" }))
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        patch(&app, &c, id, json!({ "status": "closed" })).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        patch(&app, &c, id, json!({ "status": "bogus" })).await.0,
        StatusCode::BAD_REQUEST
    );
    let (s, b) = patch(&app, &c, id, json!({ "status": "investigating" })).await;
    assert_eq!(
        (s, b["status"].as_str()),
        (StatusCode::OK, Some("investigating"))
    );
    let (_, b) = patch(&app, &c, id, json!({ "status": "resolved" })).await;
    assert!(b["resolved_at"].is_string());
    let (_, b) = patch(&app, &c, id, json!({ "status": "investigating" })).await;
    assert!(b["resolved_at"].is_null(), "reopen clears resolved_at");
    patch(&app, &c, id, json!({ "status": "resolved" })).await;
    assert_eq!(
        patch(&app, &c, id, json!({ "status": "closed" })).await.0,
        StatusCode::OK
    );
    assert_eq!(
        patch(&app, &c, id, json!({ "severity": "high" })).await.0,
        StatusCode::CONFLICT
    );
    let (s, _, _) = send(
        &app,
        json_req(
            "POST",
            &format!("/api/incidents/{id}/comments"),
            Some(&c),
            r#"{"body":"late"}"#,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let d = detail(&app, &c, id).await;
    assert_eq!(
        kinds(&d).iter().filter(|k| *k == "status_changed").count(),
        5
    );
}

#[tokio::test]
async fn patch_fields_write_timeline_only_on_change() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let (_, inc) = create(
        &app,
        &c,
        json!({ "title": "x", "severity": "low", "confidence": 10 }),
    )
    .await;
    let id = inc["id"].as_str().unwrap();
    let (s, b) = patch(
        &app,
        &c,
        id,
        json!({ "severity": "critical", "confidence": null, "title": "renamed" }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(
        (
            b["severity"].as_str(),
            b["confidence"].is_null(),
            b["title"].as_str()
        ),
        (Some("critical"), true, Some("renamed"))
    );
    patch(&app, &c, id, json!({ "severity": "critical" })).await; // no-op
    patch(&app, &c, id, json!({})).await; // no-op
    let d = detail(&app, &c, id).await;
    assert_eq!(
        kinds(&d),
        [
            "created",
            "severity_changed",
            "confidence_changed",
            "title_changed"
        ]
    );
}

#[tokio::test]
async fn assignment_rules_and_filter() {
    let (app, st) = common::test_app().await;
    let (me, _, c) = session_for(&app, &st, "analyst").await;
    let (ro, _) = common::create_user(&st, "read_only").await;
    let (off, _) = common::create_user(&st, "analyst").await;
    sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
        .bind(off)
        .execute(&st.db)
        .await
        .unwrap();
    let (_, inc) = create(&app, &c, json!({ "title": "x", "severity": "low" })).await;
    let id = inc["id"].as_str().unwrap();
    for bad in [ro, off, uuid::Uuid::new_v4()] {
        assert_eq!(
            patch(&app, &c, id, json!({ "assignee_id": bad })).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let (s, b) = patch(&app, &c, id, json!({ "assignee_id": me })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["assignee_id"], me.to_string());
    let (_, _, mine) = send(&app, get_with("/api/incidents?assignee=me", &c)).await;
    assert!(
        mine["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == id)
    );
    let (_, b) = patch(&app, &c, id, json!({ "assignee_id": null })).await;
    assert!(b["assignee_id"].is_null());
    let (_, _, none) = send(&app, get_with("/api/incidents?assignee=none&limit=200", &c)).await;
    assert!(
        none["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["assignee_id"].is_null())
    );
    assert_eq!(
        kinds(&detail(&app, &c, id).await)
            .iter()
            .filter(|k| *k == "assigned")
            .count(),
        2
    );
}

#[tokio::test]
async fn comments_and_relinking() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let ev = new_event(&app, &c).await;
    let (_, inc) = create(&app, &c, json!({ "title": "x", "severity": "low" })).await;
    let id = inc["id"].as_str().unwrap();
    let uri = format!("/api/incidents/{id}/comments");
    assert_eq!(
        send(&app, json_req("POST", &uri, Some(&c), r#"{"body":"  "}"#))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(
            &app,
            json_req("POST", &uri, Some(&c), r#"{"body":"checked host"}"#)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let link = format!("/api/incidents/{id}/events");
    let body = json!({ "event_ids": [ev] }).to_string();
    assert_eq!(
        send(&app, json_req("POST", &link, Some(&c), &body)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, json_req("POST", &link, Some(&c), &body)).await.0,
        StatusCode::OK
    );
    let d = detail(&app, &c, id).await;
    assert_eq!(kinds(&d), ["created", "comment", "event_linked"]);
    assert_eq!(d["timeline"][1]["body"], "checked host");
    assert_eq!(d["events"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn list_filters_search_and_paginates() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let tag = uuid::Uuid::new_v4().simple().to_string();
    for t in [
        format!("{tag} 100% sure"),
        format!("{tag} plain"),
        format!("{tag} also plain"),
    ] {
        create(&app, &c, json!({ "title": t, "severity": "medium" })).await;
    }
    let (_, _, b) = send(&app, get_with(&format!("/api/incidents?q={tag}%25"), &c)).await;
    assert_eq!(
        b["items"].as_array().unwrap().len(),
        0,
        "% is literal, not a wildcard"
    );
    let (_, _, b) = send(
        &app,
        get_with(
            &format!("/api/incidents?q={}%20100%25", tag.to_uppercase()),
            &c,
        ),
    )
    .await;
    assert_eq!(b["items"].as_array().unwrap().len(), 1);
    let (_, _, p1) = send(
        &app,
        get_with(
            &format!("/api/incidents?q={tag}&status=open&severity=medium&limit=2"),
            &c,
        ),
    )
    .await;
    assert_eq!(p1["items"].as_array().unwrap().len(), 2);
    let next = p1["next_before"].as_str().unwrap();
    let (_, _, p2) = send(
        &app,
        get_with(&format!("/api/incidents?q={tag}&limit=2&before={next}"), &c),
    )
    .await;
    assert_eq!(p2["items"].as_array().unwrap().len(), 1);
    let (_, _, b) = send(
        &app,
        get_with(&format!("/api/incidents?q={tag}&status=closed"), &c),
    )
    .await;
    assert_eq!(b["items"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn stats_count_open_by_severity() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "read_only").await;
    let (_, _, a) = session_for(&app, &st, "analyst").await;
    create(&app, &a, json!({ "title": "x", "severity": "critical" })).await;
    let (s, _, b) = send(&app, get_with("/api/incidents/stats", &c)).await;
    assert_eq!(s, StatusCode::OK);
    for k in ["low", "medium", "high", "critical"] {
        assert!(b["open_by_severity"][k].is_i64(), "{b}");
    }
    assert!(b["open_by_severity"]["critical"].as_i64().unwrap() >= 1);
}

#[tokio::test]
async fn timeline_is_append_only() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    create(&app, &c, json!({ "title": "x", "severity": "low" })).await;
    assert!(
        sqlx::query("UPDATE incident_timeline SET body = 'x'")
            .execute(&st.db)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM incident_timeline")
            .execute(&st.db)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM incidents")
            .execute(&st.db)
            .await
            .is_err(),
        "app role cannot delete incidents"
    );
}

/// What the read-only role may open. The UI hides the rest (frontend/src/nav.ts); the server refuses it.
#[tokio::test]
async fn read_only_sees_incidents_but_not_the_analyst_pages() {
    let (app, st) = common::test_app().await;
    let (_, _, a) = session_for(&app, &st, "analyst").await;
    let (_, _, r) = session_for(&app, &st, "read_only").await;
    let (_, inc) = create(&app, &a, json!({ "title": "x", "severity": "low" })).await;
    let id = inc["id"].as_str().unwrap();
    for path in [
        "/api/events",
        "/api/events/stats",
        "/api/incidents",
        &format!("/api/incidents/{id}"),
        &format!("/api/incidents/{id}/analysis"),
        &format!("/api/incidents/{id}/playbook-runs"),
        "/api/playbooks",
        "/api/playbook-runs",
        "/api/metrics",
        "/api/graph",
        "/api/inventory/hosts",
        "/api/inventory/ips",
    ] {
        let (s, _, _) = send(&app, get_with(path, &r)).await;
        assert_eq!(s, StatusCode::OK, "{path}");
    }
    let no_such = uuid::Uuid::new_v4();
    for path in [
        "/api/summaries",
        "/api/intel/enrichments",
        "/api/evidence",
        &format!("/api/evidence/{no_such}/custody"),
        &format!("/api/evidence/{no_such}/download"),
        &format!("/api/incidents/{id}/evidence"),
        &format!("/api/incidents/{id}/responses"),
        &format!("/api/incidents/{id}/playbook-targets"),
        "/api/response/playbooks",
        "/api/response/actions",
        "/api/response/allowlist",
        "/api/integrations",
        "/api/settings/auto-incidents",
        "/api/settings/auto-incidents/preview?enabled=true&min_severity=high&window_minutes=60&max_per_hour=20",
        "/api/audit",
        "/api/users",
    ] {
        let (s, _, _) = send(&app, get_with(path, &r)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}");
        if path != "/api/users" {
            let (s, _, _) = send(&app, get_with(path, &a)).await;
            assert_ne!(s, StatusCode::FORBIDDEN, "analyst: {path}");
        }
    }
}
