mod common;

use axum::Router;
use axum::http::StatusCode;
use common::{get_with, json_req, public_ip, send, session_for};
use serde_json::{Value, json};

async fn post(app: &Router, c: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let (s, _, b) = send(app, json_req("POST", uri, Some(c), &body.to_string())).await;
    (s, b)
}

/// An open incident with one linked event whose source is `ip`.
async fn incident_with(app: &Router, c: &str, ip: &str) -> String {
    let ev = json!({
        "source": "test-response", "source_event_id": uuid::Uuid::new_v4().to_string(),
        "occurred_at": "2026-12-18T01:00:00Z", "severity": "high", "category": "auth",
        "title": "ssh brute force", "host": "lab-1", "src_ip": ip, "raw": {}
    });
    let (s, e) = post(app, c, "/api/events", ev).await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let body = json!({ "title": "brute force", "severity": "high", "event_ids": [e["id"]] });
    let (s, inc) = post(app, c, "/api/incidents", body).await;
    assert_eq!(s, StatusCode::CREATED, "{inc}");
    inc["id"].as_str().unwrap().to_string()
}

async fn allow(app: &Router, admin: &str, target: &str) -> i64 {
    let (s, b) = post(
        app,
        admin,
        "/api/response/allowlist",
        json!({ "target": target, "note": "lab" }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    b["id"].as_i64().unwrap()
}

async fn request(app: &Router, c: &str, inc: &str, target: &str) -> (StatusCode, Value) {
    post(
        app,
        c,
        &format!("/api/incidents/{inc}/responses"),
        json!({ "playbook": "block-ip", "target": target }),
    )
    .await
}

async fn act(app: &Router, c: &str, id: &str, verb: &str) -> (StatusCode, Value) {
    post(
        app,
        c,
        &format!("/api/response/actions/{id}/{verb}"),
        json!({ "note": "ok" }),
    )
    .await
}

async fn blocked(st: &ares_backend::app::AppState, ip: &str) -> bool {
    sqlx::query_scalar("SELECT exists(SELECT 1 FROM simulated_blocklist WHERE target = $1::inet)")
        .bind(ip)
        .fetch_one(&st.db)
        .await
        .unwrap()
}

fn failed(b: &Value) -> Vec<String> {
    b["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["passed"] == false)
        .map(|c| c["name"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn allowlist_is_admin_managed_and_readable() {
    let (app, st) = common::test_app().await;
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    let (_, _, analyst) = session_for(&app, &st, "analyst").await;
    let (_, _, ro) = session_for(&app, &st, "read_only").await;
    let ip = public_ip(7);
    let (s, _) = post(
        &app,
        &analyst,
        "/api/response/allowlist",
        json!({ "target": format!("{ip}/32") }),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // A bare "10" would become the classful 10.0.0.0/8 in Postgres.
    for bad in [
        "not-a-cidr",
        "0.0.0.0/0",
        "45.0.0.0/8",
        "2001:db8::/32",
        "10",
        "224",
    ] {
        let (s, _) = post(
            &app,
            &admin,
            "/api/response/allowlist",
            json!({ "target": bad }),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let id = allow(&app, &admin, &format!("{ip}/32")).await;
    let (s, _, b) = send(&app, get_with("/api/response/allowlist", &ro)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b["items"].as_array().unwrap().iter().any(|i| i["id"] == id));
    let (s, _, _) = send(
        &app,
        json_req(
            "DELETE",
            &format!("/api/response/allowlist/{id}"),
            Some(&admin),
            "",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _, b) = send(&app, get_with("/api/response/playbooks", &ro)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["items"][0]["id"], "block-ip");
}

#[tokio::test]
async fn policy_denies_unlisted_or_unrelated_targets() {
    let (app, st) = common::test_app().await;
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let ip = public_ip(66);
    let inc = incident_with(&app, &c, &ip).await;

    let (s, b) = request(&app, &c, &inc, &ip).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(b["error"], "policy_denied");
    assert_eq!(failed(&b), ["target_allowlisted"]);
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'response_denied' AND target_id = $1",
    )
    .bind(&inc)
    .fetch_one(&st.db)
    .await
    .unwrap();
    assert_eq!(n, 1);

    let other = public_ip(66);
    allow(&app, &admin, &format!("{other}/32")).await;
    let (s, b) = request(&app, &c, &inc, &other).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(failed(&b), ["target_on_incident"]);

    let (s, _) = post(
        &app,
        &c,
        &format!("/api/incidents/{inc}/responses"),
        json!({ "playbook": "block-ip", "target": ip, "mode": "live" }),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "live mode does not exist");
    let (_, _, ro) = session_for(&app, &st, "read_only").await;
    assert_eq!(request(&app, &ro, &inc, &ip).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn own_infrastructure_is_protected_even_if_allowlisted() {
    let (app, st) = common::test_app().await;
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let inc = incident_with(&app, &c, "127.0.0.1").await;
    let (s, _) = post(
        &app,
        &admin,
        "/api/response/allowlist",
        json!({ "target": "127.0.0.1/32" }),
    )
    .await;
    assert!(s == StatusCode::CREATED || s == StatusCode::CONFLICT);
    let (s, b) = request(&app, &c, &inc, "127.0.0.1").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(failed(&b), ["target_not_protected"]);
}

#[tokio::test]
async fn approved_dry_run_is_verified_then_rolled_back() {
    let (app, st) = common::test_app().await;
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    let (_, _, admin2) = session_for(&app, &st, "admin").await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let ip = public_ip(66);
    let inc = incident_with(&app, &c, &ip).await;
    allow(&app, &admin, &format!("{ip}/32")).await;

    let (s, a) = request(&app, &c, &inc, &ip).await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    assert_eq!(a["status"], "pending_approval");
    assert_eq!(a["mode"], "dry_run");
    let id = a["id"].as_str().unwrap().to_string();
    assert_eq!(
        request(&app, &c, &inc, &ip).await.0,
        StatusCode::CONFLICT,
        "one active action per target"
    );
    assert!(!blocked(&st, &ip).await, "nothing runs before approval");

    assert_eq!(act(&app, &c, &id, "approve").await.0, StatusCode::FORBIDDEN);
    let (s, a) = act(&app, &admin, &id, "approve").await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["status"], "verified");
    assert_eq!(a["result"]["simulated"], true);
    assert_eq!(a["verification"]["passed"], true);
    assert!(blocked(&st, &ip).await);
    assert_eq!(
        act(&app, &admin2, &id, "approve").await.0,
        StatusCode::CONFLICT
    );

    assert_eq!(
        act(&app, &c, &id, "rollback").await.0,
        StatusCode::FORBIDDEN,
        "lifting containment is an admin decision"
    );
    let (s, a) = act(&app, &admin2, &id, "rollback").await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["status"], "rolled_back");
    assert!(!blocked(&st, &ip).await);
    assert_eq!(
        act(&app, &admin2, &id, "rollback").await.0,
        StatusCode::CONFLICT
    );

    let (s, _, d) = send(&app, get_with(&format!("/api/incidents/{inc}"), &c)).await;
    assert_eq!(s, StatusCode::OK);
    let n = d["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["kind"] == "response")
        .count();
    assert_eq!(n, 3, "requested, executed, rolled back");
    let (_, _, l) = send(
        &app,
        get_with(&format!("/api/incidents/{inc}/responses"), &c),
    )
    .await;
    assert_eq!(l["items"][0]["id"], id.as_str());
    assert_eq!(
        request(&app, &c, &inc, &ip).await.0,
        StatusCode::CREATED,
        "rollback frees the target"
    );
}

#[tokio::test]
async fn approver_must_be_another_admin_and_policy_is_rechecked() {
    let (app, st) = common::test_app().await;
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    let (_, _, admin2) = session_for(&app, &st, "admin").await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let ip = public_ip(66);
    let inc = incident_with(&app, &c, &ip).await;
    let entry = allow(&app, &admin, &format!("{ip}/32")).await;

    let (_, a) = request(&app, &admin, &inc, &ip).await;
    let id = a["id"].as_str().unwrap().to_string();
    let (s, b) = act(&app, &admin, &id, "approve").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(failed(&b), ["approver_not_requester"]);

    send(
        &app,
        json_req(
            "DELETE",
            &format!("/api/response/allowlist/{entry}"),
            Some(&admin),
            "",
        ),
    )
    .await;
    let (s, b) = act(&app, &admin2, &id, "approve").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(failed(&b), ["target_allowlisted"]);
    assert!(!blocked(&st, &ip).await);

    let (s, a) = act(&app, &admin2, &id, "reject").await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["status"], "rejected");
    let (_, _, l) = send(
        &app,
        get_with("/api/response/actions?status=rejected", &admin2),
    )
    .await;
    assert!(
        l["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == id.as_str())
    );
}
