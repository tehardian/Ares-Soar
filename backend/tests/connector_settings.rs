//! Settings are shared rows, so each connector is changed by exactly one test, which resets it.
mod common;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{WAZUH_TOKEN, get_with, intel_mock, json_req, send, session_for};
use serde_json::{Value, json};

async fn put(app: &Router, c: &str, name: &str, body: Value) -> (StatusCode, Value) {
    let uri = format!("/api/settings/connectors/{name}");
    let (s, _, b) = send(app, json_req("PUT", &uri, Some(c), &body.to_string())).await;
    (s, b)
}
async fn ok(app: &Router, c: &str, name: &str, body: Value) -> Value {
    let (s, b) = put(app, c, name, body).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b
}
async fn reset(app: &Router, c: &str, name: &str) -> Value {
    ok(app, c, name, json!({ "enabled": true })).await;
    ok(app, c, name, json!({ "clear": true })).await
}
async fn post(app: &Router, c: &str, uri: &str) -> (StatusCode, Value) {
    let (s, _, b) = send(app, json_req("POST", uri, Some(c), "{}")).await;
    (s, b)
}
async fn test_conn(app: &Router, c: &str, name: &str) -> Value {
    let (s, b) = post(app, c, &format!("/api/settings/connectors/{name}/test")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b
}
async fn status(app: &Router, c: &str, name: &str) -> String {
    let (_, _, l) = send(app, get_with("/api/integrations", c)).await;
    let l = l.as_array().unwrap();
    let i = l.iter().find(|i| i["name"] == name).unwrap();
    i["status"].as_str().unwrap().to_string()
}
async fn leaked(st: &ares_backend::app::AppState, needle: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE details::text LIKE '%' || $1 || '%'")
        .bind(needle)
        .fetch_one(&st.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn admin_only() {
    let (app, st) = common::test_app().await;
    let (_, _, analyst) = session_for(&app, &st, "analyst").await;
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    let uri = "/api/settings/connectors";
    let (s, _, _) = send(&app, get_with(uri, &analyst)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = put(&app, &analyst, "thehive", json!({ "enabled": false })).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    for p in ["thehive/test", "wazuh/token"] {
        let (s, _) = post(&app, &analyst, &format!("{uri}/{p}")).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{p}");
    }
    let (s, _, b) = send(&app, get_with(uri, &admin)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["items"].as_array().unwrap().len(), 4);
    let (s, _) = put(&app, &admin, "otx", json!({ "enabled": false })).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn thehive_stored_settings_replace_env_as_a_whole() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    let b = reset(&app, &c, "thehive").await;
    assert_eq!(b["key_source"], "env");
    assert_eq!(test_conn(&app, &c, "thehive").await["status"], "ok");

    let mock = format!("http://{}/hive", intel_mock());
    // The key from .env never goes to an address typed into the UI.
    let (s, _) = put(
        &app,
        &c,
        "thehive",
        json!({ "base_url": "http://evil.example" }),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let form = json!({ "base_url": mock, "secret": "wrong-hive-key-1234" });
    let b = ok(&app, &c, "thehive", form).await;
    assert_eq!(
        (&b["key_source"], &b["key_last4"]),
        (&json!("ares"), &json!("1234"))
    );
    assert!(!b.to_string().contains("wrong-hive"));
    let t = test_conn(&app, &c, "thehive").await;
    assert!(
        t["error"].as_str().unwrap().contains("check the API key"),
        "{t}"
    );

    // Same rule for a stored key; other edits keep it.
    let (s, _) = put(
        &app,
        &c,
        "thehive",
        json!({ "base_url": "http://evil.example" }),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let b = ok(&app, &c, "thehive", json!({ "base_url": mock })).await;
    assert_eq!(b["key_source"], "ares");
    assert_eq!(b["health"], Value::Null, "cleared by an edit");

    let good = json!({ "base_url": mock, "secret": "k-hive" });
    ok(&app, &c, "thehive", good).await;
    assert_eq!(test_conn(&app, &c, "thehive").await["status"], "ok");
    let b = ok(&app, &c, "thehive", json!({ "enabled": false })).await;
    assert_eq!(b["health"]["status"], "ok", "the switch keeps the health");
    assert_eq!(status(&app, &c, "thehive").await, "disabled");
    let (s, _) = post(&app, &c, "/api/settings/connectors/thehive/test").await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);

    // A wrong service that answers 200 is not a success.
    let wrong = json!({ "base_url": format!("{mock}/nope"), "secret": "k-hive" });
    ok(&app, &c, "thehive", wrong).await;
    ok(&app, &c, "thehive", json!({ "enabled": true })).await;
    assert_eq!(test_conn(&app, &c, "thehive").await["status"], "error");

    assert_eq!(leaked(&st, "wrong-hive").await, 0);
    assert_eq!(reset(&app, &c, "thehive").await["key_source"], "env");
}

#[tokio::test]
async fn cortex_needs_a_safe_analyzer_id() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    reset(&app, &c, "cortex").await;
    let url = format!("http://{}/cortex", intel_mock());
    for a in ["", "../user", "a b"] {
        let f = json!({ "base_url": url, "secret": "k-cortex", "analyzer_id": a });
        let (s, _) = put(&app, &c, "cortex", f).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{a:?}");
    }
    let form = |a: &str| json!({ "base_url": url, "secret": "k-cortex", "analyzer_id": a });
    ok(&app, &c, "cortex", form("an-2")).await;
    let t = test_conn(&app, &c, "cortex").await;
    assert!(t["error"].as_str().unwrap().contains("404"), "{t}");
    let b = ok(&app, &c, "cortex", form("an-1")).await;
    assert_eq!(b["analyzer_id"], "an-1");
    assert_eq!(test_conn(&app, &c, "cortex").await["status"], "ok");
    reset(&app, &c, "cortex").await;
}

#[tokio::test]
async fn shuffle_url_is_a_secret() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    reset(&app, &c, "shuffle").await;
    let (s, _) = put(&app, &c, "shuffle", json!({ "secret": "webhook_abc" })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let origin = format!("http://{}", intel_mock());
    let b = ok(
        &app,
        &c,
        "shuffle",
        json!({ "secret": format!("{origin}/shuffle/hook") }),
    )
    .await;
    assert_eq!(b["base_url"], origin.as_str());
    assert!(!b.to_string().contains("shuffle/hook"));
    assert_eq!(test_conn(&app, &c, "shuffle").await["status"], "ok");
    assert_eq!(leaked(&st, "shuffle/hook").await, 0);
    reset(&app, &c, "shuffle").await;
}

#[tokio::test]
async fn wazuh_token_is_shown_once_and_replaces_env() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    reset(&app, &c, "wazuh").await;
    let alert = |token: &str| {
        let mut a: Value =
            serde_json::from_str(include_str!("fixtures/wazuh_sshd_bruteforce.json")).unwrap();
        a["id"] = json!(uuid::Uuid::new_v4().to_string());
        Request::post("/api/integrations/wazuh/alerts")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(a.to_string()))
            .unwrap()
    };
    assert_eq!(send(&app, alert(WAZUH_TOKEN)).await.0, StatusCode::CREATED);

    let (s, b) = post(&app, &c, "/api/settings/connectors/wazuh/token").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let token = b["token"].as_str().unwrap().to_string();
    assert_eq!(token.len(), 64);
    assert_eq!(send(&app, alert(&token)).await.0, StatusCode::CREATED);
    assert_eq!(
        send(&app, alert(WAZUH_TOKEN)).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (_, _, l) = send(&app, get_with("/api/settings/connectors", &c)).await;
    assert!(!l.to_string().contains(&token));
    assert_eq!(leaked(&st, &token).await, 0);

    ok(&app, &c, "wazuh", json!({ "enabled": false })).await;
    assert_eq!(status(&app, &c, "wazuh").await, "disabled");
    assert_eq!(
        send(&app, alert(&token)).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );

    reset(&app, &c, "wazuh").await;
    assert_eq!(send(&app, alert(WAZUH_TOKEN)).await.0, StatusCode::CREATED);
}
