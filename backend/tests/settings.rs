mod common;
use std::sync::Arc;

use axum::Router;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::StatusCode;
use common::{get_with, json_req, public_ip, send, session_for};
use serde_json::{Value, json};

async fn put(app: &Router, c: &str, name: &str, body: Value) -> (StatusCode, Value) {
    let (s, _, b) = send(
        app,
        json_req(
            "PUT",
            &format!("/api/settings/intel/{name}"),
            Some(c),
            &body.to_string(),
        ),
    )
    .await;
    (s, b)
}

async fn test_conn(app: &Router, c: &str, name: &str) -> Value {
    let (s, _, b) = send(
        app,
        json_req(
            "POST",
            &format!("/api/settings/intel/{name}/test"),
            Some(c),
            "{}",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b
}

fn item<'a>(b: &'a Value, name: &str) -> &'a Value {
    b["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == name)
        .unwrap()
}

async fn reset(app: &Router, c: &str) {
    for p in ["virustotal", "otx", "abuseipdb"] {
        let (s, b) = put(
            app,
            c,
            p,
            json!({ "clear_key": true, "enabled": true, "base_url": null }),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }
}

#[tokio::test]
async fn settings_are_admin_only_and_hide_short_keys() {
    let (app, st) = common::test_app().await;
    let (_, _, analyst) = session_for(&app, &st, "analyst").await;
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    let (s, _, _) = send(&app, get_with("/api/settings/intel", &analyst)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(
        put(&app, &analyst, "otx", json!({ "enabled": false }))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (s, _, b) = send(&app, get_with("/api/settings/intel", &admin)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["encryption_ready"], true);
    assert_eq!(b["items"].as_array().unwrap().len(), 3);
    assert!(
        !b.to_string().contains("k-vt"),
        "a 4-char env key must not be shown, even as last4"
    );
    assert_eq!(
        put(&app, &admin, "shodan", json!({ "enabled": true }))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

/// Everything that mutates the shared provider settings runs in this one test, then restores them.
#[tokio::test]
async fn stored_key_overrides_env_is_encrypted_and_can_be_cleared() {
    let (app, st) = common::test_app().await;
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    reset(&app, &admin).await;

    let (s, b) = put(
        &app,
        &admin,
        "virustotal",
        json!({ "api_key": "wrong-key-0123456789" }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["key_source"], "ares");
    assert_eq!(b["key_last4"], "6789");
    assert!(!b.to_string().contains("wrong-key"));
    let raw: Vec<u8> = sqlx::query_scalar(
        "SELECT api_key_enc FROM integration_settings WHERE name = 'virustotal'",
    )
    .fetch_one(&st.db)
    .await
    .unwrap();
    assert!(
        !raw.windows(9).any(|w| w == b"wrong-key"),
        "stored encrypted"
    );
    let leaked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE details::text LIKE '%wrong-key%'")
            .fetch_one(&st.db)
            .await
            .unwrap();
    assert_eq!(leaked, 0);

    // The stored key wins over the env key ("k-vt"), so the mock rejects it.
    let t = test_conn(&app, &admin, "virustotal").await;
    assert_eq!(t["status"], "error", "{t}");
    assert!(t["error"].as_str().unwrap().contains("API key"));
    let (_, _, b) = send(&app, get_with("/api/settings/intel", &admin)).await;
    assert_eq!(item(&b, "virustotal")["health"]["status"], "error");

    let (_, b) = put(&app, &admin, "virustotal", json!({ "clear_key": true })).await;
    assert_eq!(b["key_source"], "env");
    assert_eq!(test_conn(&app, &admin, "virustotal").await["status"], "ok");

    let (_, b) = put(&app, &admin, "otx", json!({ "enabled": false })).await;
    assert_eq!(b["enabled"], false);
    let ip = public_ip(1);
    let (_, _, l) = send(
        &app,
        json_req(
            "POST",
            "/api/intel/lookup",
            Some(&admin),
            &json!({ "ip": ip }).to_string(),
        ),
    )
    .await;
    let otx = l["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["provider"] == "otx")
        .unwrap();
    assert_eq!(otx["status"], "disabled");
    assert_eq!(common::intel_hits("otx", &ip), 0);

    for bad in ["ftp://x.example", "https://x.example/?a=1", "not a url"] {
        assert_eq!(
            put(&app, &admin, "abuseipdb", json!({ "base_url": bad }))
                .await
                .0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'integration_settings_updated' AND target_id = 'virustotal'",
    )
    .fetch_one(&st.db)
    .await
    .unwrap();
    assert!(n >= 2);
    address_change_needs_the_key(&app, &st, &admin).await;
    reset(&app, &admin).await;
}

/// Runs inside the test that owns the shared settings.
async fn address_change_needs_the_key(app: &Router, st: &ares_backend::app::AppState, c: &str) {
    let evil = "http://evil.example";
    let set = |b: Value| put(app, c, "abuseipdb", b);
    // The .env key stays with the .env address, also when a removal is combined with an address.
    for b in [
        json!({ "base_url": evil }),
        json!({ "base_url": evil, "clear_key": true }),
    ] {
        assert_eq!(set(b).await.0, StatusCode::BAD_REQUEST);
    }
    let own = "https://own.example";
    let (s, b) = set(json!({ "base_url": own, "api_key": "stored-key-0123456789" })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["base_url"], own);
    for u in [json!(evil), Value::Null] {
        assert_eq!(
            set(json!({ "base_url": u })).await.0,
            StatusCode::BAD_REQUEST,
            "a stored key does not follow an address change"
        );
    }
    let (s, b) = set(json!({ "base_url": own })).await;
    assert_eq!((s, &b["key_source"]), (StatusCode::OK, &json!("ares")));
    // Removing the key removes its address.
    let (_, b) = set(json!({ "clear_key": true })).await;
    assert_eq!(b["key_source"], "env");
    assert_eq!(b["base_url_overridden"], false);
    // A row saved before this rule existed: its address is ignored for the .env key.
    sqlx::query("UPDATE integration_settings SET base_url = $1 WHERE name = 'abuseipdb'")
        .bind(evil)
        .execute(&st.db)
        .await
        .unwrap();
    let (_, _, b) = send(app, get_with("/api/settings/intel", c)).await;
    assert_ne!(item(&b, "abuseipdb")["base_url"], evil);
    assert_eq!(test_conn(app, c, "abuseipdb").await["status"], "ok");
}

#[tokio::test]
async fn without_encryption_key_keys_cannot_be_stored() {
    let st = common::test_state().await;
    let mut cfg = (*st.config).clone();
    cfg.encryption_key = None;
    let st = ares_backend::app::AppState {
        config: Arc::new(cfg),
        ..st
    };
    let app = ares_backend::app::router(st.clone()).layer(MockConnectInfo(
        std::net::SocketAddr::from(([127, 0, 0, 1], 40000)),
    ));
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    let (s, _, b) = send(&app, get_with("/api/settings/intel", &admin)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["encryption_ready"], false);
    let (s, _) = put(
        &app,
        &admin,
        "abuseipdb",
        json!({ "api_key": "some-key-0123456789" }),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}
