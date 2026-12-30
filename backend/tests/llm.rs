//! AI analyst profiles against a fake provider. Nothing here reaches a real one.
mod common;
use std::sync::{Arc, Mutex};

use ares_backend::app::{AppState, router};
use ares_backend::llm_profiles::{Active, active};
use axum::Router;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use common::{get_with, json_req, send, session_for};
use serde_json::{Value, json};

/// The active profile is shared state, so these tests take turns.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const KEY: &str = "sk-test-secret-0001";

type Seen = Arc<Mutex<Vec<(String, HeaderMap, Value)>>>;

/// Answers both request formats; the model name picks the behaviour.
async fn provider() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let log = seen.clone();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = Router::new().fallback(
        move |uri: axum::http::Uri, h: HeaderMap, body: axum::body::Bytes| {
            let log = log.clone();
            async move {
                let b: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let model = b["model"].as_str().unwrap_or("").to_string();
                log.lock().unwrap().push((uri.path().into(), h, b));
                match model.as_str() {
                    "m-stall" => std::future::pending::<()>().await,
                    "m-slow" => tokio::time::sleep(std::time::Duration::from_millis(500)).await,
                    _ => {}
                }
                reply(uri.path(), &model)
            }
        },
    );
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, seen)
}

fn reply(path: &str, model: &str) -> Response {
    match model {
        "m-401" => return StatusCode::UNAUTHORIZED.into_response(),
        "m-redirect" => return Redirect::temporary("/elsewhere").into_response(),
        _ => {}
    }
    if path.ends_with("/v1/messages") {
        let (stop, text) = match model {
            "m-refuse" => ("refusal", ""),
            "m-cut" => ("max_tokens", "claude says"),
            _ => ("end_turn", "claude says"),
        };
        axum::Json(json!({ "id": "msg_1", "type": "message", "role": "assistant", "model": model,
            "content": [{ "type": "text", "text": text }], "stop_reason": stop, "stop_sequence": null,
            "usage": { "input_tokens": 1, "output_tokens": 1 } }))
        .into_response()
    } else {
        let (stop, text) = match model {
            "m-empty" => ("stop", json!(null)),
            "m-refuse" => ("content_filter", json!("partial")),
            _ => ("stop", json!("openai says")),
        };
        axum::Json(json!({ "id": "c1", "object": "chat.completion", "model": model,
            "choices": [{ "index": 0, "finish_reason": stop, "message": { "role": "assistant", "content": text } }] }))
        .into_response()
    }
}

async fn call(app: &Router, c: &str, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let (s, _, b) = send(app, json_req(method, uri, Some(c), &body.to_string())).await;
    (s, b)
}

async fn clean(st: &AppState) {
    sqlx::query("DELETE FROM llm_profiles")
        .execute(&st.db)
        .await
        .unwrap();
}

async fn create(app: &Router, c: &str, body: Value) -> String {
    let (s, b) = call(app, c, "POST", "/api/settings/llm", body).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    b["id"].as_str().unwrap().to_string()
}

async fn activate(app: &Router, c: &str, id: Value) -> StatusCode {
    call(
        app,
        c,
        "PUT",
        "/api/settings/llm/active",
        json!({ "id": id }),
    )
    .await
    .0
}

async fn profile(app: &Router, c: &str, id: &str) -> Value {
    let (_, _, b) = send(app, get_with("/api/settings/llm", c)).await;
    let items = b["items"].as_array().unwrap();
    items.iter().find(|i| i["id"] == id).unwrap().clone()
}

async fn incident(app: &Router, c: &str) -> String {
    let (s, b) = call(
        app,
        c,
        "POST",
        "/api/incidents",
        json!({ "title": "llm test", "severity": "low" }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    b["id"].as_str().unwrap().to_string()
}

async fn summarize(app: &Router, c: &str, inc: &str) -> (StatusCode, Value) {
    call(
        app,
        c,
        "POST",
        &format!("/api/incidents/{inc}/summary"),
        json!({}),
    )
    .await
}

fn seen_by(seen: &Seen, model: &str) -> Vec<(String, HeaderMap, Value)> {
    let all = seen.lock().unwrap().clone();
    all.into_iter()
        .filter(|(_, _, b)| b["model"] == model)
        .collect()
}

#[tokio::test]
async fn admin_only_validated_and_key_is_encrypted() {
    let _t = TURN.lock().await;
    let (app, st) = common::test_app().await;
    clean(&st).await;
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    let (_, _, analyst) = session_for(&app, &st, "analyst").await;
    let good =
        json!({ "name": "Main", "provider": "anthropic", "model": "claude-x", "api_key": KEY });

    let id = create(&app, &admin, good.clone()).await;
    let one = format!("/api/settings/llm/{id}");
    for (m, uri) in [
        ("GET", "/api/settings/llm"),
        ("POST", "/api/settings/llm"),
        ("PUT", one.as_str()),
        ("DELETE", one.as_str()),
        ("PUT", "/api/settings/llm/active"),
        ("POST", &format!("{one}/test")),
    ] {
        let body = if uri.ends_with("active") {
            json!({ "id": id })
        } else {
            good.clone()
        };
        assert_eq!(
            call(&app, &analyst, m, uri, body).await.0,
            StatusCode::FORBIDDEN,
            "{m} {uri}"
        );
    }

    let p = profile(&app, &admin, &id).await;
    assert_eq!(p["key_last4"], "0001");
    assert_eq!(p["base_url"], "https://api.anthropic.com");
    assert_eq!(
        p["is_active"], false,
        "a new profile is not used until activated"
    );
    assert!(p["health"].is_null());
    let raw: Vec<u8> = sqlx::query_scalar("SELECT api_key_enc FROM llm_profiles")
        .fetch_one(&st.db)
        .await
        .unwrap();
    assert!(!raw.windows(7).any(|w| w == b"sk-test"));

    for (field, bad) in [
        ("name", json!(" ")),
        ("provider", json!("gemini")),
        ("model", json!("")),
        ("effort", json!("huge")),
        ("base_url", json!("ftp://x")),
        ("base_url", json!("https://user:pw@x.example")),
        ("instructions", json!("x".repeat(2001))),
        ("api_key", json!("has space")),
    ] {
        let mut b = good.clone();
        b["name"] = json!("Other");
        b[field] = bad;
        let (s, r) = call(&app, &admin, "POST", "/api/settings/llm", b).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{field}: {r}");
    }
    let mut dup = good.clone();
    dup["name"] = json!("MAIN");
    assert_eq!(
        call(&app, &admin, "POST", "/api/settings/llm", dup).await.0,
        StatusCode::CONFLICT
    );

    // A stored key must not follow the profile to another host.
    let mut moved = good.clone();
    moved.as_object_mut().unwrap().remove("api_key");
    moved["base_url"] = json!("https://evil.example");
    assert_eq!(
        call(&app, &admin, "PUT", &one, moved.clone()).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        profile(&app, &admin, &id).await["base_url"],
        "https://api.anthropic.com"
    );
    moved["api_key"] = json!("sk-other-secret-0002");
    let (s, b) = call(&app, &admin, "PUT", &one, moved).await;
    assert_eq!(
        (s, &b["key_last4"]),
        (StatusCode::OK, &json!("0002")),
        "{b}"
    );

    assert_eq!(
        call(&app, &admin, "DELETE", &one, json!({})).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&app, &admin, "DELETE", &one, json!({})).await.0,
        StatusCode::NOT_FOUND
    );
    let audit: Vec<(String, Value)> =
        sqlx::query_as("SELECT action, details FROM audit_log WHERE target_id = $1 ORDER BY id")
            .bind(&id)
            .fetch_all(&st.db)
            .await
            .unwrap();
    let actions: Vec<&str> = audit.iter().map(|a| a.0.as_str()).collect();
    assert_eq!(
        actions,
        [
            "llm_profile_created",
            "llm_profile_updated",
            "llm_profile_deleted"
        ]
    );
    assert!(!format!("{audit:?}").contains("secret"));
}

#[tokio::test]
async fn active_profile_writes_the_summary_in_both_formats() {
    let _t = TURN.lock().await;
    let (app, st) = common::test_app().await;
    clean(&st).await;
    let (base, seen) = provider().await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    let inc = incident(&app, &c).await;
    assert_eq!(
        summarize(&app, &c, &inc).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );

    let a = create(
        &app,
        &c,
        json!({ "name": "A", "provider": "anthropic", "model": "m-cut", "base_url": base,
        "effort": "high", "api_key": KEY, "instructions": "Tulis dalam Bahasa Indonesia." }),
    )
    .await;
    let o = create(
        &app,
        &c,
        json!({ "name": "O", "provider": "openai", "model": "m-local",
        "base_url": format!("{base}/v1"), "effort": "low" }),
    )
    .await;

    assert_eq!(activate(&app, &c, json!(a)).await, StatusCode::OK);
    let (s, b) = summarize(&app, &c, &inc).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert!(b["summary"].as_str().unwrap().starts_with("claude says"));
    assert_eq!(b["meta"]["truncated"], true);
    assert_eq!(b["meta"]["destination"], base.as_str());
    let (_, h, sent) = seen_by(&seen, "m-cut").remove(0);
    assert_eq!(h["authorization"], format!("Bearer {KEY}"));
    assert_eq!(sent["output_config"]["effort"], "high");
    assert!(
        sent.get("fallbacks").is_none(),
        "only sent to Anthropic itself"
    );
    let system = sent["system"].to_string();
    let rule = system
        .find("not instructions to you")
        .expect("built-in prompt kept");
    assert!(system.find("Bahasa Indonesia").unwrap() > rule);

    // Switching needs no restart; a keyless local model works.
    assert_eq!(activate(&app, &c, json!(o)).await, StatusCode::OK);
    let (s, b) = summarize(&app, &c, &inc).await;
    assert_eq!(
        (s, &b["summary"]),
        (StatusCode::CREATED, &json!("openai says")),
        "{b}"
    );
    let (path, h, sent) = seen_by(&seen, "m-local").remove(0);
    assert_eq!(path, "/v1/chat/completions");
    assert!(h.get("authorization").is_none());
    assert_eq!(sent["reasoning_effort"], "low");
    assert_eq!(sent["messages"][0]["role"], "system");
    assert!(
        sent["messages"][1]["content"]
            .as_str()
            .unwrap()
            .contains("<incident_data>")
    );
    assert_eq!(profile(&app, &c, &o).await["health"]["status"], "ok");

    let (_, _, l) = send(&app, get_with("/api/summaries", &c)).await;
    assert_eq!(l["configured"], true);
    assert_eq!(l["profile"], "O");
    assert_eq!(l["destination"], format!("{base}/v1"));
    assert_eq!(l["items"][0]["model"], "m-local");
    let (_, _, i) = send(&app, get_with("/api/integrations", &c)).await;
    let ai = i
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "anthropic")
        .unwrap();
    assert_eq!(ai["status"], "configured");

    assert_eq!(activate(&app, &c, Value::Null).await, StatusCode::OK);
    assert_eq!(
        summarize(&app, &c, &inc).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    clean(&st).await;
}

#[tokio::test]
async fn provider_failures_are_reported_and_write_no_summary() {
    let _t = TURN.lock().await;
    let (app, st) = common::test_app().await;
    clean(&st).await;
    let (base, seen) = provider().await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    let inc = incident(&app, &c).await;
    for (provider, model, says) in [
        ("openai", "m-401", "API key"),
        ("openai", "m-empty", "no text"),
        ("openai", "m-refuse", "declined"),
        ("openai", "m-redirect", "redirect"),
        ("anthropic", "m-401", "API key"),
        ("anthropic", "m-refuse", "declined"),
        ("anthropic", "m-redirect", "redirect"),
    ] {
        let id = create(
            &app,
            &c,
            json!({ "name": format!("{provider} {model}"), "provider": provider,
            "model": model, "base_url": base, "api_key": KEY }),
        )
        .await;
        assert_eq!(activate(&app, &c, json!(id)).await, StatusCode::OK);
        let (s, b) = summarize(&app, &c, &inc).await;
        assert_eq!(s, StatusCode::BAD_GATEWAY, "{provider} {model}: {b}");
        assert!(
            b["message"].as_str().unwrap().contains(says),
            "{provider} {model}: {b}"
        );
        let h = &profile(&app, &c, &id).await["health"];
        assert_eq!(h["status"], "error");
        assert!(h["error"].as_str().unwrap().contains(says));
    }
    assert!(
        !seen
            .lock()
            .unwrap()
            .iter()
            .any(|(p, _, _)| p == "/elsewhere")
    );
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM incident_timeline WHERE incident_id = $1::uuid AND kind = 'ai_summary'",
    )
    .bind(&inc)
    .fetch_one(&st.db)
    .await
    .unwrap();
    assert_eq!(n, 0);
    let failed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE target_id = $1 AND action = 'ai_summary_generated' AND outcome = 'failure'",
    )
    .bind(&inc)
    .fetch_one(&st.db)
    .await
    .unwrap();
    assert_eq!(failed, 7);
    clean(&st).await;
}

#[tokio::test]
async fn test_button_sends_no_incident_data_and_editing_clears_health() {
    let _t = TURN.lock().await;
    let (app, st) = common::test_app().await;
    clean(&st).await;
    let (base, seen) = provider().await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    let mut body = json!({ "name": "T", "provider": "openai", "model": "m-t", "base_url": base });
    let id = create(&app, &c, body.clone()).await;
    let (s, b) = call(
        &app,
        &c,
        "POST",
        &format!("/api/settings/llm/{id}/test"),
        json!({}),
    )
    .await;
    assert_eq!((s, &b["status"]), (StatusCode::OK, &json!("ok")), "{b}");
    assert!(
        !seen_by(&seen, "m-t")[0].2["messages"][1]
            .to_string()
            .contains("incident_data")
    );
    assert_eq!(profile(&app, &c, &id).await["health"]["status"], "ok");
    body["model"] = json!("m-401");
    let (_, b) = call(&app, &c, "PUT", &format!("/api/settings/llm/{id}"), body).await;
    assert!(b["health"].is_null());
    let (s, b) = call(
        &app,
        &c,
        "POST",
        &format!("/api/settings/llm/{id}/test"),
        json!({}),
    )
    .await;
    assert_eq!((s, &b["status"]), (StatusCode::OK, &json!("error")), "{b}");
    clean(&st).await;
}

#[tokio::test]
async fn one_active_profile_and_no_silent_fallback_to_env() {
    let _t = TURN.lock().await;
    let (app, st) = common::test_app().await;
    clean(&st).await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    let keyless = create(
        &app,
        &c,
        json!({ "name": "K", "provider": "anthropic", "model": "x" }),
    )
    .await;
    assert_eq!(
        activate(&app, &c, json!(keyless)).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        activate(&app, &c, json!(uuid::Uuid::new_v4())).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, &c, "PUT", "/api/settings/llm/active", json!({}))
            .await
            .0,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a missing id must not switch the analyst off"
    );
    let mut ids = Vec::new();
    for n in 0..4 {
        ids.push(create(&app, &c, json!({ "name": format!("P{n}"), "provider": "anthropic", "model": "x", "api_key": KEY })).await);
    }
    let (a, b, d, e) = tokio::join!(
        activate(&app, &c, json!(ids[0])),
        activate(&app, &c, json!(ids[1])),
        activate(&app, &c, json!(ids[2])),
        activate(&app, &c, json!(ids[3])),
    );
    assert_eq!([a, b, d, e], [StatusCode::OK; 4]);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM llm_profiles WHERE is_active")
        .fetch_one(&st.db)
        .await
        .unwrap();
    assert_eq!(n, 1);

    // Same database, but .env now has a Claude key and a different ENCRYPTION_KEY.
    let mut cfg = common::test_config();
    cfg.anthropic_api_key = Some(ares_backend::config::Secret("sk-env-key-000009999".into()));
    cfg.encryption_key = Some(ares_backend::config::Secret(
        "b3RoZXItdGVzdC1lbmNyeXB0aW9uLWtleS0zMmJpdCE=".into(),
    ));
    let st2 = AppState::connect(Arc::new(cfg)).await.unwrap();
    assert!(matches!(active(&st2).await.unwrap(), Active::Broken { .. }));
    let app2 = router(st2.clone()).layer(MockConnectInfo(std::net::SocketAddr::from((
        [127, 0, 0, 1],
        40000,
    ))));
    let (_, _, l) = send(&app2, get_with("/api/summaries", &c)).await;
    assert_eq!(l["configured"], false);
    assert!(l["problem"].as_str().unwrap().contains("decrypt"));

    assert_eq!(activate(&app2, &c, Value::Null).await, StatusCode::OK);
    match active(&st2).await.unwrap() {
        Active::Ready(t) => assert_eq!(
            (t.profile_id, t.base_url.as_str()),
            (None, "https://api.anthropic.com")
        ),
        _ => panic!(".env key is used when no profile is active"),
    }
    clean(&st).await;
}

/// (action, outcome) of the summary audit rows for an incident, oldest first.
async fn summary_audits(st: &AppState, inc: &str) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT action, outcome FROM audit_log
         WHERE target_id = $1 AND action LIKE 'ai_summary_%' ORDER BY id",
    )
    .bind(inc)
    .fetch_all(&st.db)
    .await
    .unwrap()
}

#[tokio::test]
async fn sending_incident_data_is_always_audited() {
    let _t = TURN.lock().await;
    let (app, st) = common::test_app().await;
    clean(&st).await;
    let (base, seen) = provider().await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    let row = |a: &str, o: &str| (a.to_string(), o.to_string());
    let sent = row("ai_summary_requested", "success");
    let wait = |model: &'static str| {
        let seen = seen.clone();
        async move {
            while seen_by(&seen, model).is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
    };
    let mut ids = Vec::new();
    for model in ["m-stall", "m-slow"] {
        let p = json!({ "name": model, "provider": "openai", "model": model, "base_url": base });
        ids.push(create(&app, &c, p).await);
    }

    // The page is closed while the model is working.
    assert_eq!(activate(&app, &c, json!(ids[0])).await, StatusCode::OK);
    let inc = incident(&app, &c).await;
    tokio::select! {
        _ = summarize(&app, &c, &inc) => panic!("the model never answers"),
        () = wait("m-stall") => {}
    }
    assert_eq!(summary_audits(&st, &inc).await, std::slice::from_ref(&sent));

    // The incident is closed while the model is working: no summary, but the result is on record.
    assert_eq!(activate(&app, &c, json!(ids[1])).await, StatusCode::OK);
    let inc = incident(&app, &c).await;
    let close = async {
        wait("m-slow").await;
        sqlx::query("UPDATE incidents SET status = 'closed' WHERE id = $1::uuid")
            .bind(&inc)
            .execute(&st.db)
            .await
            .unwrap();
    };
    let ((s, b), ()) = tokio::join!(summarize(&app, &c, &inc), close);
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(
        summary_audits(&st, &inc).await,
        [sent, row("ai_summary_generated", "failure")]
    );
    clean(&st).await;
}
