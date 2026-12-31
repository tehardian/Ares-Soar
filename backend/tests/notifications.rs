//! Notifications against a fake Telegram; the tests drive the sender by hand.
mod common;
use std::sync::{Arc, Mutex};

use ares_backend::app::{AppState, router};
use ares_backend::notifications::{deliver, recover};
use ares_backend::playbook_runner::advance;
use axum::Router;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect};
use common::{get_with, json_req, public_ip, send, session_for};
use serde_json::{Value, json};
use uuid::Uuid;

/// Channels and the queue are shared state, so these tests take turns.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const URI: &str = "/api/settings/notifications";
const TOKEN: &str = "123456:TEST-secret_token_abcdefghijk";

struct Lab {
    app: Router,
    st: AppState,
    admin: String,
    /// (path, body) of every request the fake Telegram got.
    seen: Arc<Mutex<Vec<(String, Value)>>>,
    /// What it answers.
    answer: Arc<Mutex<u16>>,
}

async fn clean(st: &AppState) {
    for q in [
        "DELETE FROM notification_channels",
        "DELETE FROM llm_profiles",
        "UPDATE playbook_runs SET status = 'cancelled' WHERE status IN ('queued', 'running', 'waiting_approval')",
    ] {
        sqlx::query(q).execute(&st.db).await.unwrap();
    }
}

async fn lab() -> Lab {
    let mut st = common::test_state().await;
    clean(&st).await;
    let seen: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
    let answer = Arc::new(Mutex::new(200));
    let (log, say) = (seen.clone(), answer.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    st.notify.telegram = format!("http://{}", l.local_addr().unwrap());
    st.notify.slack = st.notify.telegram.clone();
    st.notify.jira = Some(st.notify.telegram.clone());
    let fake = Router::new().fallback(move |uri: axum::http::Uri, h: HeaderMap, body: axum::body::Bytes| {
        let mut b = serde_json::from_slice(&body).unwrap_or(Value::Null);
        if let (Some(a), Some(o)) = (h.get("authorization"), b.as_object_mut()) {
            o.insert("auth".into(), a.to_str().unwrap().into());
        }
        log.lock().unwrap().push((uri.path().into(), b));
        let path = uri.path().to_string();
        let code = *say.lock().unwrap();
        async move {
            match code {
                // Jira.
                200 if path == "/rest/api/3/issue" => (
                    StatusCode::CREATED,
                    axum::Json(json!({ "id": "1", "key": "SOC-7" })),
                )
                    .into_response(),
                200 if path.ends_with("/comment") => StatusCode::CREATED.into_response(),
                200 if path == "/rest/api/3/project/SOC" => axum::Json(json!({ "key": "SOC",
                    "issueTypes": [{ "name": "Task", "subtask": false }, { "name": "Sub", "subtask": true }] }))
                .into_response(),
                // Accepts the request and never answers.
                999 => std::future::pending().await,
                307 => Redirect::temporary("/elsewhere").into_response(),
                429 => (
                    StatusCode::TOO_MANY_REQUESTS,
                    axum::Json(json!({ "ok": false, "parameters": { "retry_after": 900 } })),
                )
                    .into_response(),
                // The real service may echo anything; ARES must not repeat it.
                c => (
                    StatusCode::from_u16(c).unwrap(),
                    axum::Json(json!({ "ok": c == 200, "description": TOKEN })),
                )
                    .into_response(),
            }
        }
    });
    tokio::spawn(async move { axum::serve(l, fake).await.unwrap() });
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 40000));
    let app = router(st.clone()).layer(MockConnectInfo(addr));
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    Lab {
        app,
        st,
        admin,
        seen,
        answer,
    }
}

fn form(patch: Value) -> Value {
    let mut f = json!({ "name": "Phone", "kind": "telegram", "chat_id": "42", "secret": TOKEN,
        "enabled": true, "events": ["approval_waiting", "playbook_failed", "verification_failed"],
        "include_details": false, "lang": "en", "max_per_hour": 20 });
    for (k, v) in patch.as_object().unwrap() {
        f[k] = v.clone();
    }
    f
}

impl Lab {
    async fn call(&self, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
        let r = json_req(method, uri, Some(&self.admin), &body.to_string());
        let (s, _, b) = send(&self.app, r).await;
        (s, b)
    }
    async fn ok(&self, method: &str, uri: &str, body: Value) -> Value {
        let (s, b) = self.call(method, uri, body).await;
        assert!(s.is_success(), "{method} {uri}: {s} {b}");
        b
    }
    async fn channel(&self, patch: Value) -> String {
        let c = self.ok("POST", URI, form(patch)).await;
        c["id"].as_str().unwrap().into()
    }
    async fn data(&self) -> Value {
        send(&self.app, get_with(URI, &self.admin)).await.2
    }
    async fn incident(&self, ip: &str) -> String {
        let ev = json!({ "source": "test-notify", "source_event_id": Uuid::new_v4().to_string(),
            "occurred_at": "2026-12-31T01:00:00Z", "severity": "high", "category": "auth",
            "title": "ssh brute force", "host": "lab-1", "src_ip": ip, "raw": {} });
        let e = self.ok("POST", "/api/events", ev).await;
        let body = json!({ "title": "see http://evil.test @all\nnow", "severity": "high", "event_ids": [e["id"]] });
        let i = self.ok("POST", "/api/incidents", body).await;
        i["id"].as_str().unwrap().into()
    }
    /// A new block request; returns (action, incident, address).
    async fn block(&self) -> (String, String, String) {
        let ip = public_ip(9);
        let inc = self.incident(&ip).await;
        let allow = json!({ "target": format!("{ip}/32"), "note": "lab" });
        self.ok("POST", "/api/response/allowlist", allow).await;
        let uri = format!("/api/incidents/{inc}/responses");
        let body = json!({ "playbook": "block-ip", "target": ip });
        let a = self.ok("POST", &uri, body).await;
        (a["id"].as_str().unwrap().into(), inc, ip)
    }
    async fn send_all(&self) {
        while deliver(&self.st).await.unwrap() {}
    }
    /// As if the waiting time of every queued message had passed.
    async fn skip_wait(&self) {
        self.sql("UPDATE notifications SET next_at = now() WHERE status = 'queued'")
            .await;
    }
    async fn sql(&self, q: &'static str) {
        sqlx::query(q).execute(&self.st.db).await.unwrap();
    }
    fn texts(&self) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .map(|(_, b)| b["text"].as_str().unwrap_or_default().to_string())
            .collect()
    }
    fn say(&self, code: u16) {
        *self.answer.lock().unwrap() = code;
    }
}

#[tokio::test]
async fn a_waiting_block_is_announced_once_without_details() {
    let _t = TURN.lock().await;
    let l = lab().await;
    l.channel(json!({})).await;
    let (_, inc, ip) = l.block().await;
    // Refused as a duplicate, so it announces nothing.
    let uri = format!("/api/incidents/{inc}/responses");
    let body = json!({ "playbook": "block-ip", "target": ip });
    assert_eq!(l.call("POST", &uri, body).await.0, StatusCode::CONFLICT);
    l.send_all().await;
    let n: i64 = sqlx::query_scalar("SELECT number::bigint FROM incidents WHERE id = $1::uuid")
        .bind(&inc)
        .fetch_one(&l.st.db)
        .await
        .unwrap();
    assert_eq!(
        l.texts(),
        [format!(
            "ARES: waiting for approval\nINC-{n}, severity high\nBlock an IP (simulation)\nDecide in ARES, Response Center."
        )]
    );
    let (path, body) = l.seen.lock().unwrap()[0].clone();
    assert_eq!(path, format!("/bot{TOKEN}/sendMessage"));
    assert_eq!(body["chat_id"], "42");
    assert!(body.get("parse_mode").is_none());
    let d = l.data().await;
    assert_eq!(d["recent"][0]["status"], "sent");
    assert_eq!(d["items"][0]["health"]["status"], "ok");
    clean(&l.st).await;
}

#[tokio::test]
async fn details_are_a_choice_and_harmless() {
    let _t = TURN.lock().await;
    let l = lab().await;
    l.channel(json!({ "include_details": true, "lang": "id" }))
        .await;
    let (_, _, ip) = l.block().await;
    l.send_all().await;
    let t = l.texts().remove(0);
    assert!(t.starts_with("ARES: menunggu persetujuan\n"), "{t}");
    assert!(t.contains("see http[:]//evil.test (at)all now\n"), "{t}");
    assert!(t.contains(&format!("Blokir IP (simulasi): {ip}")), "{t}");
    clean(&l.st).await;
}

#[tokio::test]
async fn only_chosen_events_and_enabled_channels() {
    let _t = TURN.lock().await;
    let l = lab().await;
    l.channel(json!({ "events": ["playbook_failed"] })).await;
    let id = l.channel(json!({ "name": "Off", "enabled": false })).await;
    let (action, inc, _) = l.block().await;
    // Without a model the AI step fails, and with it the playbook.
    let pb = json!({ "name": format!("pb {}", Uuid::new_v4()), "steps": [{ "type": "ai_summary" }], "enabled": true });
    let pb = l.ok("POST", "/api/playbooks", pb).await;
    let uri = format!("/api/incidents/{inc}/playbook-runs");
    l.ok("POST", &uri, json!({ "playbook_id": pb["id"] })).await;
    while advance(&l.st).await.unwrap() {}
    l.send_all().await;
    let t = l.texts();
    assert_eq!(t.len(), 1, "{t:?}");
    assert!(t[0].starts_with("ARES: a playbook failed\n"), "{t:?}");

    // A request decided before its message went out is no longer worth a message.
    let on = format!("{URI}/{id}/enabled");
    l.ok("PUT", &on, json!({ "enabled": true })).await;
    let (second, _, _) = l.block().await;
    for a in [&action, &second] {
        let uri = format!("/api/response/actions/{a}/reject");
        l.ok("POST", &uri, json!({ "note": "" })).await;
    }
    l.send_all().await;
    assert_eq!(l.texts().len(), 1);
    assert_eq!(l.data().await["recent"][0]["error"], "already decided");

    // Switching off drops what is waiting.
    l.block().await;
    l.ok("PUT", &on, json!({ "enabled": false })).await;
    l.send_all().await;
    assert_eq!(l.texts().len(), 1);
    let d = l.data().await;
    assert_eq!(d["recent"][0]["error"], "the channel was switched off");
    clean(&l.st).await;
}

#[tokio::test]
async fn a_failed_verification_is_announced() {
    let _t = TURN.lock().await;
    let l = lab().await;
    l.channel(json!({})).await;
    let (action, _, ip) = l.block().await;
    // The simulated block silently does nothing for this one address.
    let owner = sqlx::PgPool::connect(l.st.config.migration_database_url.expose())
        .await
        .unwrap();
    let run = async |q: String| {
        sqlx::raw_sql(sqlx::AssertSqlSafe(q))
            .execute(&owner)
            .await
            .unwrap()
    };
    run(format!(
        "CREATE OR REPLACE FUNCTION test_lose_block() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END';
         CREATE TRIGGER test_lose_block BEFORE INSERT ON simulated_blocklist FOR EACH ROW
         WHEN (host(NEW.target) = '{ip}') EXECUTE FUNCTION test_lose_block()"
    ))
    .await;
    let other = session_for(&l.app, &l.st, "admin").await.2;
    let uri = format!("/api/response/actions/{action}/approve");
    let r = json_req("POST", &uri, Some(&other), r#"{"note":""}"#);
    let (s, _, b) = send(&l.app, r).await;
    run(
        "DROP TRIGGER test_lose_block ON simulated_blocklist; DROP FUNCTION test_lose_block()"
            .into(),
    )
    .await;
    assert_eq!(
        (s, &b["status"]),
        (StatusCode::OK, &json!("verification_failed")),
        "{b}"
    );
    l.send_all().await;
    let t = l.texts();
    assert_eq!(t.len(), 1, "{t:?}");
    assert!(t[0].starts_with("ARES: verification failed\n"), "{t:?}");
    clean(&l.st).await;
}

#[tokio::test]
async fn failures_are_retried_only_when_that_can_help() {
    let _t = TURN.lock().await;
    let l = lab().await;
    l.channel(json!({})).await;
    l.block().await;
    l.block().await;
    l.say(500);
    l.send_all().await;
    // One try, then the whole channel waits.
    assert_eq!(l.seen.lock().unwrap().len(), 1);
    let d = l.data().await;
    assert_eq!(d["items"][0]["health"]["error"], "Telegram: HTTP 500");
    l.say(429);
    l.skip_wait().await;
    l.send_all().await;
    let far: bool = sqlx::query_scalar(
        "SELECT bool_and(next_at > now() + interval '14 minutes') FROM notifications WHERE status = 'queued'")
        .fetch_one(&l.st.db).await.unwrap();
    assert!(far, "the wait Telegram asked for is respected");
    // Five tries in all, then it is final.
    l.say(500);
    for _ in 0..12 {
        l.skip_wait().await;
        l.send_all().await;
    }
    assert_eq!(l.seen.lock().unwrap().len(), 10);
    let d = l.data().await;
    assert!(
        d["recent"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["status"] == "failed" && n["attempts"] == 5)
    );

    for (code, error) in [
        (401, "Telegram: HTTP 401, check the bot token"),
        (400, "Telegram: HTTP 400, check the chat ID"),
        (307, "Telegram: HTTP 307"),
    ] {
        l.seen.lock().unwrap().clear();
        l.say(code);
        l.block().await;
        l.send_all().await;
        assert_eq!(
            l.seen.lock().unwrap().len(),
            1,
            "no second try and no redirect"
        );
        let d = l.data().await;
        assert_eq!(
            (&d["recent"][0]["status"], &d["recent"][0]["error"]),
            (&json!("failed"), &json!(error))
        );
    }
    clean(&l.st).await;
}

#[tokio::test]
async fn restart_age_and_hourly_limit() {
    let _t = TURN.lock().await;
    let l = lab().await;
    l.channel(json!({ "max_per_hour": 2 })).await;
    l.block().await;
    l.sql("UPDATE notifications SET status = 'sending', attempts = 1")
        .await;
    l.send_all().await;
    assert!(l.texts().is_empty());
    recover(&l.st).await.unwrap();
    l.send_all().await;
    assert_eq!(l.texts().len(), 1);

    l.block().await;
    l.sql(
        "UPDATE notifications SET created_at = now() - interval '25 hours' WHERE status = 'queued'",
    )
    .await;
    l.send_all().await;
    assert_eq!(l.texts().len(), 1, "a day old is too old");

    for _ in 0..4 {
        l.block().await;
    }
    l.send_all().await;
    assert_eq!(l.texts().len(), 2);
    l.sql("UPDATE notifications SET sent_at = sent_at - interval '61 minutes'")
        .await;
    l.send_all().await;
    let t = l.texts();
    assert_eq!(t.len(), 3);
    assert!(
        t[2].starts_with("ARES: 3 notifications were held back"),
        "{t:?}"
    );
    clean(&l.st).await;
}

#[tokio::test]
async fn settings_rules_roles_and_secrecy() {
    let _t = TURN.lock().await;
    let l = lab().await;
    for role in ["analyst", "read_only"] {
        let c = session_for(&l.app, &l.st, role).await.2;
        assert_eq!(
            send(&l.app, get_with(URI, &c)).await.0,
            StatusCode::FORBIDDEN
        );
        let r = json_req("POST", URI, Some(&c), &form(json!({})).to_string());
        assert_eq!(send(&l.app, r).await.0, StatusCode::FORBIDDEN);
    }
    for bad in [
        json!({ "secret": "nope" }),
        json!({ "secret": null }),
        json!({ "chat_id": "https://evil.test" }),
        json!({ "events": [] }),
        json!({ "events": ["other"] }),
        json!({ "kind": "fax" }),
        json!({ "max_per_hour": 0 }),
        json!({ "name": " " }),
    ] {
        let (s, _) = l.call("POST", URI, form(bad.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let status = async || {
        let b = send(&l.app, get_with("/api/integrations", &l.admin))
            .await
            .2;
        let i = b
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["name"] == "telegram")
            .cloned();
        i.unwrap()["status"].as_str().unwrap().to_string()
    };
    assert_eq!(status().await, "not_configured");
    let id = l.channel(json!({ "enabled": false })).await;
    assert_eq!(status().await, "disabled");
    assert_eq!(
        l.call("POST", URI, form(json!({}))).await.0,
        StatusCode::CONFLICT
    );
    // Left empty, the token stays.
    let one = format!("{URI}/{id}");
    let b = l
        .ok(
            "PUT",
            &one,
            form(json!({ "secret": "", "chat_id": "@my_channel" })),
        )
        .await;
    assert_eq!(b["secret_readable"], true);
    assert_eq!(status().await, "configured");
    let test = format!("{one}/test");
    assert_eq!(l.ok("POST", &test, json!({})).await["status"], "ok");
    l.say(403);
    let b = l.ok("POST", &test, json!({})).await;
    assert!(b["error"].as_str().unwrap().contains("press Start"), "{b}");
    assert_eq!(
        l.seen.lock().unwrap().last().unwrap().1["chat_id"],
        "@my_channel"
    );

    let audit: String = sqlx::query_scalar(
        "SELECT string_agg(details::text, '') FROM audit_log WHERE target_id = $1",
    )
    .bind(&id)
    .fetch_one(&l.st.db)
    .await
    .unwrap();
    for text in [l.data().await.to_string(), audit, b.to_string()] {
        assert!(
            !text.contains(&TOKEN[..12]) && !text.contains("secret_token"),
            "{text}"
        );
    }
    assert_eq!(
        l.call("DELETE", &one, json!({})).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        l.call("DELETE", &one, json!({})).await.0,
        StatusCode::NOT_FOUND
    );
    clean(&l.st).await;
}

const HOOK: &str = "https://hooks.slack.com/services/T000/B000/SECRETsecret";
const JIRA_TOKEN: &str = "ATATT-secret_token-0001";

fn slack(patch: Value) -> Value {
    let mut f = json!({ "name": "Team", "kind": "slack", "secret": HOOK });
    for (k, v) in patch.as_object().unwrap() {
        f[k] = v.clone();
    }
    form(f)
}

fn jira(patch: Value) -> Value {
    let mut f = json!({ "name": "Tickets", "kind": "jira", "secret": JIRA_TOKEN,
        "site": "https://Example.atlassian.net/", "email": "soc@example.test", "project": "soc", "issue_type": "Task" });
    for (k, v) in patch.as_object().unwrap() {
        f[k] = v.clone();
    }
    form(f)
}

#[tokio::test]
async fn slack_gets_escaped_text_at_its_webhook() {
    let _t = TURN.lock().await;
    let l = lab().await;
    for bad in ["https://evil.test/services/T/B/x", TOKEN] {
        let (s, _) = l.call("POST", URI, slack(json!({ "secret": bad }))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let c = l
        .ok("POST", URI, slack(json!({ "include_details": true })))
        .await;
    // Telegram is on too: each service gets its own copy.
    l.channel(json!({})).await;
    let (_, inc, _) = l.block().await;
    sqlx::query(
        "UPDATE incidents SET title = '<!channel> & <http://evil.test|ok>' WHERE id = $1::uuid",
    )
    .bind(&inc)
    .execute(&l.st.db)
    .await
    .unwrap();
    l.send_all().await;
    let seen = l.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    let (_, b) = seen
        .iter()
        .find(|(p, _)| p == "/services/T000/B000/SECRETsecret")
        .unwrap();
    let t = b["text"].as_str().unwrap();
    assert!(
        t.contains("&lt;!channel&gt; &amp; &lt;http[:]//evil.test|ok&gt;"),
        "{t}"
    );
    let test = format!("{URI}/{}/test", c["id"].as_str().unwrap());
    l.say(404);
    let b = l.ok("POST", &test, json!({})).await;
    assert_eq!(
        b["error"],
        "Slack: HTTP 404, check the webhook URL and its channel"
    );
    assert!(!l.data().await.to_string().contains("SECRETs"));
    clean(&l.st).await;
}

#[tokio::test]
async fn jira_keeps_one_issue_per_incident() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let c = l.ok("POST", URI, jira(json!({}))).await;
    assert_eq!(
        c["config"],
        json!({ "site": "example", "email": "soc@example.test", "project": "SOC", "issue_type": "Task" })
    );
    let (action, inc, _) = l.block().await;
    l.send_all().await;
    let (path, b) = l.seen.lock().unwrap()[0].clone();
    assert_eq!(path, "/rest/api/3/issue");
    assert!(b["auth"].as_str().unwrap().starts_with("Basic "));
    let f = &b["fields"];
    assert_eq!(
        (&f["project"]["key"], &f["issuetype"]["name"]),
        (&json!("SOC"), &json!("Task"))
    );
    let summary = f["summary"].as_str().unwrap();
    assert!(
        summary.starts_with("ARES: waiting for approval, INC-"),
        "{summary}"
    );
    assert_eq!(f["description"]["content"].as_array().unwrap().len(), 4);
    let detail = send(&l.app, get_with(&format!("/api/incidents/{inc}"), &l.admin))
        .await
        .2;
    assert!(
        detail.to_string().contains("created Jira issue SOC-7"),
        "{detail}"
    );

    // The same incident again: a comment. Only its kind matters here, so the row is written directly.
    let again = "INSERT INTO notifications (channel_id, event, subject_id, incident_id)
                 SELECT id, 'verification_failed', $1::uuid, $2::uuid FROM notification_channels";
    sqlx::query(again)
        .bind(&action)
        .bind(&inc)
        .execute(&l.st.db)
        .await
        .unwrap();
    l.send_all().await;
    let (path, b) = l.seen.lock().unwrap()[1].clone();
    assert_eq!(path, "/rest/api/3/issue/SOC-7/comment");
    assert_eq!(b["body"]["type"], "doc");
    clean(&l.st).await;
}

#[tokio::test]
async fn an_uncertain_jira_issue_is_not_created_twice() {
    let _t = TURN.lock().await;
    let l = lab().await;
    l.ok("POST", URI, jira(json!({}))).await;
    l.block().await;
    l.say(503);
    l.send_all().await;
    assert_eq!(
        l.data().await["recent"][0]["status"],
        "queued",
        "surely not created"
    );
    l.say(502);
    l.skip_wait().await;
    l.send_all().await;
    assert_eq!(l.data().await["recent"][0]["status"], "unknown");
    // No answer at all, up to the 10 s limit.
    l.say(999);
    l.block().await;
    l.send_all().await;
    assert_eq!(l.data().await["recent"][0]["status"], "unknown");
    // Cut off by a restart.
    l.say(200);
    l.block().await;
    l.sql("UPDATE notifications SET status = 'sending' WHERE status = 'queued'")
        .await;
    recover(&l.st).await.unwrap();
    l.skip_wait().await;
    l.send_all().await;
    assert_eq!(l.data().await["recent"][0]["status"], "unknown");
    assert_eq!(l.seen.lock().unwrap().len(), 3);
    clean(&l.st).await;
}

#[tokio::test]
async fn jira_settings_and_test() {
    let _t = TURN.lock().await;
    let l = lab().await;
    for bad in [
        json!({ "site": "evil.test" }),
        json!({ "email": "nobody" }),
        json!({ "project": "../x" }),
        json!({ "issue_type": "" }),
        json!({ "secret": "with space" }),
    ] {
        let (s, _) = l.call("POST", URI, jira(bad.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let c = l.ok("POST", URI, jira(json!({}))).await;
    let one = format!("{URI}/{}", c["id"].as_str().unwrap());
    // A stored token never goes to a site it was not entered for, and a channel keeps its kind.
    let moved = jira(json!({ "secret": null, "site": "other" }));
    assert_eq!(l.call("PUT", &one, moved).await.0, StatusCode::BAD_REQUEST);
    let other = slack(json!({}));
    assert_eq!(l.call("PUT", &one, other).await.0, StatusCode::NOT_FOUND);
    let test = format!("{one}/test");
    assert_eq!(l.ok("POST", &test, json!({})).await["status"], "ok");
    assert_eq!(
        l.seen.lock().unwrap()[0].0,
        "/rest/api/3/project/SOC",
        "creates nothing"
    );
    for kind in ["Sub", "Bug"] {
        l.ok(
            "PUT",
            &one,
            jira(json!({ "secret": null, "issue_type": kind })),
        )
        .await;
        let b = l.ok("POST", &test, json!({})).await;
        assert!(
            b["error"].as_str().unwrap().contains("no such issue type"),
            "{b}"
        );
    }
    l.say(401);
    let b = l.ok("POST", &test, json!({})).await;
    assert_eq!(b["error"], "Jira: HTTP 401, check the email and API token");
    assert!(!l.data().await.to_string().contains("ATATT"));
    clean(&l.st).await;
}
