//! Playbooks end to end: the tests drive the runner by hand. Nothing here reaches a real service.
mod common;
use std::sync::{Arc, Mutex};

use ares_backend::app::AppState;
use ares_backend::playbook_runner::{advance, recover};
use axum::Router;
use axum::http::StatusCode;
use common::{get_with, intel_hits, json_req, public_ip, send, session_for};
use serde_json::{Value, json};
use uuid::Uuid;

/// The queue and the active AI profile are shared state, so these tests take turns.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Lab {
    app: Router,
    st: AppState,
    admin: String,
    analyst: String,
    analyst_id: Uuid,
    /// (what the fake model answers, how often it was asked). Empty answers are an HTTP error.
    model: Arc<Mutex<(String, usize)>>,
}

async fn sql(st: &AppState, q: &'static str, arg: &str) {
    sqlx::query(q).bind(arg).execute(&st.db).await.unwrap();
}

/// Other test files expect no active profile, and no test may find another's runs in the queue.
async fn clean(st: &AppState) {
    for q in [
        "DELETE FROM llm_profiles",
        "UPDATE playbook_runs SET status = 'cancelled' WHERE status IN ('queued', 'running', 'waiting_approval')",
    ] {
        sqlx::query(q).execute(&st.db).await.unwrap();
    }
}

async fn lab() -> Lab {
    let (app, st) = common::test_app().await;
    clean(&st).await;
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    let (analyst_id, _, analyst) = session_for(&app, &st, "analyst").await;
    let model = Arc::new(Mutex::new((String::new(), 0)));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let m = model.clone();
    let fake = Router::new().fallback(move || {
        let m = m.clone();
        async move {
            let mut m = m.lock().unwrap();
            m.1 += 1;
            if m.0.is_empty() {
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            }
            Ok(axum::Json(
                json!({ "model": "fake-1", "choices": [{ "index": 0,
                "finish_reason": "stop", "message": { "role": "assistant", "content": m.0 } }] }),
            ))
        }
    });
    tokio::spawn(async move { axum::serve(l, fake).await.unwrap() });
    let lab = Lab {
        app,
        st,
        admin,
        analyst,
        analyst_id,
        model,
    };
    let p = json!({ "name": "Fake", "provider": "openai", "model": "fake", "base_url": base });
    let p = lab.ok("POST", &lab.admin, "/api/settings/llm", p).await;
    let body = json!({ "id": p["id"] });
    lab.ok("PUT", &lab.admin, "/api/settings/llm/active", body)
        .await;
    lab
}

impl Lab {
    async fn call(&self, method: &str, c: &str, uri: &str, body: Value) -> (StatusCode, Value) {
        let (s, _, b) = send(&self.app, json_req(method, uri, Some(c), &body.to_string())).await;
        (s, b)
    }

    async fn ok(&self, method: &str, c: &str, uri: &str, body: Value) -> Value {
        let (s, b) = self.call(method, c, uri, body).await;
        assert!(s.is_success(), "{method} {uri}: {s} {b}");
        b
    }

    /// An open incident of severity high with one event from `ip`.
    async fn incident(&self, ip: &str) -> String {
        let ev = json!({ "source": "test-playbook", "source_event_id": Uuid::new_v4().to_string(),
            "occurred_at": "2026-12-30T01:00:00Z", "severity": "high", "category": "auth",
            "title": "ssh brute force", "host": "lab-1", "src_ip": ip, "raw": {} });
        let e = self.ok("POST", &self.analyst, "/api/events", ev).await;
        let body = json!({ "title": "brute force", "severity": "high", "event_ids": [e["id"]] });
        let i = self.ok("POST", &self.analyst, "/api/incidents", body).await;
        i["id"].as_str().unwrap().into()
    }

    async fn allow(&self, ip: &str) {
        let body = json!({ "target": format!("{ip}/32"), "note": "lab" });
        self.ok("POST", &self.admin, "/api/response/allowlist", body)
            .await;
    }

    async fn playbook(&self, steps: Value) -> String {
        let body =
            json!({ "name": format!("pb {}", Uuid::new_v4()), "steps": steps, "enabled": true });
        let p = self.ok("POST", &self.admin, "/api/playbooks", body).await;
        p["id"].as_str().unwrap().into()
    }

    async fn try_start(&self, inc: &str, pb: &str, target: Option<&str>) -> (StatusCode, Value) {
        let uri = format!("/api/incidents/{inc}/playbook-runs");
        let body = json!({ "playbook_id": pb, "target": target });
        self.call("POST", &self.analyst, &uri, body).await
    }

    async fn start(&self, inc: &str, pb: &str, target: Option<&str>) -> String {
        let (s, b) = self.try_start(inc, pb, target).await;
        assert_eq!(
            (s, &b["status"]),
            (StatusCode::CREATED, &json!("queued")),
            "{b}"
        );
        b["id"].as_str().unwrap().into()
    }

    /// Runs everything that can run, then returns this run.
    async fn drive(&self, run: &str) -> Value {
        while advance(&self.st).await.unwrap() {}
        self.run(run).await
    }

    async fn run(&self, run: &str) -> Value {
        let (_, _, b) = send(
            &self.app,
            get_with("/api/playbook-runs?limit=200", &self.analyst),
        )
        .await;
        let items = b["items"].as_array().unwrap();
        items.iter().find(|r| r["id"] == run).unwrap().clone()
    }

    async fn count(&self, q: &'static str, arg: &str) -> i64 {
        sqlx::query_scalar(q)
            .bind(arg)
            .fetch_one(&self.st.db)
            .await
            .unwrap()
    }

    async fn actions(&self, inc: &str) -> i64 {
        let q = "SELECT count(*) FROM response_actions WHERE incident_id = $1::uuid";
        self.count(q, inc).await
    }

    fn says(&self, text: &str) {
        self.model.lock().unwrap().0 = text.into();
    }

    fn asked(&self) -> usize {
        self.model.lock().unwrap().1
    }
}

/// "done done waiting" for a run's steps.
fn states(run: &Value) -> String {
    let s = run["steps"].as_array().unwrap().iter();
    s.map(|s| s["status"].as_str().unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}

fn verdict(v: &str) -> Value {
    json!({ "type": "condition", "field": "verdict", "at_least": v })
}

fn severity(v: &str) -> Value {
    json!({ "type": "condition", "field": "severity", "at_least": v })
}

fn block(target: &str) -> Value {
    json!({ "type": "block_ip", "target": target })
}

#[tokio::test]
async fn only_admins_change_playbooks_and_only_writers_run_them() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let (_, _, ro) = session_for(&l.app, &l.st, "read_only").await;
    let name = format!("pb {}", Uuid::new_v4());
    let body = |steps: Value, on: bool| json!({ "name": name, "steps": steps, "enabled": on });
    let good = json!([severity("high")]);
    for c in [&l.analyst, &ro] {
        let (s, _) = l
            .call("POST", c, "/api/playbooks", body(good.clone(), true))
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    let (s, _) = l
        .call("POST", &l.admin, "/api/playbooks", body(json!([]), true))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let p = l
        .ok("POST", &l.admin, "/api/playbooks", body(good.clone(), true))
        .await;
    let id = p["id"].as_str().unwrap().to_string();
    let (s, _) = l
        .call("POST", &l.admin, "/api/playbooks", body(good.clone(), true))
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let uri = format!("/api/playbooks/{id}");
    let archive = format!("{uri}/archive");
    assert_eq!(
        l.call("PUT", &l.analyst, &uri, body(good.clone(), true))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        l.call("POST", &l.analyst, &archive, json!({})).await.0,
        StatusCode::FORBIDDEN
    );

    let inc = l.incident(&public_ip(1)).await;
    let runs = format!("/api/incidents/{inc}/playbook-runs");
    let start = json!({ "playbook_id": id });
    assert_eq!(
        l.call("POST", &ro, &runs, start.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    // Turned off, then archived.
    l.ok("PUT", &l.admin, &uri, body(good.clone(), false)).await;
    assert_eq!(l.try_start(&inc, &id, None).await.0, StatusCode::CONFLICT);
    l.ok("PUT", &l.admin, &uri, body(good, true)).await;
    let run = l.start(&inc, &id, None).await;
    // One unfinished run per playbook and incident.
    assert_eq!(l.try_start(&inc, &id, None).await.0, StatusCode::CONFLICT);
    for verb in ["retry", "cancel"] {
        let uri = format!("/api/playbook-runs/{run}/{verb}");
        assert_eq!(
            l.call("POST", &ro, &uri, json!({})).await.0,
            StatusCode::FORBIDDEN
        );
    }
    l.ok("POST", &l.admin, &archive, json!({})).await;
    // The run goes on from its own copy.
    assert_eq!(l.drive(&run).await["status"], "completed");
    assert_eq!(l.try_start(&inc, &id, None).await.0, StatusCode::NOT_FOUND);
    let q = "SELECT count(*) FROM audit_log WHERE target_id = $1 AND outcome = 'success'
             AND action IN ('playbook_created', 'playbook_updated', 'playbook_archived')";
    assert_eq!(l.count(q, &id).await, 4);
    sql(
        &l.st,
        "UPDATE incidents SET status = 'closed' WHERE id = $1::uuid",
        &inc,
    )
    .await;
    let other = l.playbook(json!([severity("high")])).await;
    assert_eq!(
        l.try_start(&inc, &other, None).await.0,
        StatusCode::CONFLICT
    );
    clean(&l.st).await;
}

#[tokio::test]
async fn a_full_run_waits_for_a_second_person() {
    let _t = TURN.lock().await;
    let l = lab().await;
    l.says("A summary.");
    let ip = public_ip(66);
    let inc = l.incident(&ip).await;
    let pb = l
        .playbook(json!([
            { "type": "enrich" }, verdict("malicious"), { "type": "ai_summary" },
            { "type": "shuffle" }, block("chosen"), severity("low")
        ]))
        .await;
    // The target is checked before anything runs.
    assert_eq!(
        l.try_start(&inc, &pb, None).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        l.try_start(&inc, &pb, Some(&ip)).await.0,
        StatusCode::CONFLICT
    );
    l.allow(&ip).await;
    let uri = format!("/api/incidents/{inc}/playbook-targets");
    let (_, _, b) = send(&l.app, get_with(&uri, &l.analyst)).await;
    assert_eq!(b["items"], json!([ip]));

    let run = l.start(&inc, &pb, Some(&ip)).await;
    let r = l.drive(&run).await;
    assert_eq!(states(&r), "done done done done waiting pending", "{r}");
    assert_eq!(r["status"], "waiting_approval");
    assert_eq!(r["steps"][0]["result"]["ips"][0]["verdict"], "malicious");
    assert_eq!(r["steps"][3]["result"]["execution_id"], "ex-1");

    // The starter is the requester, even as an admin, so someone else has to approve.
    sql(
        &l.st,
        "UPDATE users SET role = 'admin' WHERE id = $1::uuid",
        &l.analyst_id.to_string(),
    )
    .await;
    let action = r["steps"][4]["action_id"].as_str().unwrap();
    let approve = format!("/api/response/actions/{action}/approve");
    let (s, b) = l.call("POST", &l.analyst, &approve, json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(l.drive(&run).await["status"], "waiting_approval");
    l.ok("POST", &l.admin, &approve, json!({})).await;
    let r = l.drive(&run).await;
    assert_eq!(
        (states(&r).as_str(), &r["status"]),
        ("done done done done done done", &json!("completed"))
    );
    assert!(r["ended_at"].is_string());

    let q =
        "SELECT count(*) FROM incident_timeline WHERE incident_id = $1::uuid AND kind = 'playbook'";
    assert_eq!(l.count(q, &inc).await, 2);
    let q =
        "SELECT count(*) FROM audit_log WHERE target_id = $1 AND action = 'playbook_step_started'";
    assert_eq!(l.count(q, &run).await, 6);
    clean(&l.st).await;
}

#[tokio::test]
async fn a_rejected_block_and_an_unmet_condition_stop_the_run() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let ip = public_ip(1);
    l.allow(&ip).await;
    let inc = l.incident(&ip).await;
    let pb = l
        .playbook(json!([block("chosen"), { "type": "shuffle" }]))
        .await;
    let run = l.start(&inc, &pb, Some(&ip)).await;
    let r = l.drive(&run).await;
    let action = r["steps"][0]["action_id"].as_str().unwrap();
    let uri = format!("/api/response/actions/{action}/reject");
    l.ok("POST", &l.admin, &uri, json!({ "note": "no" })).await;
    let r = l.drive(&run).await;
    assert_eq!(
        (states(&r).as_str(), &r["status"]),
        ("stopped pending", &json!("stopped"))
    );

    for step in [severity("critical"), verdict("suspicious")] {
        let pb = l
            .playbook(json!([{ "type": "enrich" }, step, block("chosen")]))
            .await;
        let run = l.start(&inc, &pb, Some(&ip)).await;
        let r = l.drive(&run).await;
        assert_eq!(
            (states(&r).as_str(), &r["status"]),
            ("done stopped pending", &json!("stopped"))
        );
    }
    assert_eq!(l.actions(&inc).await, 1);
    // No lookup yet: the verdict is not known, which is not the same as harmless.
    let fresh = l.incident(&public_ip(1)).await;
    let pb = l.playbook(json!([verdict("suspicious")])).await;
    let run = l.start(&fresh, &pb, None).await;
    assert_eq!(l.drive(&run).await["status"], "failed");
    clean(&l.st).await;
}

#[tokio::test]
async fn the_ai_may_pick_the_target_or_nothing() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let ip = public_ip(1);
    l.allow(&ip).await;
    let inc = l.incident(&ip).await;
    let pb = l.playbook(json!([block("ai")])).await;
    let answer = |d: &str, t: Value| {
        json!({ "decision": d, "target": t, "reason": "REASON-X", "confidence": "low", "events": [1] })
            .to_string()
    };
    l.says(&answer("none", json!(null)));
    let run = l.start(&inc, &pb, None).await;
    let r = l.drive(&run).await;
    assert_eq!(
        (&r["status"], l.actions(&inc).await),
        (&json!("stopped"), 0)
    );
    l.says(&answer("propose", json!(ip)));
    let run = l.start(&inc, &pb, None).await;
    let r = l.drive(&run).await;
    assert_eq!(
        (&r["status"], l.actions(&inc).await),
        (&json!("waiting_approval"), 1)
    );
    assert_eq!(r["steps"][0]["result"]["target"], json!(ip));
    clean(&l.st).await;
}

#[tokio::test]
async fn a_failed_step_is_retried_without_repeating_the_others() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let ip = public_ip(66);
    let inc = l.incident(&ip).await;
    let pb = l
        .playbook(json!([{ "type": "shuffle" }, { "type": "ai_summary" }, severity("low")]))
        .await;
    let run = l.start(&inc, &pb, None).await;
    let r = l.drive(&run).await;
    assert_eq!(
        (states(&r).as_str(), &r["status"]),
        ("done failed pending", &json!("failed"))
    );
    assert!(
        r["steps"][1]["error"]
            .as_str()
            .unwrap()
            .contains("AI analyst failed")
    );
    // Edits do not reach a run that has started.
    let body = json!({ "name": format!("pb {}", Uuid::new_v4()), "steps": [block("ai")], "enabled": true });
    l.ok("PUT", &l.admin, &format!("/api/playbooks/{pb}"), body)
        .await;
    l.says("A summary.");
    let retry = format!("/api/playbook-runs/{run}/retry");
    // Someone else could approve what their own retry asks for, so only the starter may retry.
    assert_eq!(
        l.call("POST", &l.admin, &retry, json!({})).await.0,
        StatusCode::CONFLICT
    );
    l.ok("POST", &l.analyst, &retry, json!({})).await;
    let r = l.drive(&run).await;
    assert_eq!(
        (states(&r).as_str(), &r["status"]),
        ("done done done", &json!("completed"))
    );
    assert_eq!(
        (&r["steps"][0]["attempts"], &r["steps"][1]["attempts"]),
        (&json!(1), &json!(2))
    );
    assert_eq!(
        l.call("POST", &l.analyst, &retry, json!({})).await.0,
        StatusCode::CONFLICT
    );
    let q = "SELECT count(*) FROM incident_timeline WHERE incident_id = $1::uuid AND kind = 'connector'";
    assert_eq!(l.count(q, &inc).await, 1);
    clean(&l.st).await;
}

#[tokio::test]
async fn a_restart_marks_the_step_and_repeats_nothing() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let ip = public_ip(66);
    let inc = l.incident(&ip).await;
    let pb = l.playbook(json!([{ "type": "enrich" }])).await;
    let run = l.start(&inc, &pb, None).await;
    // As a crash leaves it: the step was taken and never finished.
    sql(
        &l.st,
        "UPDATE playbook_runs SET status = 'running' WHERE id = $1::uuid",
        &run,
    )
    .await;
    sql(
        &l.st,
        "UPDATE playbook_run_steps SET status = 'running' WHERE run_id = $1::uuid",
        &run,
    )
    .await;
    recover(&l.st).await.unwrap();
    let r = l.drive(&run).await;
    assert_eq!(
        (states(&r).as_str(), &r["status"]),
        ("interrupted", &json!("failed"))
    );
    assert_eq!(intel_hits("otx", &ip), 0);
    l.ok(
        "POST",
        &l.analyst,
        &format!("/api/playbook-runs/{run}/retry"),
        json!({}),
    )
    .await;
    assert_eq!(l.drive(&run).await["status"], "completed");
    assert_eq!(intel_hits("otx", &ip), 1);
    clean(&l.st).await;
}

#[tokio::test]
async fn workers_never_take_the_same_step() {
    let _t = TURN.lock().await;
    let l = lab().await;
    l.says("A summary.");
    let pb = l
        .playbook(json!([{ "type": "ai_summary" }, { "type": "ai_summary" }]))
        .await;
    let mut runs = Vec::new();
    for _ in 0..4 {
        let inc = l.incident(&public_ip(1)).await;
        runs.push(l.start(&inc, &pb, None).await);
    }
    let work = || async { while advance(&l.st).await.unwrap() {} };
    tokio::join!(work(), work(), work());
    for r in &runs {
        let r = l.drive(r).await;
        assert_eq!(states(&r), "done done");
        assert_eq!(r["steps"][0]["attempts"], 1);
    }
    assert_eq!(l.asked(), 8);
    clean(&l.st).await;
}

#[tokio::test]
async fn rights_incident_and_allowlist_are_checked_at_every_step() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let me = l.analyst_id.to_string();
    let restore = "UPDATE users SET is_active = true, role = 'analyst' WHERE id = $1::uuid";
    for (n, change) in [
        "UPDATE users SET is_active = false WHERE id = $1::uuid",
        "UPDATE users SET role = 'read_only' WHERE id = $1::uuid",
        "UPDATE incidents SET status = 'closed' WHERE id = $1::uuid",
        "DELETE FROM response_allowlist WHERE target = $1::cidr",
    ]
    .into_iter()
    .enumerate()
    {
        let ip = public_ip(1);
        l.allow(&ip).await;
        let inc = l.incident(&ip).await;
        let pb = l.playbook(json!([severity("low"), block("chosen")])).await;
        let run = l.start(&inc, &pb, Some(&ip)).await;
        assert!(advance(&l.st).await.unwrap());
        sql(&l.st, change, [&me, &me, &inc, &ip][n]).await;
        while advance(&l.st).await.unwrap() {}
        sql(&l.st, restore, &me).await;
        let r = l.run(&run).await;
        assert_eq!(
            (states(&r).as_str(), &r["status"]),
            ("done failed", &json!("failed")),
            "{change}"
        );
        assert_eq!(l.actions(&inc).await, 0);
    }
    clean(&l.st).await;
}

#[tokio::test]
async fn cancelling_stops_the_run_and_leaves_the_request() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let ip = public_ip(1);
    l.allow(&ip).await;
    let inc = l.incident(&ip).await;
    let pb = l
        .playbook(json!([block("chosen"), { "type": "shuffle" }]))
        .await;
    let run = l.start(&inc, &pb, Some(&ip)).await;
    l.drive(&run).await;
    let cancel = format!("/api/playbook-runs/{run}/cancel");
    let r = l.ok("POST", &l.analyst, &cancel, json!({})).await;
    assert_eq!(
        (states(&r).as_str(), &r["status"]),
        ("cancelled pending", &json!("cancelled"))
    );
    assert_eq!(
        l.call("POST", &l.analyst, &cancel, json!({})).await.0,
        StatusCode::CONFLICT
    );
    let action = r["steps"][0]["action_id"].as_str().unwrap();
    l.ok(
        "POST",
        &l.admin,
        &format!("/api/response/actions/{action}/approve"),
        json!({}),
    )
    .await;
    assert_eq!(states(&l.drive(&run).await), "cancelled pending");
    clean(&l.st).await;
}

#[tokio::test]
async fn a_request_whose_result_was_lost_is_found_again() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let ip = public_ip(1);
    l.allow(&ip).await;
    let inc = l.incident(&ip).await;
    let pb = l.playbook(json!([block("chosen")])).await;
    let run = l.start(&inc, &pb, Some(&ip)).await;
    let action = l.drive(&run).await["steps"][0]["action_id"].clone();
    let q = "SELECT count(*) FROM audit_log WHERE action = 'response_requested' AND details->>'playbook_run_id' = $1";
    assert_eq!(l.count(q, &run).await, 1);
    // A crash after the request was committed and before the step was saved.
    sql(
        &l.st,
        "UPDATE playbook_runs SET status = 'running' WHERE id = $1::uuid",
        &run,
    )
    .await;
    sql(&l.st, "UPDATE playbook_run_steps SET status = 'running', action_id = NULL WHERE run_id = $1::uuid", &run).await;
    recover(&l.st).await.unwrap();
    l.ok(
        "POST",
        &l.analyst,
        &format!("/api/playbook-runs/{run}/retry"),
        json!({}),
    )
    .await;
    let r = l.drive(&run).await;
    assert_eq!(
        (&r["status"], &r["steps"][0]["action_id"]),
        (&json!("waiting_approval"), &action)
    );
    assert_eq!(l.actions(&inc).await, 1);
    clean(&l.st).await;
}

#[tokio::test]
async fn silence_about_one_address_is_not_harmless() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let inc = l.incident(&public_ip(1)).await;
    let pb = l
        .playbook(json!([{ "type": "enrich" }, verdict("suspicious")]))
        .await;
    let run = l.start(&inc, &pb, None).await;
    assert!(advance(&l.st).await.unwrap());
    // Another address joins the incident after the lookup.
    let other = l.incident(&public_ip(66)).await;
    let q = "INSERT INTO incident_events (incident_id, event_id, linked_by)
             SELECT split_part($1, ' ', 1)::uuid, event_id, linked_by FROM incident_events
             WHERE incident_id = split_part($1, ' ', 2)::uuid";
    sql(&l.st, q, &format!("{inc} {other}")).await;
    let r = l.drive(&run).await;
    assert_eq!(
        (states(&r).as_str(), &r["status"]),
        ("done failed", &json!("failed"))
    );
    clean(&l.st).await;
}

#[tokio::test]
async fn the_ai_drafts_a_playbook_and_saves_nothing() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let uri = "/api/playbooks/draft";
    let marker = Uuid::new_v4().to_string();
    let ask = json!({ "request": marker, "lang": "id" });
    let (_, _, ro) = session_for(&l.app, &l.st, "read_only").await;
    for c in [&l.analyst, &ro] {
        assert_eq!(
            l.call("POST", c, uri, ask.clone()).await.0,
            StatusCode::FORBIDDEN
        );
    }
    for bad in [String::new(), "x".repeat(1001)] {
        let (s, _) = l
            .call("POST", &l.admin, uri, json!({ "request": bad }))
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
    assert_eq!(l.asked(), 0);

    let q = "SELECT count(*) FROM playbooks WHERE $1 <> ''";
    let before = l.count(q, "x").await;
    let steps = json!([severity("high"), block("chosen")]);
    l.says(&json!({ "name": "n", "description": "d", "steps": steps, "note": "" }).to_string());
    let d = l.ok("POST", &l.admin, uri, ask.clone()).await;
    assert_eq!(d["steps"], steps);
    let bad = json!({ "name": "n", "description": "d", "steps": [{ "type": "run_command" }], "note": "" });
    l.says(&bad.to_string());
    let (s, b) = l.call("POST", &l.admin, uri, ask).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{b}");
    assert_eq!(l.count(q, "x").await, before);
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, outcome FROM audit_log WHERE details->>'request' = $1 ORDER BY id",
    )
    .bind(&marker)
    .fetch_all(&l.st.db)
    .await
    .unwrap();
    let row = |a: &str, o: &str| (a.to_string(), o.to_string());
    let asked = row("ai_playbook_requested", "success");
    let drafted = |o| row("ai_playbook_drafted", o);
    assert_eq!(
        rows,
        [asked.clone(), drafted("success"), asked, drafted("failure")]
    );
    clean(&l.st).await;
}

#[tokio::test]
async fn a_dismissed_incident_stops_automated_blocks() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let mark = "UPDATE incidents SET disposition = 'false_positive' WHERE id = $1::uuid";
    let ip = public_ip(1);
    l.allow(&ip).await;
    let inc = l.incident(&ip).await;
    let pb = l.playbook(json!([severity("low"), block("chosen")])).await;
    // Marked while the request waits: approval is refused, rejecting still works.
    let run = l.start(&inc, &pb, Some(&ip)).await;
    let action = l.drive(&run).await["steps"][1]["action_id"].clone();
    let uri = format!("/api/response/actions/{}", action.as_str().unwrap());
    sql(&l.st, mark, &inc).await;
    let (s, b) = l
        .call("POST", &l.admin, &format!("{uri}/approve"), json!({}))
        .await;
    assert_eq!(
        (s, &b["error"]),
        (StatusCode::FORBIDDEN, &json!("policy_denied"))
    );
    l.ok("POST", &l.admin, &format!("{uri}/reject"), json!({}))
        .await;
    assert_eq!(l.drive(&run).await["status"], "stopped");
    // Marked before the start.
    assert_eq!(
        l.try_start(&inc, &pb, Some(&ip)).await.0,
        StatusCode::CONFLICT
    );
    // Marked between two steps.
    let other = l.incident(&ip).await;
    let run = l.start(&other, &pb, Some(&ip)).await;
    assert!(advance(&l.st).await.unwrap());
    sql(&l.st, mark, &other).await;
    let r = l.drive(&run).await;
    assert_eq!(
        (states(&r).as_str(), l.actions(&other).await),
        ("done failed", 0)
    );
    // A playbook without a block still runs.
    let look = l.playbook(json!([{ "type": "enrich" }])).await;
    let run = l.start(&other, &look, None).await;
    assert_eq!(l.drive(&run).await["status"], "completed");
    clean(&l.st).await;
}
