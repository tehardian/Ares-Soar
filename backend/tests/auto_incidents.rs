mod common;
use ares_backend::app::AppState;
use ares_backend::auto_incidents::sort;
use axum::Router;
use axum::http::StatusCode;
use common::{WAZUH_TOKEN, get_with, json_req, public_ip, send, session_for};
use serde_json::{Value, json};
use uuid::Uuid;

const SETTINGS: &str = "/api/settings/auto-incidents";
/// The settings are global, so the tests take turns.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Lab {
    app: Router,
    st: AppState,
    admin: String,
}

/// Switched on with the defaults, except the hourly limit.
async fn lab() -> Lab {
    let (app, st) = common::test_app().await;
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    // Earlier runs must not use up the hourly limit.
    sqlx::query("UPDATE incidents SET created_at = created_at - interval '2 hours' WHERE created_by IS NULL AND created_at > now() - interval '1 hour'")
        .execute(&st.db).await.unwrap();
    sqlx::query("UPDATE event_triage SET sorted_at = sorted_at - interval '2 hours' WHERE outcome = 'limited'")
        .execute(&st.db).await.unwrap();
    let l = Lab { app, st, admin };
    l.set(false, "high", 200).await; // drops what other tests left in the queue
    l.set(true, "high", 200).await;
    l
}

impl Lab {
    async fn call(&self, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
        let r = json_req(method, uri, Some(&self.admin), &body.to_string());
        let (s, _, b) = send(&self.app, r).await;
        (s, b)
    }
    async fn set(&self, enabled: bool, min: &str, max: i64) {
        let b = json!({ "enabled": enabled, "min_severity": min, "window_minutes": 60, "max_per_hour": max });
        let (s, b) = self.call("PUT", SETTINGS, b).await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }
    async fn get(&self, uri: &str) -> Value {
        let (s, _, b) = send(&self.app, get_with(uri, &self.admin)).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        b
    }
    async fn sort_all(&self) {
        while sort(&self.st).await.unwrap() > 0 {}
    }
    /// Stores and queues `count` alerts that arrived `ago` minutes ago; returns the last one's id.
    async fn alerts(
        &self,
        count: i32,
        ago: i32,
        sev: &str,
        host: &str,
        ip: Option<&str>,
        rule: &str,
    ) -> Uuid {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "INSERT INTO events (source, source_event_id, occurred_at, received_at, severity, category, title, host, src_ip, raw)
             SELECT 'wazuh', gen_random_uuid()::text, now(), now() - make_interval(mins => $2), $3, 'x', 'rule ' || $6, $4, $5::inet,
                    jsonb_build_object('rule', jsonb_build_object('id', $6))
             FROM generate_series(1, $1) RETURNING id")
            .bind(count).bind(ago).bind(sev).bind(host).bind(ip).bind(rule)
            .fetch_all(&self.st.db).await.unwrap();
        sqlx::query("INSERT INTO event_triage (event_id) SELECT unnest($1::uuid[])")
            .bind(&ids)
            .execute(&self.st.db)
            .await
            .unwrap();
        *ids.last().unwrap()
    }
    /// One alert, sorted: its outcome and incident.
    async fn one(
        &self,
        ago: i32,
        sev: &str,
        host: &str,
        ip: Option<&str>,
        rule: &str,
    ) -> (String, Option<Uuid>) {
        let id = self.alerts(1, ago, sev, host, ip, rule).await;
        self.sort_all().await;
        self.outcome(id).await
    }
    async fn outcome(&self, event: Uuid) -> (String, Option<Uuid>) {
        sqlx::query_as("SELECT outcome, incident_id FROM event_triage WHERE event_id = $1")
            .bind(event)
            .fetch_one(&self.st.db)
            .await
            .unwrap()
    }
    async fn detail(&self, id: Uuid) -> Value {
        self.get(&format!("/api/incidents/{id}")).await
    }
    async fn patch(&self, id: Uuid, body: Value) {
        let (s, b) = self
            .call("PATCH", &format!("/api/incidents/{id}"), body)
            .await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }
    async fn done(self) {
        self.set(false, "high", 20).await;
    }
}

fn host() -> String {
    format!("h-{}", Uuid::new_v4())
}

fn kinds(d: &Value) -> Vec<&str> {
    d["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["kind"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn a_real_alert_becomes_one_incident() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let (ip, h) = (public_ip(1), host());
    let post = |id: String| {
        let mut a: Value =
            serde_json::from_str(include_str!("fixtures/wazuh_sshd_bruteforce.json")).unwrap();
        a["id"] = id.into();
        a["agent"]["name"] = h.clone().into();
        a["data"]["srcip"] = ip.clone().into();
        let mut r = json_req(
            "POST",
            "/api/integrations/wazuh/alerts",
            None,
            &a.to_string(),
        );
        r.headers_mut().insert(
            "authorization",
            format!("Bearer {WAZUH_TOKEN}").parse().unwrap(),
        );
        r
    };
    let first = Uuid::new_v4().to_string();
    let (s, _, ev) = send(&l.app, post(first.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{ev}");
    // Sent twice: ignored. Several at once, with several sorters: still one incident.
    assert_eq!(send(&l.app, post(first)).await.0, StatusCode::OK);
    for _ in 0..4 {
        send(&l.app, post(Uuid::new_v4().to_string())).await;
    }
    let (a, b, c) = tokio::join!(sort(&l.st), sort(&l.st), sort(&l.st));
    assert_eq!(a.unwrap() + b.unwrap() + c.unwrap(), 5);
    let id: Uuid = ev["id"].as_str().unwrap().parse().unwrap();
    let (outcome, inc) = l.outcome(id).await;
    assert_eq!(outcome, "created");
    let d = l.detail(inc.unwrap()).await;
    let i = &d["incident"];
    assert_eq!(
        (&i["created_by"], &i["created_by_username"]),
        (&Value::Null, &json!("ARES"))
    );
    assert_eq!(
        (&i["severity"], &i["status"]),
        (&json!("high"), &json!("open"))
    );
    assert!(i["title"].as_str().unwrap().ends_with(&format!("({h})")));
    assert_eq!(d["events"].as_array().unwrap().len(), 5);
    assert_eq!(kinds(&d), ["created", "events_linked"]);
    assert_eq!(
        d["timeline"][1]["data"],
        json!({ "linked": 4, "counted": 0, "reasons": ["host_ip"] })
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'incident_created' AND target_id = $1 AND actor_user_id IS NULL AND actor_username = 'ARES'")
        .bind(inc.unwrap().to_string()).fetch_one(&l.st.db).await.unwrap();
    assert_eq!(n, 1);
    // Nothing but the incident: no response, no playbook.
    let n: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM response_actions WHERE incident_id = $1) + (SELECT count(*) FROM playbook_runs WHERE incident_id = $1)")
        .bind(inc).fetch_one(&l.st.db).await.unwrap();
    assert_eq!(n, 0);
    // It shows up in the list and can be worked on like any other.
    let list = l.get("/api/incidents").await;
    assert!(
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["id"] == i["id"])
    );
    l.patch(inc.unwrap(), json!({ "status": "investigating" }))
        .await;
    l.done().await;
}

#[tokio::test]
async fn grouping() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let (h, a, b) = (host(), public_ip(1), public_ip(2));
    let (o, first) = l.one(100, "high", &h, Some(&a), "1").await;
    assert_eq!(o, "created");
    assert_eq!(
        l.one(99, "medium", &h, Some(&a), "1").await,
        ("below".into(), None)
    );
    // Another rule from the same address joins; another address or host does not.
    assert_eq!(
        l.one(60, "high", &h, Some(&a), "2").await,
        ("joined".into(), first)
    );
    assert_eq!(l.one(59, "high", &h, Some(&b), "1").await.0, "created");
    assert_eq!(l.one(59, "high", &host(), Some(&a), "1").await.0, "created");
    // 60 minutes count from the newest match (60 minutes ago), not from the first.
    assert_eq!(
        l.one(10, "high", &h, Some(&a), "1").await,
        ("joined".into(), first)
    );
    // Without a useful address: host and rule.
    let h = host();
    let (o, local) = l.one(100, "high", &h, Some("127.0.0.1"), "7").await;
    assert_eq!(o, "created");
    assert_eq!(
        l.one(90, "high", &h, None, "7").await,
        ("joined".into(), local)
    );
    assert_eq!(l.one(90, "high", &h, None, "8").await.0, "created");
    // The window has passed.
    let (o, late) = l.one(1, "high", &h, None, "7").await;
    assert_eq!(o, "created");
    assert_ne!(late, local);
    l.done().await;
}

#[tokio::test]
async fn people_s_decisions_are_respected() {
    let _t = TURN.lock().await;
    let l = lab().await;
    // Severity is raised, never lowered.
    let (h, ip) = (host(), public_ip(1));
    let inc = l.one(30, "high", &h, Some(&ip), "1").await.1.unwrap();
    l.one(29, "critical", &h, Some(&ip), "1").await;
    l.one(28, "high", &h, Some(&ip), "1").await;
    let d = l.detail(inc).await;
    assert_eq!(d["incident"]["severity"], "critical");
    assert_eq!(
        kinds(&d)
            .iter()
            .filter(|k| **k == "severity_changed")
            .count(),
        1
    );
    // Resolved: a new incident that names it.
    l.patch(inc, json!({ "status": "resolved" })).await;
    let (o, next) = l.one(20, "high", &h, Some(&ip), "1").await;
    assert_eq!(o, "created");
    let d2 = l.detail(next.unwrap()).await;
    assert_eq!(
        d2["timeline"][0]["data"]["earlier"],
        d["incident"]["number"]
    );
    // Dismissed but open: the same joins quietly, worse opens a new one, which then takes over.
    for disposition in ["false_positive", "benign"] {
        let h = host();
        let old = l.one(30, "high", &h, Some(&ip), "1").await.1;
        l.patch(old.unwrap(), json!({ "disposition": disposition }))
            .await;
        assert_eq!(
            l.one(29, "high", &h, Some(&ip), "1").await,
            ("joined".into(), old)
        );
        let (o, worse) = l.one(28, "critical", &h, Some(&ip), "1").await;
        assert_eq!(o, "created");
        assert_eq!(l.detail(old.unwrap()).await["incident"]["severity"], "high");
        assert_eq!(
            l.one(27, "high", &h, Some(&ip), "1").await,
            ("joined".into(), worse)
        );
    }
    // An incident made by hand is joined; an alert someone already linked stays where it is.
    let (h, ip) = (host(), public_ip(2));
    let ev = l.alerts(1, 5, "high", &h, Some(&ip), "1").await;
    let b = json!({ "title": "by hand", "severity": "high", "event_ids": [ev] });
    let (_, by_hand) = l.call("POST", "/api/incidents", b).await;
    let by_hand: Option<Uuid> = by_hand["id"].as_str().unwrap().parse().ok();
    l.sort_all().await;
    assert_eq!(l.outcome(ev).await, ("joined".into(), by_hand));
    assert_eq!(
        l.one(4, "high", &h, Some(&ip), "9").await,
        ("joined".into(), by_hand)
    );
    l.done().await;
}

#[tokio::test]
async fn limits() {
    let _t = TURN.lock().await;
    let l = lab().await;
    l.set(true, "high", 1).await;
    let audits = "SELECT count(*) FROM audit_log WHERE action = 'auto_incidents_limited'";
    let before: i64 = sqlx::query_scalar(audits)
        .fetch_one(&l.st.db)
        .await
        .unwrap();
    let (h, ip) = (host(), public_ip(1));
    let inc = l.one(5, "high", &h, Some(&ip), "1").await.1;
    let over = l.alerts(1, 0, "high", &host(), Some(&ip), "1").await;
    l.alerts(1, 0, "high", &host(), Some(&ip), "1").await;
    l.sort_all().await;
    assert_eq!(l.outcome(over).await, ("limited".into(), None));
    let after: i64 = sqlx::query_scalar(audits)
        .fetch_one(&l.st.db)
        .await
        .unwrap();
    assert_eq!(after - before, 1);
    assert_eq!(l.get(SETTINGS).await["limited_last_hour"], 2);
    let listed = |v: Value| v["limited"].as_array().unwrap().contains(&json!(over));
    assert!(listed(l.get("/api/events?source=wazuh").await));
    // Joining still works, up to 200 linked alerts; the rest is counted.
    let last = l.alerts(204, 4, "high", &h, Some(&ip), "1").await;
    l.sort_all().await;
    assert_eq!(l.outcome(last).await, ("counted".into(), inc));
    let d = l.detail(inc.unwrap()).await;
    assert_eq!(
        (d["events"].as_array().unwrap().len(), &d["more_events"]),
        (200, &json!(5))
    );
    // One entry per batch, not per alert.
    assert!(kinds(&d).len() <= 5, "{:?}", kinds(&d));
    l.done().await;
}

#[tokio::test]
async fn settings_and_switching() {
    let _t = TURN.lock().await;
    let l = lab().await;
    // Switching off drops the queue; switching on again does not bring it back.
    let ev = l.alerts(1, 0, "high", &host(), None, "1").await;
    l.set(false, "high", 200).await;
    assert_eq!(l.outcome(ev).await.0, "off");
    let store = |src: &str| {
        json!({ "source": src, "source_event_id": Uuid::new_v4(), "occurred_at": "2026-12-07T01:02:03Z",
        "severity": "critical", "category": "x", "title": "x" })
    };
    let queued = async |id: &str| -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM event_triage WHERE event_id = $1::uuid")
            .bind(id)
            .fetch_one(&l.st.db)
            .await
            .unwrap()
    };
    let new = |v: Value| serde_json::from_value::<ares_backend::events::NewEvent>(v).unwrap();
    let (_, e) = ares_backend::events::store(&l.st.db, &new(store("wazuh")), None)
        .await
        .unwrap();
    assert_eq!(queued(&e.id.to_string()).await, 0);
    l.set(true, "high", 200).await;
    assert_eq!(sort(&l.st).await.unwrap(), 0);
    // An event a person posts is not an alert, whatever source it claims.
    let (s, e) = l.call("POST", "/api/events", store("wazuh")).await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(queued(e["id"].as_str().unwrap()).await, 0);
    // Limits and roles.
    let good = json!({ "enabled": true, "min_severity": "high", "window_minutes": 60, "max_per_hour": 20 });
    for (k, v) in [
        ("min_severity", json!("info")),
        ("window_minutes", json!(4)),
        ("window_minutes", json!(1441)),
        ("max_per_hour", json!(0)),
        ("max_per_hour", json!(201)),
    ] {
        let mut b = good.clone();
        b[k] = v;
        assert_eq!(l.call("PUT", SETTINGS, b).await.0, StatusCode::BAD_REQUEST);
    }
    let (_, _, analyst) = session_for(&l.app, &l.st, "analyst").await;
    let r = json_req("PUT", SETTINGS, Some(&analyst), &good.to_string());
    assert_eq!(send(&l.app, r).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        send(&l.app, get_with(SETTINGS, &analyst)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        send(&l.app, common::get(SETTINGS)).await.0,
        StatusCode::UNAUTHORIZED
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'auto_incidents_updated' AND at > now() - interval '1 minute'")
        .fetch_one(&l.st.db).await.unwrap();
    assert!(n >= 2);
    l.done().await;
}

#[tokio::test]
async fn preview_matches_the_real_result() {
    let _t = TURN.lock().await;
    let l = lab().await;
    let uri = format!("{SETTINGS}/preview?min_severity=high&window_minutes=60&max_per_hour=200");
    let before = l.get(&uri).await;
    let (h, a, b) = (host(), public_ip(1), public_ip(2));
    let mut ids = vec![];
    for (ago, sev, ip, rule) in [
        (300, "high", Some(a.as_str()), "1"),
        (250, "critical", Some(&a), "2"),
        (249, "low", Some(&a), "2"),
        (100, "high", Some(&a), "1"),
        (99, "high", Some(&b), "1"),
        (98, "high", None, "1"),
        (20, "high", None, "1"),
    ] {
        ids.push(l.alerts(1, ago, sev, &h, ip, rule).await);
    }
    l.sort_all().await;
    let after = l.get(&uri).await;
    let real: (i64, i64) = sqlx::query_as("SELECT count(*) FILTER (WHERE outcome <> 'below'), count(*) FILTER (WHERE outcome = 'created') FROM event_triage WHERE event_id = ANY($1)")
        .bind(&ids).fetch_one(&l.st.db).await.unwrap();
    let diff = |k: &str| after[k].as_i64().unwrap() - before[k].as_i64().unwrap();
    assert_eq!((diff("alerts"), diff("incidents")), real);
    assert_eq!(real, (6, 4));
    l.done().await;
}
