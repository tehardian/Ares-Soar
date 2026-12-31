//! Makes incidents from serious Wazuh alerts. An alert is stored and queued in one transaction; the
//! sorter then adds it to a matching incident or opens a new one, and plans a run of the playbook an
//! admin chose for that, if any. The playbook runner does the rest; nothing here requests a response,
//! and all that leaves ARES is a queued notification, if an admin set up a channel.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::error::AppError;
use crate::events::{EVENT_SEVERITIES, db_err, one_of};
use crate::incidents::{SEVERITIES, timeline};
use crate::playbooks::{By, NewRun, Step, insert_run, needs_target};
use crate::response::dismissed;
use crate::users::model::Role;

/// Shown as the actor of what ARES does by itself; such rows have no user id.
pub(crate) const ACTOR: &str = "ARES";
const IDLE: Duration = Duration::from_secs(5);
const BATCH: i64 = 100;
/// Beyond this, alerts of an incident are only counted, so its page and AI prompts stay usable.
const MAX_LINKED: i64 = 200;
/// PostgreSQL advisory lock: one sorter at a time, and never during a settings change.
const LOCK: i64 = 0x4152_4553_0001;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/settings/auto-incidents", get(read).put(update))
        .route("/api/settings/auto-incidents/preview", get(preview))
}

/// Starts the sorter. Call once.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        loop {
            let round = async {
                let full = sort(&st).await? == BATCH as usize;
                let started = start_planned(&st).await?;
                Ok(full || started)
            };
            match round.await {
                Ok(true) => {}
                Ok(false) => tokio::time::sleep(IDLE).await,
                Err::<_, AppError>(e) => {
                    tracing::error!(error = ?e, "sorting alerts into incidents; retrying");
                    tokio::time::sleep(IDLE * 3).await;
                }
            }
        }
    });
}

#[derive(Serialize, Deserialize, sqlx::FromRow, Clone, PartialEq)]
struct Settings {
    #[serde(default)]
    enabled: bool,
    min_severity: String,
    window_minutes: i32,
    max_per_hour: i32,
    /// Started by ARES on each incident it opens.
    playbook_id: Option<Uuid>,
    #[serde(default = "Settings::runs")]
    max_runs_per_day: i32,
    /// Language of text the AI writes in those runs.
    #[serde(default = "Settings::english")]
    lang: String,
}

impl Settings {
    fn runs() -> i32 {
        30
    }

    fn english() -> String {
        "en".into()
    }

    fn validate(&self) -> Result<(), AppError> {
        one_of("min_severity", &self.min_severity, SEVERITIES)?;
        if !(5..=1440).contains(&self.window_minutes) {
            return Err(AppError::BadRequest(
                "window_minutes must be 5 to 1440".into(),
            ));
        }
        if !(1..=200).contains(&self.max_per_hour) {
            return Err(AppError::BadRequest("max_per_hour must be 1 to 200".into()));
        }
        if !(1..=200).contains(&self.max_runs_per_day) {
            return Err(AppError::BadRequest(
                "max_runs_per_day must be 1 to 200".into(),
            ));
        }
        one_of("lang", &self.lang, &["en", "id"])?;
        Ok(())
    }

    fn wants(&self, a: &Alert) -> bool {
        rank(&a.severity) >= rank(&self.min_severity)
    }
}

fn rank(severity: &str) -> Option<usize> {
    EVENT_SEVERITIES.iter().position(|s| *s == severity)
}

async fn load(db: &mut PgConnection) -> Result<Settings, AppError> {
    sqlx::query_as(
        "SELECT enabled, min_severity, window_minutes, max_per_hour, playbook_id, max_runs_per_day, lang
         FROM auto_incident_settings",
    )
    .fetch_one(db)
    .await
    .map_err(db_err)
}

/// Held until the transaction ends.
async fn lock(db: &mut PgConnection) -> Result<(), AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK)
        .execute(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Queues a newly stored alert if the feature is on. The share lock makes a settings change wait
/// for this transaction, so switching off cannot leave an alert waiting for the next switch-on.
pub(crate) async fn queue(db: &mut PgConnection, event: Uuid) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO event_triage (event_id)
         SELECT $1 FROM auto_incident_settings WHERE enabled FOR SHARE",
    )
    .bind(event)
    .execute(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

macro_rules! alert_select {
    () => {
        "SELECT e.id, e.severity, e.title, e.host, host(e.src_ip) AS src_ip, e.received_at,
                COALESCE(e.raw->'rule'->>'id', e.title) AS rule FROM events e "
    };
}

#[derive(sqlx::FromRow)]
struct Alert {
    id: Uuid,
    severity: String,
    title: String,
    host: Option<String>,
    src_ip: Option<String>,
    received_at: DateTime<Utc>,
    rule: String,
}

impl Alert {
    /// The source address, unless it says nothing about who is behind the alert.
    fn source(&self) -> Option<IpAddr> {
        let ip: IpAddr = self.src_ip.as_deref()?.parse().ok()?;
        (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
    }

    /// Why this alert joins an incident.
    fn reason(&self) -> &'static str {
        match self.source() {
            Some(_) => "host_ip",
            None => "host_rule",
        }
    }
}

async fn note(
    db: &mut PgConnection,
    incident: Uuid,
    kind: &str,
    data: Value,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO incident_timeline (incident_id, actor_username, kind, data) VALUES ($1, $2, $3, $4)",
    )
    .bind(incident)
    .bind(ACTOR)
    .bind(kind)
    .bind(data)
    .execute(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

async fn log(
    db: &mut PgConnection,
    action: &str,
    incident: Option<Uuid>,
    details: Value,
) -> Result<(), AppError> {
    audit::record(
        db,
        AuditEntry {
            actor_user_id: None,
            actor_username: ACTOR,
            action,
            target_type: incident.map(|_| "incident"),
            target_id: incident.map(|i| i.to_string()),
            outcome: Outcome::Success,
            source_ip: None,
            details,
        },
    )
    .await
}

/// Alerts one incident received in one batch, for a single timeline entry.
#[derive(Default)]
struct Joined {
    linked: i64,
    counted: i64,
    reasons: BTreeSet<&'static str>,
}

/// Sorts the oldest queued alerts, all or none. Returns how many were taken.
pub async fn sort(st: &AppState) -> Result<usize, AppError> {
    let mut tx = st.db.begin().await.map_err(db_err)?;
    lock(&mut tx).await?;
    let s = load(&mut tx).await?;
    if !s.enabled {
        return Ok(0);
    }
    let alerts = sqlx::query_as::<_, Alert>(concat!(
        alert_select!(),
        "JOIN event_triage t ON t.event_id = e.id WHERE t.outcome = 'pending' ORDER BY t.n LIMIT $1"
    ))
    .bind(BATCH)
    .fetch_all(&mut *tx)
    .await
    .map_err(db_err)?;
    let mut joined: BTreeMap<Uuid, Joined> = BTreeMap::new();
    for a in &alerts {
        let (outcome, incident) = place(&mut tx, &s, a, &mut joined).await?;
        sqlx::query(
            "UPDATE event_triage SET outcome = $2, incident_id = $3, sorted_at = now() WHERE event_id = $1",
        )
        .bind(a.id)
        .bind(outcome)
        .bind(incident)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }
    for (incident, j) in joined {
        let data = json!({ "linked": j.linked, "counted": j.counted, "reasons": j.reasons });
        note(&mut tx, incident, "events_linked", data).await?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(alerts.len())
}

#[derive(sqlx::FromRow)]
struct Match {
    id: Uuid,
    number: i64,
    severity: String,
    status: String,
    disposition: Option<String>,
}

async fn place(
    db: &mut PgConnection,
    s: &Settings,
    a: &Alert,
    joined: &mut BTreeMap<Uuid, Joined>,
) -> Result<(&'static str, Option<Uuid>), AppError> {
    if !s.wants(a) {
        return Ok(("below", None));
    }
    // A person was faster.
    let by_hand: Option<Uuid> =
        sqlx::query_scalar("SELECT incident_id FROM incident_events WHERE event_id = $1 LIMIT 1")
            .bind(a.id)
            .fetch_optional(&mut *db)
            .await
            .map_err(db_err)?;
    if by_hand.is_some() {
        return Ok(("joined", by_hand));
    }
    // Incidents with a matching alert inside the window, newest match first. Counted alerts match too.
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT l.incident_id FROM events e
         CROSS JOIN LATERAL (
             SELECT ie.incident_id FROM incident_events ie WHERE ie.event_id = e.id
             UNION
             SELECT t.incident_id FROM event_triage t WHERE t.event_id = e.id AND t.incident_id IS NOT NULL
         ) l
         WHERE e.received_at >= $1 - make_interval(mins => $2) AND e.host IS NOT DISTINCT FROM $3
           AND CASE WHEN $4::inet IS NULL THEN COALESCE(e.raw->'rule'->>'id', e.title) = $5
                    ELSE e.src_ip = $4::inet END
         GROUP BY l.incident_id ORDER BY max(e.received_at) DESC, l.incident_id",
    )
    .bind(a.received_at)
    .bind(s.window_minutes)
    .bind(&a.host)
    .bind(a.source().map(|ip| ip.to_string()))
    .bind(&a.rule)
    .fetch_all(&mut *db)
    .await
    .map_err(db_err)?;
    let (mut active, mut quiet, mut earlier) = (None, None, None);
    for id in ids {
        // Locked, so a person cannot close it or change its severity meanwhile.
        let m = sqlx::query_as::<_, Match>(
            "SELECT id, number, severity, status, disposition FROM incidents WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_one(&mut *db)
        .await
        .map_err(db_err)?;
        if ["resolved", "closed"].contains(&m.status.as_str()) {
            earlier.get_or_insert(m.number);
        } else if !dismissed(m.disposition.as_deref()) {
            active = Some(m);
            break;
        } else if rank(&a.severity) > rank(&m.severity) {
            earlier.get_or_insert(m.number); // worse than what was dismissed
        } else {
            quiet.get_or_insert(m);
        }
    }
    match active.or(quiet) {
        Some(m) => join(db, a, m, joined).await,
        None => open(db, s, a, earlier).await,
    }
}

async fn link(db: &mut PgConnection, incident: Uuid, event: Uuid) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO incident_events (incident_id, event_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(incident)
    .bind(event)
    .execute(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

async fn join(
    db: &mut PgConnection,
    a: &Alert,
    m: Match,
    joined: &mut BTreeMap<Uuid, Joined>,
) -> Result<(&'static str, Option<Uuid>), AppError> {
    if rank(&a.severity) > rank(&m.severity) {
        sqlx::query("UPDATE incidents SET severity = $2, updated_at = now() WHERE id = $1")
            .bind(m.id)
            .bind(&a.severity)
            .execute(&mut *db)
            .await
            .map_err(db_err)?;
        let d = json!({ "old": m.severity, "new": a.severity });
        note(&mut *db, m.id, "severity_changed", d.clone()).await?;
        log(
            &mut *db,
            "incident_updated",
            Some(m.id),
            json!({ "severity": d, "event_id": a.id }),
        )
        .await?;
    }
    let linked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM incident_events WHERE incident_id = $1")
            .bind(m.id)
            .fetch_one(&mut *db)
            .await
            .map_err(db_err)?;
    let j = joined.entry(m.id).or_default();
    j.reasons.insert(a.reason());
    if linked >= MAX_LINKED {
        j.counted += 1;
        return Ok(("counted", Some(m.id)));
    }
    j.linked += 1;
    link(db, m.id, a.id).await?;
    Ok(("joined", Some(m.id)))
}

async fn open(
    db: &mut PgConnection,
    s: &Settings,
    a: &Alert,
    earlier: Option<i64>,
) -> Result<(&'static str, Option<Uuid>), AppError> {
    let recent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM incidents WHERE created_by IS NULL AND created_at > now() - interval '1 hour'",
    )
    .fetch_one(&mut *db)
    .await
    .map_err(db_err)?;
    if recent >= i64::from(s.max_per_hour) {
        if limited(&mut *db).await? == 0 {
            let d = json!({ "max_per_hour": s.max_per_hour, "event_id": a.id });
            log(&mut *db, "auto_incidents_limited", None, d).await?;
        }
        return Ok(("limited", None));
    }
    let title = match &a.host {
        Some(h) => format!("{} ({h})", a.title),
        None => a.title.clone(),
    };
    let title: String = title.chars().take(300).collect();
    let id: Uuid =
        sqlx::query_scalar("INSERT INTO incidents (title, severity) VALUES ($1, $2) RETURNING id")
            .bind(&title)
            .bind(&a.severity)
            .fetch_one(&mut *db)
            .await
            .map_err(db_err)?;
    link(&mut *db, id, a.id).await?;
    let d = json!({ "automatic": true, "severity": a.severity, "event_id": a.id, "rule": a.rule,
        "min_severity": s.min_severity, "earlier": earlier });
    note(&mut *db, id, "created", d.clone()).await?;
    log(&mut *db, "incident_created", Some(id), d).await?;
    crate::notifications::queue(&mut *db, "incident_opened", id, id).await?;
    sqlx::query(
        "INSERT INTO auto_playbook_plans (incident_id, event_id, playbook_id, chosen_by, lang)
         SELECT $1, $2, playbook_id, playbook_by, lang FROM auto_incident_settings WHERE playbook_id IS NOT NULL",
    )
    .bind(id)
    .bind(a.id)
    .execute(&mut *db)
    .await
    .map_err(db_err)?;
    Ok(("created", Some(id)))
}

#[derive(sqlx::FromRow)]
struct Plan {
    incident_id: Uuid,
    event_id: Uuid,
    playbook_id: Uuid,
    chosen_by: Uuid,
    lang: String,
}

/// Starts, or skips with a reason, the oldest planned playbook run that is due. False when none is.
pub async fn start_planned(st: &AppState) -> Result<bool, AppError> {
    let mut tx = st.db.begin().await.map_err(db_err)?;
    lock(&mut tx).await?;
    let plan = sqlx::query_as::<_, Plan>(
        "SELECT incident_id, event_id, playbook_id, chosen_by, lang FROM auto_playbook_plans
         WHERE outcome = 'planned' AND due_at <= now() ORDER BY due_at LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let Some(p) = plan else { return Ok(false) };
    let s = load(&mut tx).await?;
    // FOR SHARE as in `playbooks::start`: it must not close meanwhile.
    let (status, disposition): (String, Option<String>) =
        sqlx::query_as("SELECT status, disposition FROM incidents WHERE id = $1 FOR SHARE")
            .bind(p.incident_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
    let (name, steps, usable): (String, Value, bool) =
        sqlx::query_as("SELECT name, steps, enabled AND NOT archived FROM playbooks WHERE id = $1")
            .bind(p.playbook_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
    let (used, today): (bool, i64) = sqlx::query_as(
        "SELECT exists(SELECT 1 FROM playbook_runs WHERE incident_id = $1 AND playbook_id = $2),
                (SELECT count(*) FROM auto_playbook_plans
                 WHERE outcome = 'started' AND decided_at > now() - interval '24 hours')",
    )
    .bind(p.incident_id)
    .bind(p.playbook_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let steps = serde_json::from_value::<Vec<Step>>(steps);
    let full = today >= i64::from(s.max_runs_per_day);
    let skip = if !s.enabled || s.playbook_id != Some(p.playbook_id) {
        Some("automatic playbooks were switched off or changed")
    } else if !usable {
        Some("this playbook is turned off")
    } else if ["resolved", "closed"].contains(&status.as_str()) {
        Some("the incident is already resolved or closed")
    } else if dismissed(disposition.as_deref()) {
        Some("the incident is marked false positive or benign")
    } else if used {
        Some("someone already started this playbook here")
    } else if steps.is_err() {
        Some("this version of ARES does not know this step")
    } else if full {
        Some("the daily limit of automatic runs is reached")
    } else {
        None
    };
    let outcome = match (skip, steps) {
        (None, Ok(steps)) => {
            let target = if needs_target(&steps) {
                sqlx::query_as::<_, Alert>(concat!(alert_select!(), "WHERE e.id = $1"))
                    .bind(p.event_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db_err)?
                    .source()
            } else {
                None
            };
            let new = NewRun {
                playbook: p.playbook_id,
                name: &name,
                steps: &steps,
                incident: p.incident_id,
                target: target.map(|ip| ip.to_string()),
                lang: &p.lang,
            };
            insert_run(&mut tx, &new, By::Ares(p.chosen_by)).await?;
            "started"
        }
        (why, _) => {
            let why = why.unwrap_or_default();
            let body = format!("automatic playbook \"{name}\" skipped: {why}");
            let ares = AuthUser::ares();
            let d = json!({ "playbook_id": p.playbook_id, "reason": why });
            timeline(&mut tx, p.incident_id, &ares, "playbook", &body, d.clone()).await?;
            log(&mut tx, "auto_playbook_skipped", Some(p.incident_id), d).await?;
            // Only when the limit was the reason: the settings card counts these.
            if why == "the daily limit of automatic runs is reached" {
                "limited"
            } else {
                "skipped"
            }
        }
    };
    sqlx::query(
        "UPDATE auto_playbook_plans SET outcome = $2, decided_at = now() WHERE incident_id = $1",
    )
    .bind(p.incident_id)
    .bind(outcome)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(true)
}

/// Alerts of the last hour that got no incident because of the hourly limit.
async fn limited(db: &mut PgConnection) -> Result<i64, AppError> {
    sqlx::query_scalar(
        "SELECT count(*) FROM event_triage WHERE outcome = 'limited' AND sorted_at > now() - interval '1 hour'",
    )
    .fetch_one(db)
    .await
    .map_err(db_err)
}

async fn read(State(st): State<AppState>, caller: AuthUser) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    let mut db = st.db.acquire().await.map_err(db_err)?;
    let s = load(&mut db).await?;
    let (by, at, runs_limited): (Option<String>, Option<DateTime<Utc>>, i64) = sqlx::query_as(
        "SELECT u.username::text, s.updated_at,
                (SELECT count(*) FROM auto_playbook_plans
                 WHERE outcome = 'limited' AND decided_at > now() - interval '24 hours')
         FROM auto_incident_settings s LEFT JOIN users u ON u.id = s.updated_by",
    )
    .fetch_one(&mut *db)
    .await
    .map_err(db_err)?;
    let limited = limited(&mut db).await?;
    Ok(Json(
        json!({ "settings": s, "updated_by_username": by, "updated_at": at, "limited_last_hour": limited,
            "runs_limited_last_day": runs_limited }),
    ))
}

async fn update(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Json(new): Json<Settings>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    new.validate()?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    lock(&mut tx).await?;
    let old = load(&mut tx).await?;
    if old != new {
        let choosing = new.playbook_id.is_some()
            && (old.playbook_id != new.playbook_id || (new.enabled && !old.enabled));
        if choosing {
            let usable: Option<bool> =
                sqlx::query_scalar("SELECT enabled FROM playbooks WHERE id = $1 AND NOT archived")
                    .bind(new.playbook_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(db_err)?;
            match usable {
                None => return Err(AppError::BadRequest("unknown playbook".into())),
                Some(false) => {
                    return Err(AppError::Conflict("this playbook is turned off".into()));
                }
                Some(true) => {}
            }
        }
        sqlx::query(
            "UPDATE auto_incident_settings SET enabled = $1, min_severity = $2, window_minutes = $3,
                    max_per_hour = $4, updated_by = $5, updated_at = now(), playbook_id = $6,
                    max_runs_per_day = $7, lang = $8,
                    playbook_by = CASE WHEN $6::uuid IS NULL THEN NULL WHEN $9 THEN $5 ELSE playbook_by END",
        )
        .bind(new.enabled)
        .bind(&new.min_severity)
        .bind(new.window_minutes)
        .bind(new.max_per_hour)
        .bind(caller.id)
        .bind(new.playbook_id)
        .bind(new.max_runs_per_day)
        .bind(&new.lang)
        .bind(choosing)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        audit::record(
            &mut *tx,
            AuditEntry {
                actor_user_id: caller.user_id(),
                actor_username: &caller.username,
                action: "auto_incidents_updated",
                target_type: Some("setting"),
                target_id: Some("auto_incidents".into()),
                outcome: Outcome::Success,
                source_ip: Some(ip),
                details: json!({ "old": old, "new": new }),
            },
        )
        .await?;
    }
    if !new.enabled {
        sqlx::query(
            "UPDATE event_triage SET outcome = 'off', sorted_at = now() WHERE outcome = 'pending'",
        )
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)?;
    read(State(st), caller).await
}

/// What these settings would have made of the last 24 hours, starting without any incidents.
async fn preview(
    State(st): State<AppState>,
    caller: AuthUser,
    Query(s): Query<Settings>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    s.validate()?;
    let alerts = sqlx::query_as::<_, Alert>(concat!(
        alert_select!(),
        "WHERE e.source = 'wazuh' AND e.received_at > now() - interval '24 hours'
         ORDER BY e.received_at, e.id"
    ))
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    let (alerts, incidents, limited) = simulate(&s, &alerts);
    Ok(Json(
        json!({ "alerts": alerts, "incidents": incidents, "limited": limited }),
    ))
}

/// When the newest match of a key arrived, and its incident.
type Last = (DateTime<Utc>, usize);

/// The same matching as `place`, without people's decisions: (alerts, incidents, over the limit).
fn simulate(s: &Settings, alerts: &[Alert]) -> (usize, usize, usize) {
    let window = TimeDelta::minutes(s.window_minutes.into());
    let mut opened: Vec<DateTime<Utc>> = Vec::new();
    let (mut total, mut limited) = (0, 0);
    let mut by_ip: HashMap<(Option<&str>, IpAddr), Last> = HashMap::new();
    let mut by_rule: HashMap<(Option<&str>, &str), Last> = HashMap::new();
    for a in alerts.iter().filter(|a| s.wants(a)) {
        total += 1;
        let (host, at) = (a.host.as_deref(), a.received_at);
        let hit = match a.source() {
            Some(ip) => by_ip.get(&(host, ip)),
            None => by_rule.get(&(host, a.rule.as_str())),
        };
        let incident = match hit {
            Some((last, i)) if at - *last <= window => *i,
            _ => {
                let hour = opened
                    .iter()
                    .rev()
                    .take_while(|t| at - **t < TimeDelta::hours(1));
                if hour.count() >= s.max_per_hour as usize {
                    limited += 1;
                    continue;
                }
                opened.push(at);
                opened.len()
            }
        };
        if let Some(ip) = a.source() {
            by_ip.insert((host, ip), (at, incident));
        }
        by_rule.insert((host, &a.rule), (at, incident));
    }
    (total, opened.len(), limited)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(minute: i64, severity: &str, host: &str, ip: &str, rule: &str) -> Alert {
        Alert {
            id: Uuid::nil(),
            severity: severity.into(),
            title: "t".into(),
            host: Some(host.into()),
            src_ip: (!ip.is_empty()).then(|| ip.into()),
            received_at: DateTime::UNIX_EPOCH + TimeDelta::minutes(minute),
            rule: rule.into(),
        }
    }

    #[test]
    fn simulation_groups_and_limits() {
        let mut s = Settings {
            enabled: false,
            min_severity: "high".into(),
            window_minutes: 60,
            max_per_hour: 20,
            playbook_id: None,
            max_runs_per_day: 30,
            lang: "en".into(),
        };
        let list = [
            alert(0, "high", "a", "203.0.113.1", "1"),
            alert(1, "medium", "a", "203.0.113.1", "1"), // below
            alert(50, "critical", "a", "203.0.113.1", "2"), // another rule, same attacker
            alert(100, "high", "a", "203.0.113.1", "1"), // within 60 minutes of the last
            alert(101, "high", "b", "203.0.113.1", "1"), // another host
            alert(102, "high", "c", "127.0.0.1", "1"),   // no useful address: by rule
            alert(103, "high", "c", "", "1"),
            alert(104, "high", "c", "", "2"),
            alert(200, "high", "a", "203.0.113.1", "1"), // window passed
        ];
        assert_eq!(simulate(&s, &list), (8, 5, 0));
        s.max_per_hour = 1;
        assert_eq!(simulate(&s, &list), (8, 3, 3));
    }
}
