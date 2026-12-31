//! Playbooks: ordered steps that admins build in the UI, and their runs on incidents. Steps come
//! from a fixed list, each doing what one button already does. `playbook_runner` carries them out.

use std::net::IpAddr;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::error::AppError;
use crate::events::{db_err, len_in, limit_of, one_of};
use crate::incidents::{SEVERITIES, lock_open, timeline};
use crate::llm_profiles::{Active, active};
use crate::response;
use crate::users::model::Role;

const WRITERS: &[Role] = &[Role::Admin, Role::Analyst];
const MAX_STEPS: usize = 10;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/playbooks", get(list).post(create))
        .route("/api/playbooks/{id}", put(update))
        .route("/api/playbooks/{id}/archive", post(archive))
        .route("/api/playbook-runs", get(all_runs))
        .route("/api/playbook-runs/{id}/retry", post(retry))
        .route("/api/playbook-runs/{id}/cancel", post(cancel))
        .route(
            "/api/incidents/{id}/playbook-runs",
            get(incident_runs).post(start),
        )
        .route("/api/incidents/{id}/playbook-targets", get(targets))
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    Severity,
    Verdict,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetFrom {
    /// Picked by the person who starts the run.
    Chosen,
    /// Proposed by the AI analyst.
    Ai,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Step {
    Enrich,
    AiSummary,
    Condition { field: Field, at_least: String },
    Shuffle,
    BlockIp { target: TargetFrom },
}

pub(crate) fn check_steps(steps: &[Step]) -> Result<(), AppError> {
    let bad = |m: &str| Err(AppError::BadRequest(m.into()));
    if !(1..=MAX_STEPS).contains(&steps.len()) {
        return bad("a playbook needs 1 to 10 steps");
    }
    let blocks = steps.iter().filter(|s| matches!(s, Step::BlockIp { .. }));
    if blocks.count() > 1 {
        return bad("a playbook can have only one block step");
    }
    for s in steps {
        if let Step::Condition { field, at_least } = s {
            let allowed = match field {
                Field::Severity => SEVERITIES,
                Field::Verdict => &["suspicious", "malicious"],
            };
            one_of("at_least", at_least, allowed)?;
        }
    }
    Ok(())
}

pub(crate) fn needs_target(steps: &[Step]) -> bool {
    steps.contains(&Step::BlockIp {
        target: TargetFrom::Chosen,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn audit_row(
    db: &mut PgConnection,
    caller: &AuthUser,
    ip: IpAddr,
    action: &str,
    kind: &str,
    id: Uuid,
    outcome: Outcome,
    details: Value,
) -> Result<(), AppError> {
    let entry = AuditEntry {
        actor_user_id: caller.user_id(),
        actor_username: &caller.username,
        action,
        target_type: Some(kind),
        target_id: Some(id.to_string()),
        outcome,
        source_ip: Some(ip),
        details,
    };
    audit::record(db, entry).await
}

// ---------- playbooks ----------

/// Where each kind of step sends data now, and whether it can work, so a person knows before starting.
async fn services(st: &AppState) -> Result<Value, AppError> {
    let intel: Vec<&str> = crate::settings::providers(st)
        .await?
        .iter()
        .filter(|p| p.enabled && p.key.is_some())
        .map(|p| p.name)
        .collect();
    let ai = match active(st).await? {
        Active::Ready(t) => {
            json!({ "ready": true, "to": [format!("{} ({})", t.model, t.base_url)] })
        }
        _ => json!({ "ready": false, "to": [] }),
    };
    let shuffle = crate::connector_settings::connector(st, "shuffle")
        .await
        .is_ok();
    Ok(json!({
        "enrich": { "ready": !intel.is_empty(), "to": intel },
        "ai": ai,
        "shuffle": { "ready": shuffle, "to": if shuffle { vec!["Shuffle"] } else { vec![] } },
    }))
}

async fn list(State(st): State<AppState>, _: AuthUser) -> Result<Json<Value>, AppError> {
    let items: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(x) FROM (
             SELECT p.id, p.name, p.description, p.steps, p.enabled, p.updated_at,
                    u.username::text AS updated_by_username,
                    (SELECT count(*) FROM playbook_runs r WHERE r.playbook_id = p.id) AS runs,
                    (SELECT count(*) FROM playbook_runs r
                     WHERE r.playbook_id = p.id AND r.status = 'completed') AS completed,
                    exists(SELECT 1 FROM auto_incident_settings a
                           WHERE a.enabled AND a.playbook_id = p.id) AS automatic
             FROM playbooks p JOIN users u ON u.id = p.updated_by
             WHERE NOT p.archived ORDER BY lower(p.name)) x",
    )
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(
        json!({ "items": items, "services": services(&st).await? }),
    ))
}

#[derive(Deserialize)]
struct Save {
    name: String,
    #[serde(default)]
    description: String,
    steps: Vec<Step>,
    enabled: bool,
}

impl Save {
    fn check(&self) -> Result<(), AppError> {
        len_in("name", &self.name, 1, 80)?;
        len_in("description", &self.description, 0, 500)?;
        check_steps(&self.steps)
    }

    fn details(&self) -> Value {
        json!({ "name": self.name.trim(), "steps": self.steps, "enabled": self.enabled })
    }
}

fn name_taken(e: sqlx::Error) -> AppError {
    match e.as_database_error() {
        Some(d) if d.is_unique_violation() => {
            AppError::Conflict("a playbook with this name already exists".into())
        }
        _ => db_err(e),
    }
}

async fn create(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Json(r): Json<Save>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    caller.require(&[Role::Admin])?;
    r.check()?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO playbooks (name, description, steps, enabled, updated_by)
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(r.name.trim())
    .bind(r.description.trim())
    .bind(json!(r.steps))
    .bind(r.enabled)
    .bind(caller.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(name_taken)?;
    let ok = Outcome::Success;
    audit_row(
        &mut tx,
        &caller,
        ip,
        "playbook_created",
        "playbook",
        id,
        ok,
        r.details(),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

async fn update(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(r): Json<Save>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    r.check()?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let n = sqlx::query(
        "UPDATE playbooks SET name = $2, description = $3, steps = $4, enabled = $5, updated_by = $6,
                updated_at = now() WHERE id = $1 AND NOT archived",
    )
    .bind(id)
    .bind(r.name.trim())
    .bind(r.description.trim())
    .bind(json!(r.steps))
    .bind(r.enabled)
    .bind(caller.id)
    .execute(&mut *tx)
    .await
    .map_err(name_taken)?;
    if n.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    let ok = Outcome::Success;
    audit_row(
        &mut tx,
        &caller,
        ip,
        "playbook_updated",
        "playbook",
        id,
        ok,
        r.details(),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({ "id": id })))
}

/// Hides a playbook for good. Its runs, finished or not, are untouched.
async fn archive(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    caller.require(&[Role::Admin])?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let name: String = sqlx::query_scalar(
        "UPDATE playbooks SET archived = true, updated_by = $2, updated_at = now()
         WHERE id = $1 AND NOT archived RETURNING name",
    )
    .bind(id)
    .bind(caller.id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or(AppError::NotFound)?;
    let (ok, d) = (Outcome::Success, json!({ "name": name }));
    audit_row(
        &mut tx,
        &caller,
        ip,
        "playbook_archived",
        "playbook",
        id,
        ok,
        d,
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- runs ----------

#[derive(Serialize, sqlx::FromRow)]
struct RunOut {
    id: Uuid,
    playbook_id: Uuid,
    playbook_name: String,
    incident_id: Uuid,
    incident_number: i64,
    target: Option<String>,
    status: String,
    /// None: ARES started it.
    started_by: Option<Uuid>,
    started_by_username: String,
    /// The admin who chose this playbook for automatic runs.
    chosen_by_username: Option<String>,
    started_at: DateTime<Utc>,
    ended_at: Option<DateTime<Utc>>,
    steps: Value,
}

async fn runs(
    st: &AppState,
    incident: Option<Uuid>,
    run: Option<Uuid>,
    limit: i64,
) -> Result<Vec<RunOut>, AppError> {
    sqlx::query_as::<_, RunOut>(
        "SELECT r.id, r.playbook_id, r.playbook_name, r.incident_id, i.number AS incident_number,
                host(r.target) AS target, r.status, r.started_by, COALESCE(u.username::text, 'ARES') AS started_by_username,
                c.username::text AS chosen_by_username,
                r.started_at, r.ended_at,
                (SELECT jsonb_agg(jsonb_build_object('step', s.step, 'status', s.status, 'attempts', s.attempts,
                            'result', s.result, 'error', s.error, 'action_id', s.action_id,
                            'finished_at', s.finished_at) ORDER BY s.position)
                 FROM playbook_run_steps s WHERE s.run_id = r.id) AS steps
         FROM playbook_runs r JOIN incidents i ON i.id = r.incident_id
         LEFT JOIN users u ON u.id = r.started_by LEFT JOIN users c ON c.id = r.chosen_by
         WHERE ($1::uuid IS NULL OR r.incident_id = $1) AND ($2::uuid IS NULL OR r.id = $2)
         ORDER BY r.started_at DESC LIMIT $3",
    )
    .bind(incident)
    .bind(run)
    .bind(limit)
    .fetch_all(&st.db)
    .await
    .map_err(db_err)
}

async fn one_run(st: &AppState, id: Uuid) -> Result<RunOut, AppError> {
    let found = runs(st, None, Some(id), 1).await?.pop();
    found.ok_or(AppError::NotFound)
}

#[derive(Deserialize)]
struct RunsQuery {
    limit: Option<i64>,
}

async fn all_runs(
    State(st): State<AppState>,
    _: AuthUser,
    Query(q): Query<RunsQuery>,
) -> Result<Json<Value>, AppError> {
    let items = runs(&st, None, None, limit_of(q.limit)).await?;
    Ok(Json(json!({ "items": items })))
}

async fn incident_runs(
    State(st): State<AppState>,
    _: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    let items = runs(&st, Some(id), None, 20).await?;
    Ok(Json(json!({ "items": items })))
}

/// The addresses a person may choose for a block step now, or why there are none.
async fn targets(
    State(st): State<AppState>,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    caller.require(WRITERS)?;
    let ips: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT host(ip) FROM incident_events ie JOIN events e ON e.id = ie.event_id,
                LATERAL (VALUES (e.src_ip), (e.dst_ip)) v(ip)
         WHERE ie.incident_id = $1 AND ip IS NOT NULL ORDER BY 1 LIMIT 200",
    )
    .bind(id)
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    let ips: Vec<IpAddr> = ips.iter().filter_map(|s| s.parse().ok()).collect();
    Ok(Json(match response::eligible(&st, id, &ips).await {
        Ok(ok) => json!({ "items": ok, "reason": null }),
        Err(AppError::Conflict(why)) => json!({ "items": [], "reason": why }),
        Err(e) => return Err(e),
    }))
}

#[derive(Deserialize)]
struct Start {
    playbook_id: Uuid,
    target: Option<String>,
    lang: Option<String>,
}

fn already_running(e: sqlx::Error) -> AppError {
    match e.as_database_error() {
        Some(d) if d.is_unique_violation() => {
            AppError::Conflict("this playbook is already running on this incident".into())
        }
        _ => db_err(e),
    }
}

async fn start(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(incident): Path<Uuid>,
    Json(r): Json<Start>,
) -> Result<(StatusCode, Json<RunOut>), AppError> {
    caller.require(WRITERS)?;
    let lang = r.lang.as_deref().unwrap_or("en");
    one_of("lang", lang, &["en", "id"])?;
    let (name, steps, enabled): (String, sqlx::types::Json<Vec<Step>>, bool) =
        sqlx::query_as("SELECT name, steps, enabled FROM playbooks WHERE id = $1 AND NOT archived")
            .bind(r.playbook_id)
            .fetch_optional(&st.db)
            .await
            .map_err(db_err)?
            .ok_or(AppError::NotFound)?;
    if !enabled {
        return Err(AppError::Conflict("this playbook is turned off".into()));
    }
    let target = if needs_target(&steps) {
        let t = r.target.as_deref().unwrap_or_default().trim();
        let t: IpAddr = t
            .parse()
            .map_err(|_| AppError::BadRequest("target must be an IP address".into()))?;
        // The policy runs again when the block step is reached, and again at approval.
        if let Err(e) = response::eligible(&st, incident, &[t]).await {
            let details = json!({ "playbook_id": r.playbook_id, "playbook": name, "target": t, "reason": e.public() });
            let mut c = st.db.acquire().await.map_err(db_err)?;
            let (a, no) = ("playbook_run_started", Outcome::Denied);
            audit_row(&mut c, &caller, ip, a, "incident", incident, no, details).await?;
            return Err(e);
        }
        Some(t.to_string())
    } else {
        None
    };
    let mut tx = st.db.begin().await.map_err(db_err)?;
    // Keeps the incident from closing meanwhile. Not `lock_open`: a run that is ending may hold the
    // unique index entry this insert waits for while it waits for the incident itself.
    let status: String = sqlx::query_scalar("SELECT status FROM incidents WHERE id = $1 FOR SHARE")
        .bind(incident)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or(AppError::NotFound)?;
    if status == "closed" {
        return Err(AppError::Conflict("incident is closed".into()));
    }
    let new = NewRun {
        playbook: r.playbook_id,
        name: &name,
        steps: &steps,
        incident,
        target,
        lang,
    };
    let id = insert_run(&mut tx, &new, By::Person(&caller, ip)).await?;
    tx.commit().await.map_err(db_err)?;
    Ok((StatusCode::CREATED, Json(one_run(&st, id).await?)))
}

pub(crate) struct NewRun<'a> {
    pub playbook: Uuid,
    pub name: &'a str,
    pub steps: &'a [Step],
    pub incident: Uuid,
    pub target: Option<String>,
    pub lang: &'a str,
}

pub(crate) enum By<'a> {
    Person(&'a AuthUser, IpAddr),
    /// ARES, with the playbook this admin chose.
    Ares(Uuid),
}

/// Queues a run with its own copy of the steps, and records it. The caller has done the checks.
pub(crate) async fn insert_run(
    tx: &mut PgConnection,
    new: &NewRun<'_>,
    by: By<'_>,
) -> Result<Uuid, AppError> {
    let (caller, ip, chosen_by) = match by {
        By::Person(c, ip) => (c.clone(), Some(ip), None),
        By::Ares(admin) => (AuthUser::ares(), None, Some(admin)),
    };
    let NewRun {
        name,
        steps,
        incident,
        target,
        ..
    } = new;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO playbook_runs (playbook_id, playbook_name, incident_id, target, lang, started_by, started_ip, chosen_by)
         VALUES ($1, $2, $3, $4::inet, $5, $6, $7::inet, $8) RETURNING id",
    )
    .bind(new.playbook)
    .bind(name)
    .bind(incident)
    .bind(target)
    .bind(new.lang)
    .bind(caller.user_id())
    .bind(ip.map(|ip| ip.to_string()))
    .bind(chosen_by)
    .fetch_one(&mut *tx)
    .await
    .map_err(already_running)?;
    for (i, step) in steps.iter().enumerate() {
        sqlx::query("INSERT INTO playbook_run_steps (run_id, position, step) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(i as i32)
            .bind(json!(step))
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
    }
    let mut details = json!({ "playbook": name, "playbook_id": new.playbook, "incident_id": incident,
        "target": target, "steps": steps });
    if chosen_by.is_some() {
        details["automatic"] = json!(true);
        details["chosen_by"] = json!(chosen_by);
    }
    let data = json!({ "run_id": id });
    let body = format!("playbook \"{name}\" started");
    timeline(&mut *tx, *incident, &caller, "playbook", &body, data).await?;
    let entry = AuditEntry {
        actor_user_id: caller.user_id(),
        actor_username: &caller.username,
        action: "playbook_run_started",
        target_type: Some("playbook_run"),
        target_id: Some(id.to_string()),
        outcome: Outcome::Success,
        source_ip: ip,
        details,
    };
    audit::record(&mut *tx, entry).await?;
    Ok(id)
}

/// (status, incident, position) of a run, locked for the transaction.
async fn lock_run(db: &mut PgConnection, id: Uuid) -> Result<(String, Uuid, i32), AppError> {
    sqlx::query_as(
        "SELECT status, incident_id, position FROM playbook_runs WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(db)
    .await
    .map_err(db_err)?
    .ok_or(AppError::NotFound)
}

/// Takes a failed run up again at the step that failed. Only for the person who started it: its block
/// request is filed in their name, so anyone else could retry it and then approve it alone.
async fn retry(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<RunOut>, AppError> {
    caller.require(WRITERS)?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let (status, incident, position) = lock_run(&mut tx, id).await?;
    let (starter, name, usable): (Option<Uuid>, String, bool) = sqlx::query_as(
        "SELECT r.started_by, r.playbook_name, p.enabled AND NOT p.archived
         FROM playbook_runs r JOIN playbooks p ON p.id = r.playbook_id WHERE r.id = $1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let no = |m: &str| Err(AppError::Conflict(m.into()));
    if starter.is_none() {
        return no("an automatic run cannot be retried; start the playbook yourself instead");
    }
    if starter != Some(caller.id) {
        return no("only the person who started this run can retry it; start a new run instead");
    }
    if !usable {
        return no("this playbook is turned off");
    }
    if status != "failed" {
        return Err(AppError::Conflict(
            "only a failed run can be retried".into(),
        ));
    }
    lock_open(&mut tx, incident).await?;
    sqlx::query(
        "UPDATE playbook_run_steps SET status = 'pending', error = NULL, result = '{}', action_id = NULL,
                started_at = NULL, finished_at = NULL WHERE run_id = $1 AND position = $2",
    )
    .bind(id)
    .bind(position)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "UPDATE playbook_runs SET status = 'queued', ended_at = NULL, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(already_running)?;
    let (body, data) = (
        format!("playbook \"{name}\" retried"),
        json!({ "run_id": id }),
    );
    timeline(&mut tx, incident, &caller, "playbook", &body, data).await?;
    let (a, ok) = ("playbook_run_retried", Outcome::Success);
    let details = json!({ "incident_id": incident, "from_step": position + 1 });
    audit_row(&mut tx, &caller, ip, a, "playbook_run", id, ok, details).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(one_run(&st, id).await?))
}

/// Stops before the next step. A step in progress finishes, and a block request already made stays
/// in the Response Center.
async fn cancel(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<RunOut>, AppError> {
    caller.require(WRITERS)?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let (status, incident, position) = lock_run(&mut tx, id).await?;
    if !["queued", "running", "waiting_approval"].contains(&status.as_str()) {
        return Err(AppError::Conflict("this run has already ended".into()));
    }
    let name: String = sqlx::query_scalar(
        "UPDATE playbook_runs SET status = 'cancelled', ended_at = now(), updated_at = now()
         WHERE id = $1 RETURNING playbook_name",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "UPDATE playbook_run_steps SET status = 'cancelled', finished_at = now()
         WHERE run_id = $1 AND position = $2 AND status IN ('pending', 'waiting')",
    )
    .bind(id)
    .bind(position)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let body = format!("playbook \"{name}\" cancelled");
    let data = json!({ "run_id": id });
    timeline(&mut tx, incident, &caller, "playbook", &body, data).await?;
    let (a, ok) = ("playbook_run_cancelled", Outcome::Success);
    let details = json!({ "incident_id": incident, "at_step": position + 1 });
    audit_row(&mut tx, &caller, ip, a, "playbook_run", id, ok, details).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(one_run(&st, id).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn steps(v: Value) -> Result<(), String> {
        let s: Vec<Step> = serde_json::from_value(v).map_err(|e| e.to_string())?;
        check_steps(&s).map_err(|e| e.to_string())
    }

    #[test]
    fn only_known_steps_within_limits() {
        let block = json!({ "type": "block_ip", "target": "chosen" });
        let sev = |v: &str| json!({ "type": "condition", "field": "severity", "at_least": v });
        let ver = |v: &str| json!({ "type": "condition", "field": "verdict", "at_least": v });
        let all = json!([{ "type": "enrich" }, ver("suspicious"), sev("high"),
            { "type": "ai_summary" }, { "type": "shuffle" }, block]);
        assert_eq!(steps(all), Ok(()));
        for bad in [
            json!([]),
            json!(vec![json!({ "type": "enrich" }); 11]),
            json!([block, { "type": "block_ip", "target": "ai" }]),
            json!([{ "type": "run_command", "cmd": "id" }]),
            json!([{ "type": "block_ip", "target": "198.51.100.7" }]),
            json!([{ "type": "block_ip" }]),
            json!([sev("malicious")]),
            json!([ver("harmless")]),
        ] {
            assert!(steps(bad.clone()).is_err(), "{bad}");
        }
    }
}
