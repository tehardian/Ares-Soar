//! Carries out playbook runs, one step at a time, with PostgreSQL as the queue. A run survives a
//! closed page and a restart. The runner can request a block but never approve one: at a block step
//! it waits until people have decided in the Response Center.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use axum::extract::{Path, State};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::app::AppState;
use crate::audit::{Outcome, PLAYBOOK_RUN};
use crate::auth::{AuthUser, routes::find_user_by_id};
use crate::client_ip::ClientIp;
use crate::error::AppError;
use crate::events::db_err;
use crate::incidents::{SEVERITIES, timeline};
use crate::intel::is_public;
use crate::playbooks::{Field, Step, TargetFrom, audit_row};
use crate::proposals::{self, Proposed};
use crate::response::{self, Created};
use crate::users::model::Role;

/// Runs that can make progress at the same time; an AI step can take minutes.
const WORKERS: usize = 3;
const IDLE: Duration = Duration::from_secs(1);

/// Starts the workers. Call once, after the server owns its port, so no other ARES is running.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        while let Err(e) = recover(&st).await {
            tracing::error!(error = %e, "playbook recovery failed; retrying");
            tokio::time::sleep(IDLE * 5).await;
        }
        for _ in 0..WORKERS {
            let st = st.clone();
            tokio::spawn(async move {
                loop {
                    match advance(&st).await {
                        Ok(true) => {}
                        Ok(false) => tokio::time::sleep(IDLE).await,
                        Err(e) => {
                            tracing::error!(error = %e, "playbook runner");
                            tokio::time::sleep(IDLE * 5).await;
                        }
                    }
                }
            });
        }
    });
}

/// How a step ended.
#[derive(Debug)]
enum End {
    Done(Value),
    /// The playbook ends here on purpose: a condition does not hold, or the AI proposes nothing.
    Stop(Value),
    /// Waiting for people to decide on this response action.
    Wait(Uuid, Value),
    Fail(String),
}

#[derive(sqlx::FromRow, Clone)]
struct Run {
    id: Uuid,
    playbook_name: String,
    incident_id: Uuid,
    target: Option<String>,
    lang: String,
    position: i32,
    /// None: ARES started it.
    started_by: Option<Uuid>,
    started_ip: Option<String>,
}

const RUN: &str =
    "r.id, r.playbook_name, r.incident_id, host(r.target) AS target, r.lang, r.position,
                   r.started_by, host(r.started_ip) AS started_ip";

impl Run {
    fn ip(&self) -> Result<IpAddr, AppError> {
        let Some(ip) = &self.started_ip else {
            return Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED)); // the audit log leaves it empty
        };
        ip.parse()
            .map_err(|e| AppError::Internal(anyhow::anyhow!("stored address: {e}")))
    }

    /// Whoever started the run, with the rights they have now.
    async fn starter(&self, st: &AppState) -> Result<(AuthUser, bool), AppError> {
        let Some(id) = self.started_by else {
            return Ok((AuthUser::ares(), true));
        };
        let u = find_user_by_id(st, id).await?.ok_or(AppError::NotFound)?;
        let allowed = u.is_active && [Role::Admin, Role::Analyst].contains(&u.role);
        let user = AuthUser {
            id: u.id,
            username: u.username,
            role: u.role,
            session_raw: String::new(),
        };
        Ok((user, allowed))
    }
}

/// Takes one decision or one step further. False when there is nothing to do.
pub async fn advance(st: &AppState) -> Result<bool, AppError> {
    if settle_approval(st).await? {
        return Ok(true);
    }
    let Some((run, step, caller)) = claim(st).await? else {
        return Ok(false);
    };
    let Some(step) = step else { return Ok(true) };
    let (s, r, c) = (st.clone(), run.clone(), caller.clone());
    // Its own task, so a panic in a step fails the run instead of ending the worker.
    let end = match tokio::spawn(
        PLAYBOOK_RUN.scope(run.id, async move { execute(&s, &r, &c, step).await }),
    )
    .await
    {
        Ok(Ok(end)) => end,
        Ok(Err(e)) => {
            tracing::warn!(error = ?e, run = %run.id, "playbook step failed");
            End::Fail(e.public())
        }
        Err(e) => {
            tracing::error!(error = %e, run = %run.id, "playbook step panicked");
            End::Fail("internal error".into())
        }
    };
    // The step already happened, so its result must not be lost to a database outage.
    let mut wait = IDLE;
    loop {
        match finish(st, &run, &caller, &end).await {
            Err(e) => {
                tracing::error!(error = %e, run = %run.id, "saving a playbook step");
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(IDLE * 30);
            }
            Ok(()) => return Ok(true),
        }
    }
}

/// Marks what a stopped backend left in progress. Not repeated by itself: data may have been sent.
pub async fn recover(st: &AppState) -> Result<(), AppError> {
    let mut tx = st.db.begin().await.map_err(db_err)?;
    sqlx::query(
        "UPDATE playbook_run_steps SET status = 'interrupted', finished_at = now(),
                error = 'ARES stopped during this step'
         WHERE status = 'running'",
    )
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let runs = sqlx::query_as::<_, Run>(sqlx::AssertSqlSafe(format!(
        "SELECT {RUN} FROM playbook_runs r WHERE r.status = 'running' FOR UPDATE"
    )))
    .fetch_all(&mut *tx)
    .await
    .map_err(db_err)?;
    for run in runs {
        let (caller, _) = run.starter(st).await?;
        end_run(
            &mut tx,
            &run,
            &caller,
            "failed",
            Some("ARES stopped during this step"),
        )
        .await?;
    }
    tx.commit().await.map_err(db_err)
}

/// Locks the next queued run and marks its step as in progress. The run row itself says a step is
/// taken, so two workers never take the same one. The step is None when the run ended here.
async fn claim(st: &AppState) -> Result<Option<(Run, Option<Step>, AuthUser)>, AppError> {
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let run = sqlx::query_as::<_, Run>(sqlx::AssertSqlSafe(format!(
        "SELECT {RUN} FROM playbook_runs r WHERE r.status = 'queued'
         ORDER BY r.updated_at LIMIT 1 FOR UPDATE SKIP LOCKED"
    )))
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let Some(run) = run else { return Ok(None) };
    let (caller, allowed) = run.starter(st).await?;
    let step: Option<Value> = sqlx::query_scalar(
        "SELECT step FROM playbook_run_steps WHERE run_id = $1 AND position = $2",
    )
    .bind(run.id)
    .bind(run.position)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let Some(step) = step else {
        end_run(&mut tx, &run, &caller, "completed", None).await?;
        tx.commit().await.map_err(db_err)?;
        return Ok(Some((run, None, caller)));
    };
    let open: bool = sqlx::query_scalar("SELECT status <> 'closed' FROM incidents WHERE id = $1")
        .bind(run.incident_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
    let step = serde_json::from_value::<Step>(step);
    let refused = if step.is_err() {
        Some("this version of ARES does not know this step")
    } else if !allowed {
        Some("the person who started this run may no longer do this")
    } else if !open {
        Some("incident is closed")
    } else {
        None
    };
    let (Ok(step), None) = (step, refused) else {
        let end = End::Fail(refused.unwrap_or_default().into());
        save(&mut tx, &run, "queued", &caller, &end).await?;
        tx.commit().await.map_err(db_err)?;
        return Ok(Some((run, None, caller)));
    };
    sqlx::query(
        "UPDATE playbook_run_steps SET status = 'running', attempts = attempts + 1, started_at = now()
         WHERE run_id = $1 AND position = $2",
    )
    .bind(run.id)
    .bind(run.position)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    set_status(&mut tx, run.id, "running", run.position).await?;
    // Before the step acts, so the audit log ties whatever it does to this run.
    let details = json!({ "playbook": run.playbook_name, "incident_id": run.incident_id,
        "number": run.position + 1, "step": step });
    let (a, ok) = ("playbook_step_started", Outcome::Success);
    let ip = run.ip()?;
    audit_row(&mut tx, &caller, ip, a, "playbook_run", run.id, ok, details).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Some((run, Some(step), caller)))
}

/// Moves on one run whose block request has been decided.
async fn settle_approval(st: &AppState) -> Result<bool, AppError> {
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let run = sqlx::query_as::<_, Run>(sqlx::AssertSqlSafe(format!(
        "SELECT {RUN} FROM playbook_runs r
         JOIN playbook_run_steps s ON s.run_id = r.id AND s.position = r.position
         JOIN response_actions a ON a.id = s.action_id
         WHERE r.status = 'waiting_approval' AND a.status <> 'pending_approval'
         LIMIT 1 FOR UPDATE OF r SKIP LOCKED"
    )))
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let Some(run) = run else { return Ok(false) };
    let (status, result): (String, Value) = sqlx::query_as(
        "SELECT a.status, s.result FROM playbook_run_steps s JOIN response_actions a ON a.id = s.action_id
         WHERE s.run_id = $1 AND s.position = $2",
    )
    .bind(run.id)
    .bind(run.position)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let end = match status.as_str() {
        "rejected" => {
            let mut r = result;
            r["reason"] = json!("the block was rejected");
            End::Stop(r)
        }
        "rolled_back" => {
            let mut r = result;
            r["reason"] = json!("the block was rolled back");
            End::Stop(r)
        }
        // A failed rollback leaves a verified block in place.
        "verified" | "rollback_failed" => End::Done(result),
        _ => End::Fail("the block could not be verified".into()),
    };
    let (caller, _) = run.starter(st).await?;
    save(&mut tx, &run, "waiting_approval", &caller, &end).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(true)
}

async fn finish(st: &AppState, run: &Run, caller: &AuthUser, end: &End) -> Result<(), AppError> {
    let mut tx = st.db.begin().await.map_err(db_err)?;
    save(&mut tx, run, "running", caller, end).await?;
    tx.commit().await.map_err(db_err)
}

/// Stores a step's result and moves the run on, unless it was cancelled meanwhile. Does nothing when
/// the run is no longer at this step in state `from`: an earlier try was saved but its reply was lost.
async fn save(
    db: &mut PgConnection,
    run: &Run,
    from: &str,
    caller: &AuthUser,
    end: &End,
) -> Result<(), AppError> {
    let (status, position): (String, i32) =
        sqlx::query_as("SELECT status, position FROM playbook_runs WHERE id = $1 FOR UPDATE")
            .bind(run.id)
            .fetch_one(&mut *db)
            .await
            .map_err(db_err)?;
    let cancelled = status == "cancelled";
    if position != run.position || !(cancelled || status == from) {
        return Ok(());
    }
    let empty = json!({});
    let (step, result, error, action) = match end {
        End::Done(r) => ("done", r, None, None),
        End::Stop(r) => ("stopped", r, None, None),
        // The request itself stays in the Response Center.
        End::Wait(a, r) if cancelled => ("cancelled", r, None, Some(*a)),
        End::Wait(a, r) => ("waiting", r, None, Some(*a)),
        End::Fail(why) => ("failed", &empty, Some(why.as_str()), None),
    };
    sqlx::query(
        "UPDATE playbook_run_steps SET status = $3, result = $4, error = $5,
                action_id = COALESCE($6, action_id),
                finished_at = CASE WHEN $3 = 'waiting' THEN NULL ELSE now() END
         WHERE run_id = $1 AND position = $2",
    )
    .bind(run.id)
    .bind(run.position)
    .bind(step)
    .bind(result)
    .bind(error)
    .bind(action)
    .execute(&mut *db)
    .await
    .map_err(db_err)?;
    if cancelled {
        return Ok(());
    }
    match end {
        End::Done(_) => set_status(db, run.id, "queued", run.position + 1).await,
        End::Wait(..) => set_status(db, run.id, "waiting_approval", run.position).await,
        End::Stop(r) => end_run(db, run, caller, "stopped", r["reason"].as_str()).await,
        End::Fail(why) => end_run(db, run, caller, "failed", Some(why)).await,
    }
}

async fn set_status(
    db: &mut PgConnection,
    run: Uuid,
    status: &str,
    position: i32,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE playbook_runs SET status = $2, position = $3, updated_at = now() WHERE id = $1",
    )
    .bind(run)
    .bind(status)
    .bind(position)
    .execute(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

async fn end_run(
    db: &mut PgConnection,
    run: &Run,
    caller: &AuthUser,
    status: &str,
    why: Option<&str>,
) -> Result<(), AppError> {
    set_status(db, run.id, status, run.position).await?;
    sqlx::query("UPDATE playbook_runs SET ended_at = now() WHERE id = $1")
        .bind(run.id)
        .execute(&mut *db)
        .await
        .map_err(db_err)?;
    let mut body = format!("playbook \"{}\" {status}", run.playbook_name);
    if let Some(why) = why {
        body = format!("{body} at step {}: {why}", run.position + 1);
    }
    let data = json!({ "run_id": run.id, "status": status });
    timeline(db, run.incident_id, caller, "playbook", &body, data).await?;
    let outcome = if status == "failed" {
        crate::notifications::queue(db, "playbook_failed", run.id, run.incident_id).await?;
        Outcome::Failure
    } else {
        Outcome::Success
    };
    let details = json!({ "playbook": run.playbook_name, "incident_id": run.incident_id,
        "status": status, "reason": why });
    let (a, ip) = ("playbook_run_ended", run.ip()?);
    audit_row(db, caller, ip, a, "playbook_run", run.id, outcome, details).await
}

/// Does what the matching button does, as whoever started the run.
async fn execute(st: &AppState, run: &Run, caller: &AuthUser, step: Step) -> Result<End, AppError> {
    let (state, id, addr) = (State(st.clone()), Path(run.incident_id), run.ip()?);
    let (ip, who) = (ClientIp(addr), caller.clone());
    match step {
        Step::Enrich => {
            let ready = crate::settings::providers(st).await?;
            if !ready.iter().any(|p| p.enabled && p.key.is_some()) {
                return Ok(End::Fail("no intel provider is set up".into()));
            }
            let axum::Json(out) = crate::analysis::enrich(state, ip, who, id).await?;
            enriched(&out)
        }
        Step::AiSummary => {
            let (_, axum::Json(out)) = crate::summary::summarize(state, ip, who, id).await?;
            Ok(End::Done(json!({ "model": out["meta"]["model"] })))
        }
        Step::Shuffle => {
            let axum::Json(out) = crate::connectors::shuffle(state, ip, who, id).await?;
            Ok(End::Done(json!({ "execution_id": out["execution_id"] })))
        }
        Step::Condition { field, at_least } => {
            condition(st, run.incident_id, field, &at_least).await
        }
        Step::BlockIp { target } => {
            // Made by an earlier try whose result was never saved: wait for that one.
            let earlier: Option<(Uuid, String)> = sqlx::query_as(
                "SELECT id, host(target) FROM response_actions
                 WHERE playbook_run_id = $1 AND status <> 'verification_failed'",
            )
            .bind(run.id)
            .fetch_optional(&st.db)
            .await
            .map_err(db_err)?;
            if let Some((id, target)) = earlier {
                return Ok(End::Wait(id, json!({ "target": target })));
            }
            // In an automatic run nobody looked at the addresses first, so "nothing to block here"
            // is a normal end and not a fault.
            let automatic = run.started_by.is_none();
            let made = match target {
                TargetFrom::Chosen => {
                    let t = run.target.as_deref().and_then(|t| t.parse().ok());
                    if automatic {
                        let Some(t) = t else {
                            let why = "the alert that opened this incident has no usable source IP";
                            return Ok(End::Stop(json!({ "reason": why })));
                        };
                        match response::eligible(st, run.incident_id, &[t]).await {
                            Err(AppError::Conflict(why)) => {
                                return Ok(End::Stop(json!({ "reason": why, "target": t })));
                            }
                            other => other?,
                        };
                    }
                    let t = t.ok_or(AppError::Conflict("this run has no target".into()))?;
                    response::create(st, caller, addr, run.incident_id, t, None).await?
                }
                TargetFrom::Ai => {
                    let p = proposals::ask(st, caller, addr, run.incident_id, &run.lang).await;
                    let p = match p {
                        Err(AppError::Conflict(why)) if automatic => {
                            return Ok(End::Stop(json!({ "reason": why })));
                        }
                        p => p?,
                    };
                    match p {
                        Proposed::Request(made) => made,
                        Proposed::Nothing(why) => {
                            let reason = format!("the AI proposes no action: {why}");
                            return Ok(End::Stop(json!({ "reason": reason })));
                        }
                    }
                }
            };
            Ok(match made {
                Created::Pending(a) => End::Wait(a.id, json!({ "target": a.target })),
                Created::Denied(checks) => {
                    let failed: Vec<&str> = checks
                        .iter()
                        .filter(|c| !c.passed)
                        .map(|c| c.name)
                        .collect();
                    End::Fail(format!(
                        "response policy denied the block: {}",
                        failed.join(", ")
                    ))
                }
            })
        }
    }
}

/// Order of verdicts, worst last.
const VERDICTS: &[&str] = &["unknown", "harmless", "suspicious", "malicious"];

fn rank(order: &[&str], v: &str) -> usize {
    order.iter().position(|o| *o == v).unwrap_or(0)
}

/// The worst verdict per address. Fails when no provider answered: silence is not "harmless".
fn enriched(out: &Value) -> Result<End, AppError> {
    let none = Vec::new();
    let ips = out["enriched"].as_array().unwrap_or(&none);
    let mut found = Vec::new();
    for ip in ips {
        let worst = ip["results"]
            .as_array()
            .unwrap_or(&none)
            .iter()
            .filter(|r| r["status"] == "ok")
            .filter_map(|r| Some((r["verdict"].as_str()?, r["provider"].as_str()?)))
            .max_by_key(|(v, _)| rank(VERDICTS, v));
        if let Some((verdict, provider)) = worst {
            found.push(json!({ "ip": ip["ip"], "verdict": verdict, "provider": provider }));
        }
    }
    if found.is_empty() && !ips.is_empty() {
        return Ok(End::Fail("no intel provider answered".into()));
    }
    Ok(End::Done(json!({ "ips": found })))
}

async fn condition(
    st: &AppState,
    incident: Uuid,
    field: Field,
    at_least: &str,
) -> Result<End, AppError> {
    let (order, found) = match field {
        Field::Severity => {
            let s: String = sqlx::query_scalar("SELECT severity FROM incidents WHERE id = $1")
                .bind(incident)
                .fetch_one(&st.db)
                .await
                .map_err(db_err)?;
            (SEVERITIES, s)
        }
        Field::Verdict => {
            // Every address with the newest answer of each provider, no older than the lookup cache.
            let rows: Vec<(String, Option<String>)> = sqlx::query_as(
                "SELECT DISTINCT ON (v.ip, n.provider) host(v.ip), n.verdict
                 FROM incident_events ie JOIN events e ON e.id = ie.event_id
                 CROSS JOIN LATERAL (VALUES (e.src_ip), (e.dst_ip)) v(ip)
                 LEFT JOIN enrichments n ON n.indicator = v.ip AND n.status = 'ok' AND n.verdict IS NOT NULL
                      AND n.looked_up_at > now() - interval '24 hours'
                 WHERE ie.incident_id = $1 AND v.ip IS NOT NULL
                 ORDER BY v.ip, n.provider, n.looked_up_at DESC",
            )
            .bind(incident)
            .fetch_all(&st.db)
            .await
            .map_err(db_err)?;
            let public = rows
                .into_iter()
                .filter(|(ip, _)| ip.parse().is_ok_and(is_public));
            let (known, silent): (Vec<_>, Vec<_>) = public.partition(|(_, v)| v.is_some());
            let worst = known
                .into_iter()
                .filter_map(|(_, v)| v)
                .max_by_key(|v| rank(VERDICTS, v));
            let Some(v) = worst else {
                return Ok(End::Fail(
                    "no intel result from the last 24 hours to judge".into(),
                ));
            };
            // Silence about an address is not "harmless": a person decides instead.
            if !silent.is_empty() && rank(VERDICTS, &v) < rank(VERDICTS, at_least) {
                let why = "some IPs have no intel result from the last 24 hours, so the condition cannot be judged";
                return Ok(End::Fail(why.into()));
            }
            (VERDICTS, v)
        }
    };
    let mut r = json!({ "found": found });
    Ok(if rank(order, &found) >= rank(order, at_least) {
        End::Done(r)
    } else {
        r["reason"] = json!("the condition is not met");
        End::Stop(r)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worst_verdict_wins_and_silence_fails() {
        let r = |s: &str, v: Value| json!({ "status": s, "verdict": v, "provider": "otx" });
        let out = |rs: Vec<Value>| json!({ "enriched": [{ "ip": "203.0.113.9", "results": rs }] });
        let mixed = out(vec![
            r("ok", json!("malicious")),
            r("ok", json!("harmless")),
            r("error", json!(null)),
        ]);
        let End::Done(d) = enriched(&mixed).unwrap() else {
            panic!()
        };
        assert_eq!(d["ips"][0]["verdict"], "malicious");
        let silent = out(vec![r("rate_limited", json!(null))]);
        assert!(matches!(enriched(&silent).unwrap(), End::Fail(_)));
        // Only private addresses: nothing to look up, which is not a failure.
        let none = json!({ "enriched": [] });
        assert!(matches!(enriched(&none).unwrap(), End::Done(_)));
    }
}
