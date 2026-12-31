//! Security analytics measured from ARES's own records. Each metric carries its sample size and is
//! null (with a reason) when there is nothing to measure: no estimates, no placeholders.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::app::AppState;
use crate::auth::AuthUser;
use crate::error::AppError;
use crate::events::db_err;

pub fn router() -> Router<AppState> {
    Router::new().route("/api/metrics", get(metrics))
}

#[derive(sqlx::FromRow)]
struct Row {
    mttd_s: Option<f64>,
    mttd_n: i64,
    auto_s: Option<f64>,
    auto_n: i64,
    mttr_s: Option<f64>,
    mttr_n: i64,
    executed: i64,
    passed: i64,
    rolled_back: i64,
    rollback_failed: i64,
    false_positive: i64,
    dispositioned: i64,
}

async fn metrics(State(st): State<AppState>, _: AuthUser) -> Result<Json<Value>, AppError> {
    let r = sqlx::query_as::<_, Row>(
        // MTTD: first linked event's occurred_at to the incident's creation; incidents ARES made
        // by itself are measured apart, because they take seconds by design.
        // MTTR: incident creation to resolved_at.
        // Response success: executed actions whose verification passed (verified or later rolled back).
        "WITH d AS (
            SELECT i.created_by IS NULL AS auto, i.created_at - min(e.occurred_at) AS gap
            FROM incidents i JOIN incident_events ie ON ie.incident_id = i.id JOIN events e ON e.id = ie.event_id
            GROUP BY i.id
         )
         SELECT
            (SELECT extract(epoch FROM avg(gap))::float8 FROM d WHERE NOT auto AND gap >= interval '0') AS mttd_s,
            (SELECT count(*) FROM d WHERE NOT auto AND gap >= interval '0') AS mttd_n,
            (SELECT extract(epoch FROM avg(gap))::float8 FROM d WHERE auto AND gap >= interval '0') AS auto_s,
            (SELECT count(*) FROM d WHERE auto AND gap >= interval '0') AS auto_n,
            (SELECT extract(epoch FROM avg(resolved_at - created_at))::float8 FROM incidents WHERE resolved_at IS NOT NULL) AS mttr_s,
            (SELECT count(*) FROM incidents WHERE resolved_at IS NOT NULL) AS mttr_n,
            (SELECT count(*) FROM response_actions WHERE executed_at IS NOT NULL) AS executed,
            (SELECT count(*) FROM response_actions WHERE status IN ('verified', 'rolled_back')) AS passed,
            (SELECT count(*) FROM response_actions WHERE status = 'rolled_back') AS rolled_back,
            (SELECT count(*) FROM response_actions WHERE status = 'rollback_failed') AS rollback_failed,
            (SELECT count(*) FROM incidents WHERE disposition = 'false_positive') AS false_positive,
            (SELECT count(*) FROM incidents WHERE disposition IS NOT NULL) AS dispositioned",
    )
    .fetch_one(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(build(&r)))
}

fn build(r: &Row) -> Value {
    let rate = |num: i64, den: i64| (den > 0).then_some(num as f64 / den as f64);
    json!({
        "mttd_seconds": { "value": r.mttd_s, "n": r.mttd_n,
            "definition": "first linked event to incident creation, for incidents made by people",
            "reason": (r.mttd_n == 0).then_some("no incidents with linked events") },
        "mttd_auto_seconds": { "value": r.auto_s, "n": r.auto_n,
            "definition": "first linked event to incident creation, for automatic incidents",
            "reason": (r.auto_n == 0).then_some("no automatic incidents") },
        "mttr_seconds": { "value": r.mttr_s, "n": r.mttr_n,
            "definition": "incident creation to resolution",
            "reason": (r.mttr_n == 0).then_some("no resolved incidents") },
        "response_success_rate": { "value": rate(r.passed, r.executed), "n": r.executed,
            "definition": "executed actions whose verification passed",
            "reason": (r.executed == 0).then_some("no executed response actions") },
        "rollback_success_rate": { "value": rate(r.rolled_back, r.rolled_back + r.rollback_failed),
            "n": r.rolled_back + r.rollback_failed,
            "definition": "rolled-back actions whose removal was verified, of all actions with a rollback attempt",
            "reason": (r.rolled_back + r.rollback_failed == 0).then_some("no rollbacks attempted") },
        "false_positive_rate": { "value": rate(r.false_positive, r.dispositioned), "n": r.dispositioned,
            "definition": "incidents given the false_positive disposition, of all incidents with a disposition",
            "reason": (r.dispositioned == 0).then_some("no incident has a disposition yet") },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_lab_reports_nulls_with_reasons() {
        let v = build(&Row {
            mttd_s: None,
            mttd_n: 0,
            auto_s: None,
            auto_n: 0,
            mttr_s: None,
            mttr_n: 0,
            executed: 0,
            passed: 0,
            rolled_back: 0,
            rollback_failed: 0,
            false_positive: 0,
            dispositioned: 0,
        });
        assert!(v["mttd_seconds"]["value"].is_null());
        assert!(v["response_success_rate"]["value"].is_null());
        assert_eq!(v["mttr_seconds"]["reason"], "no resolved incidents");
        assert!(v["rollback_success_rate"]["value"].is_null());
        assert!(v["false_positive_rate"]["value"].is_null());
    }

    #[test]
    fn rate_is_passed_over_executed() {
        let v = build(&Row {
            mttd_s: Some(60.0),
            mttd_n: 1,
            auto_s: None,
            auto_n: 0,
            mttr_s: None,
            mttr_n: 0,
            executed: 4,
            passed: 3,
            rolled_back: 1,
            rollback_failed: 1,
            false_positive: 1,
            dispositioned: 4,
        });
        assert_eq!(v["response_success_rate"]["value"], 0.75);
        assert!(v["response_success_rate"]["reason"].is_null());
        assert_eq!(v["rollback_success_rate"]["value"], 0.5);
        assert_eq!(v["false_positive_rate"]["value"], 0.25);
    }
}
