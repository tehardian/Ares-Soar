//! Outbound connectors, each triggered by an analyst on one incident:
//! TheHive (export the incident as a case), Cortex (run the configured analyzer on one of the
//! incident's IPs) and Shuffle (send the incident to a workflow webhook). None of them is a
//! response action: ARES sends incident context only; containment stays in the Response Center.

use std::net::IpAddr;

use axum::extract::{Path, State};
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::app::AppState;
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::error::AppError;
use crate::events::db_err;
use crate::incidents::{log, timeline};
use crate::users::model::Role;

const WRITERS: &[Role] = &[Role::Admin, Role::Analyst];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/incidents/{id}/thehive", post(thehive))
        .route("/api/incidents/{id}/cortex", post(cortex))
        .route("/api/incidents/{id}/shuffle", post(shuffle))
}

#[derive(sqlx::FromRow)]
struct Inc {
    number: i64,
    title: String,
    description: String,
    severity: String,
    status: String,
}

async fn incident(st: &AppState, id: Uuid) -> Result<Inc, AppError> {
    sqlx::query_as::<_, Inc>(
        "SELECT number, title, description, severity, status FROM incidents WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&st.db)
    .await
    .map_err(db_err)?
    .ok_or(AppError::NotFound)
}

/// Sends a request and returns its JSON body. Errors are rebuilt from status codes only:
/// reqwest's messages can echo URLs, and a Shuffle webhook URL is a credential.
async fn call(service: &str, req: reqwest::RequestBuilder) -> Result<Value, AppError> {
    let res = req.send().await.map_err(|e| {
        AppError::BadGateway(if e.is_timeout() {
            format!("{service}: timeout")
        } else {
            format!("{service}: connection failed")
        })
    })?;
    match res.status().as_u16() {
        401 | 403 => Err(AppError::BadGateway(format!(
            "{service}: HTTP {}, check the API key",
            res.status().as_u16()
        ))),
        s if !(200..300).contains(&s) => Err(AppError::BadGateway(format!("{service}: HTTP {s}"))),
        _ => Ok(res.json::<Value>().await.unwrap_or(Value::Null)),
    }
}

/// Writes the connector's timeline entry and audit row in one transaction.
async fn record(
    st: &AppState,
    caller: &AuthUser,
    ip: IpAddr,
    id: Uuid,
    body: &str,
    data: Value,
) -> Result<(), AppError> {
    let mut tx = st.db.begin().await.map_err(db_err)?;
    timeline(&mut tx, id, caller, "connector", body, data.clone()).await?;
    log(&mut tx, caller, ip, "incident_sent_to_connector", id, data).await?;
    tx.commit().await.map_err(db_err)
}

fn hive_severity(s: &str) -> u8 {
    match s {
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        _ => 4,
    }
}

async fn thehive(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    caller.require(WRITERS)?;
    let ep = st.config.thehive.as_ref().ok_or(AppError::Unavailable(
        "TheHive not configured: set THEHIVE_BASE_URL and THEHIVE_API_KEY",
    ))?;
    let inc = incident(&st, id).await?;
    // shortcut: two simultaneous exports can both pass this check; add a lock if that ever matters.
    let done: bool = sqlx::query_scalar(
        "SELECT exists(SELECT 1 FROM incident_timeline
                       WHERE incident_id = $1 AND kind = 'connector' AND data->>'connector' = 'thehive')",
    )
    .bind(id)
    .fetch_one(&st.db)
    .await
    .map_err(db_err)?;
    if done {
        return Err(AppError::Conflict(
            "this incident was already exported to TheHive".into(),
        ));
    }
    let tag = format!("INC-{}", inc.number);
    let case = json!({
        "title": format!("[{tag}] {}", inc.title),
        "description": if inc.description.is_empty() { format!("Exported from ARES {tag}.") } else { inc.description.clone() },
        "severity": hive_severity(&inc.severity),
        "tlp": 2,
        "pap": 2,
        "tags": ["ares", tag],
    });
    let req = st
        .http
        .post(format!("{}/api/v1/case", ep.base_url))
        .bearer_auth(ep.key.expose())
        .json(&case);
    let out = call("TheHive", req).await?;
    let data =
        json!({ "connector": "thehive", "case_id": out["_id"], "case_number": out["number"] });
    let body = format!("exported to TheHive as case #{}", out["number"]);
    record(&st, &caller, ip, id, &body, data.clone()).await?;
    Ok(Json(data))
}

#[derive(Deserialize)]
struct CortexReq {
    ip: String,
}

async fn cortex(
    State(st): State<AppState>,
    ClientIp(client): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(r): Json<CortexReq>,
) -> Result<Json<Value>, AppError> {
    caller.require(WRITERS)?;
    let (ep, analyzer) = st.config.cortex.as_ref().ok_or(AppError::Unavailable(
        "Cortex not configured: set CORTEX_BASE_URL, CORTEX_API_KEY and CORTEX_ANALYZER_ID",
    ))?;
    let target: IpAddr =
        r.ip.trim()
            .parse()
            .map_err(|_| AppError::BadRequest("ip: not an IP address".into()))?;
    incident(&st, id).await?;
    // Only addresses already in this incident's evidence are sent out.
    let linked: bool = sqlx::query_scalar(
        "SELECT exists(SELECT 1 FROM incident_events ie JOIN events e ON e.id = ie.event_id
                       WHERE ie.incident_id = $1 AND (e.src_ip = $2::inet OR e.dst_ip = $2::inet))",
    )
    .bind(id)
    .bind(target.to_string())
    .fetch_one(&st.db)
    .await
    .map_err(db_err)?;
    if !linked {
        return Err(AppError::BadRequest(
            "ip: not an address of this incident's events".into(),
        ));
    }
    let run = st
        .http
        .post(format!("{}/api/analyzer/{analyzer}/run", ep.base_url))
        .bearer_auth(ep.key.expose())
        .json(&json!({ "data": target.to_string(), "dataType": "ip", "tlp": 2 }));
    let job = call("Cortex", run).await?;
    let job_id = job["id"]
        .as_str()
        .ok_or_else(|| AppError::BadGateway("Cortex: no job id in response".into()))?
        .to_string();
    // shortcut: waits at most 8 s inside the request; a slower analyzer is recorded as still running.
    let wait = st
        .http
        .get(format!("{}/api/job/{job_id}/waitreport", ep.base_url))
        .query(&[("atMost", "8second")])
        .bearer_auth(ep.key.expose());
    let rep = call("Cortex", wait).await?;
    let status = rep["status"].as_str().unwrap_or("Unknown").to_string();
    let taxonomies = rep["report"]["summary"]["taxonomies"].clone();
    let levels: Vec<String> = taxonomies
        .as_array()
        .into_iter()
        .flatten()
        .map(|t| {
            format!(
                "{}:{}={} ({})",
                t["namespace"].as_str().unwrap_or(""),
                t["predicate"].as_str().unwrap_or(""),
                t["value"],
                t["level"].as_str().unwrap_or("")
            )
        })
        .collect();
    let data = json!({ "connector": "cortex", "ip": target.to_string(), "analyzer": analyzer,
                       "job_id": job_id, "status": status, "taxonomies": taxonomies });
    let body = if levels.is_empty() {
        format!("Cortex analyzer on {target}: {status}")
    } else {
        format!(
            "Cortex analyzer on {target}: {status}, {}",
            levels.join("; ")
        )
    };
    record(&st, &caller, client, id, &body, data.clone()).await?;
    Ok(Json(data))
}

async fn shuffle(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    caller.require(WRITERS)?;
    let url = st
        .config
        .shuffle_webhook_url
        .as_ref()
        .ok_or(AppError::Unavailable(
            "Shuffle not configured: set SHUFFLE_WEBHOOK_URL",
        ))?;
    let inc = incident(&st, id).await?;
    let payload = json!({
        "source": "ares",
        "incident": { "id": id, "number": inc.number, "title": inc.title, "severity": inc.severity,
                      "status": inc.status, "description": inc.description },
        "sent_by": caller.username,
    });
    let out = call("Shuffle", st.http.post(url.expose()).json(&payload)).await?;
    let data = json!({ "connector": "shuffle", "execution_id": out["execution_id"] });
    let body = match out["execution_id"].as_str() {
        Some(x) => format!("sent to Shuffle workflow (execution {x})"),
        None => "sent to Shuffle workflow".to_string(),
    };
    record(&st, &caller, ip, id, &body, data.clone()).await?;
    Ok(Json(data))
}

#[cfg(test)]
mod tests {
    #[test]
    fn severity_maps_to_thehive_scale() {
        assert_eq!(
            ["low", "medium", "high", "critical"].map(super::hive_severity),
            [1, 2, 3, 4]
        );
    }
}
