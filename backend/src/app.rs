use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::config::Config;
use crate::error::AppError;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: PgPool,
    pub redis: redis::aio::ConnectionManager,
    /// Outbound HTTP for integrations; 10 s cap per call.
    pub http: reqwest::Client,
    pub notify: crate::notify_senders::Notify,
}

impl AppState {
    /// Connects the runtime (ares_app) pool and Redis. Fails if either is unreachable.
    pub async fn connect(config: Arc<Config>) -> anyhow::Result<AppState> {
        let db = PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(Duration::from_secs(5))
            .connect(config.database_url.expose())
            .await
            .map_err(|e| anyhow::anyhow!("postgres unreachable: {e}"))?;
        let redis = redis::Client::open(config.redis_url.expose())?
            .get_connection_manager()
            .await
            .map_err(|e| anyhow::anyhow!("redis unreachable: {e}"))?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("ares-soar")
            .build()?;
        Ok(AppState {
            config,
            db,
            redis,
            http,
            notify: crate::notify_senders::Notify::new()?,
        })
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .merge(crate::auth::routes::router())
        .merge(crate::users::routes::router())
        .merge(crate::audit_routes::router())
        .merge(crate::events::router())
        .merge(crate::incidents::router())
        .merge(crate::wazuh::router())
        .merge(crate::intel::router())
        .merge(crate::analysis::router())
        .merge(crate::response::router())
        .merge(crate::settings::router())
        .merge(crate::llm_profiles::router())
        .merge(crate::connector_settings::router())
        .merge(crate::notifications::router())
        .merge(crate::metrics::router())
        .merge(crate::inventory::router())
        .merge(crate::connectors::router())
        .merge(crate::playbooks::router())
        .merge(crate::auto_incidents::router())
        .layer(RequestBodyLimitLayer::new(64 * 1024))
        // Evidence uploads get their own body cap; layers above don't reach routes merged after them.
        .merge(
            crate::evidence::router().layer(RequestBodyLimitLayer::new(crate::evidence::MAX_BYTES)),
        )
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(15),
        ))
        // A model call can take longer than 15 s; llm::CALL_TIMEOUT ends it before this does.
        .merge(
            crate::summary::router()
                .merge(crate::proposals::router())
                .merge(crate::playbook_draft::router())
                .merge(crate::llm_profiles::test_router())
                .layer(RequestBodyLimitLayer::new(64 * 1024))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    Duration::from_secs(180),
                )),
        )
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn ready(State(st): State<AppState>) -> Result<Json<Value>, AppError> {
    sqlx::query("SELECT 1")
        .execute(&st.db)
        .await
        .map_err(|_| AppError::Unavailable("postgres"))?;
    redis::cmd("PING")
        .query_async::<String>(&mut st.redis.clone())
        .await
        .map_err(|_| AppError::Unavailable("redis"))?;
    Ok(Json(json!({ "status": "ready" })))
}
