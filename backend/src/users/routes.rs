use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::model::{Role, validate_username};
use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::routes::find_user_by_id;
use crate::auth::{AuthUser, password, redis_err, session};
use crate::client_ip::ClientIp;
use crate::error::AppError;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/users", get(list).post(create))
        .route("/api/users/{id}", patch(update))
        .route("/api/users/{id}/password", post(reset_password))
}

/// A user as the API shows it: never the password hash.
#[derive(Serialize, sqlx::FromRow)]
struct UserOut {
    id: Uuid,
    username: String,
    #[sqlx(try_from = "String")]
    role: Role,
    is_active: bool,
    created_at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct CreateReq {
    username: String,
    password: String,
    role: Role,
}

#[derive(Deserialize)]
struct PatchReq {
    role: Option<Role>,
    is_active: Option<bool>,
}

#[derive(Deserialize)]
struct ResetReq {
    new_password: String,
}

fn db_err(e: sqlx::Error) -> AppError {
    AppError::Internal(e.into())
}

async fn log(
    st: &AppState,
    caller: &AuthUser,
    ip: ClientIp,
    action: &str,
    target: Uuid,
    details: Value,
) -> Result<(), AppError> {
    audit::record(
        &st.db,
        AuditEntry {
            actor_user_id: Some(caller.id),
            actor_username: &caller.username,
            action,
            target_type: Some("user"),
            target_id: Some(target.to_string()),
            outcome: Outcome::Success,
            source_ip: Some(ip.0),
            details,
        },
    )
    .await
}

async fn list(
    State(st): State<AppState>,
    caller: AuthUser,
) -> Result<Json<Vec<UserOut>>, AppError> {
    caller.require(&[Role::Admin])?;
    let users = sqlx::query_as::<_, UserOut>(
        "SELECT id, username::text AS username, role, is_active, created_at FROM users ORDER BY created_at",
    )
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(users))
}

async fn create(
    State(st): State<AppState>,
    ip: ClientIp,
    caller: AuthUser,
    Json(req): Json<CreateReq>,
) -> Result<(StatusCode, Json<UserOut>), AppError> {
    caller.require(&[Role::Admin])?;
    validate_username(&req.username)?;
    password::validate(&req.password)?;
    let hash = password::hash(&req.password)?;
    let user = sqlx::query_as::<_, UserOut>(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, $2, $3)
         ON CONFLICT (username) DO NOTHING
         RETURNING id, username::text AS username, role, is_active, created_at",
    )
    .bind(&req.username)
    .bind(hash)
    .bind(req.role.as_str())
    .fetch_optional(&st.db)
    .await
    .map_err(db_err)?
    .ok_or_else(|| AppError::Conflict("username taken".into()))?;
    log(
        &st,
        &caller,
        ip,
        "user_created",
        user.id,
        json!({ "username": user.username, "role": user.role }),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(user)))
}

async fn update(
    State(st): State<AppState>,
    ip: ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(req): Json<PatchReq>,
) -> Result<Json<UserOut>, AppError> {
    caller.require(&[Role::Admin])?;
    if id == caller.id
        && (req.role.is_some_and(|r| r != Role::Admin) || req.is_active == Some(false))
    {
        return Err(AppError::BadRequest(
            "you cannot demote or deactivate yourself".into(),
        ));
    }
    let before = find_user_by_id(&st, id).await?.ok_or(AppError::NotFound)?;
    let after = sqlx::query_as::<_, UserOut>(
        "UPDATE users SET role = COALESCE($1, role), is_active = COALESCE($2, is_active), updated_at = now()
         WHERE id = $3
         RETURNING id, username::text AS username, role, is_active, created_at",
    )
    .bind(req.role.map(Role::as_str))
    .bind(req.is_active)
    .bind(id)
    .fetch_one(&st.db)
    .await
    .map_err(db_err)?;

    let ip = ip.0;
    if before.role != after.role {
        log(
            &st,
            &caller,
            ClientIp(ip),
            "user_role_changed",
            id,
            json!({ "old": before.role, "new": after.role }),
        )
        .await?;
    }
    if before.is_active != after.is_active {
        let action = if after.is_active {
            "user_activated"
        } else {
            "user_deactivated"
        };
        log(
            &st,
            &caller,
            ClientIp(ip),
            action,
            id,
            json!({ "old": before.is_active, "new": after.is_active }),
        )
        .await?;
    }
    if before.role != after.role || before.is_active != after.is_active {
        session::revoke_all(&st.redis, id)
            .await
            .map_err(redis_err)?;
    }
    Ok(Json(after))
}

async fn reset_password(
    State(st): State<AppState>,
    ip: ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(req): Json<ResetReq>,
) -> Result<StatusCode, AppError> {
    caller.require(&[Role::Admin])?;
    password::validate(&req.new_password)?;
    let hash = password::hash(&req.new_password)?;
    let n = sqlx::query("UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2")
        .bind(hash)
        .bind(id)
        .execute(&st.db)
        .await
        .map_err(db_err)?
        .rows_affected();
    if n == 0 {
        return Err(AppError::NotFound);
    }
    session::revoke_all(&st.redis, id)
        .await
        .map_err(redis_err)?;
    log(&st, &caller, ip, "password_reset", id, json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}
