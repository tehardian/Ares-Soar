use std::net::IpAddr;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{AuthUser, password, rate_limit, redis_err, session};
use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::client_ip::ClientIp;
use crate::config::AppEnv;
use crate::error::AppError;
use crate::users::model::{Role, User};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(me))
        .route("/api/auth/password", post(change_password))
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

#[derive(Serialize)]
pub struct Me {
    id: Uuid,
    username: String,
    role: Role,
}

#[derive(Deserialize)]
struct PasswordReq {
    current_password: String,
    new_password: String,
}

pub fn session_cookie(st: &AppState, raw: String) -> Cookie<'static> {
    Cookie::build((session::COOKIE, raw))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/")
        .secure(st.config.app_env == AppEnv::Production)
        .build()
}

#[allow(clippy::too_many_arguments)]
async fn log<'c>(
    db: impl sqlx::PgExecutor<'c>,
    user_id: Option<Uuid>,
    username: &str,
    action: &str,
    outcome: Outcome,
    ip: IpAddr,
    details: Value,
) -> Result<(), AppError> {
    audit::record(
        db,
        AuditEntry {
            actor_user_id: user_id,
            actor_username: username,
            action,
            target_type: Some("user"),
            target_id: user_id.map(|u| u.to_string()),
            outcome,
            source_ip: Some(ip),
            details,
        },
    )
    .await
}

async fn find_user(st: &AppState, username: &str) -> Result<Option<User>, AppError> {
    sqlx::query_as::<_, User>("SELECT id, username::text AS username, password_hash, role, is_active, created_at, updated_at FROM users WHERE username = $1::citext")
    .bind(username)
    .fetch_optional(&st.db)
    .await
    .map_err(|e| AppError::Internal(e.into()))
}

pub async fn find_user_by_id(st: &AppState, id: Uuid) -> Result<Option<User>, AppError> {
    sqlx::query_as::<_, User>("SELECT id, username::text AS username, password_hash, role, is_active, created_at, updated_at FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&st.db)
        .await
        .map_err(|e| AppError::Internal(e.into()))
}

async fn login(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    jar: CookieJar,
    Json(req): Json<LoginReq>,
) -> Result<(CookieJar, Json<Me>), AppError> {
    let name = req.username.trim();
    if rate_limit::attempt(&st.redis, name, ip)
        .await
        .map_err(redis_err)?
    {
        log(
            &st.db,
            None,
            name,
            "login_blocked",
            Outcome::Denied,
            ip,
            json!({}),
        )
        .await?;
        return Err(AppError::TooManyRequests);
    }

    let user = find_user(&st, name).await?;
    let reason = match &user {
        None => {
            password::dummy_verify_async(&req.password).await;
            Some("unknown_user")
        }
        Some(u) if !password::verify_async(&req.password, &u.password_hash).await => {
            Some("bad_password")
        }
        Some(u) if !u.is_active => Some("inactive"),
        Some(_) => None,
    };
    if let Some(reason) = reason {
        let id = user.as_ref().map(|u| u.id);
        log(
            &st.db,
            id,
            name,
            "login_failure",
            Outcome::Failure,
            ip,
            json!({ "reason": reason }),
        )
        .await?;
        return Err(AppError::Unauthorized);
    }

    let user = user.expect("checked above");
    rate_limit::succeeded(&st.redis, name, ip)
        .await
        .map_err(redis_err)?;
    let raw = session::create(&st.redis, &user).await.map_err(redis_err)?;
    log(
        &st.db,
        Some(user.id),
        &user.username,
        "login_success",
        Outcome::Success,
        ip,
        json!({}),
    )
    .await?;
    Ok((
        jar.add(session_cookie(&st, raw)),
        Json(Me {
            id: user.id,
            username: user.username,
            role: user.role,
        }),
    ))
}

async fn logout(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    user: AuthUser,
    jar: CookieJar,
    Json(_): Json<Value>,
) -> Result<(StatusCode, CookieJar), AppError> {
    session::destroy(&st.redis, &user.session_raw, user.id)
        .await
        .map_err(redis_err)?;
    log(
        &st.db,
        Some(user.id),
        &user.username,
        "logout",
        Outcome::Success,
        ip,
        json!({}),
    )
    .await?;
    Ok((
        StatusCode::NO_CONTENT,
        jar.remove(Cookie::build(session::COOKIE).path("/")),
    ))
}

async fn me(user: AuthUser) -> Json<Me> {
    Json(Me {
        id: user.id,
        username: user.username,
        role: user.role,
    })
}

async fn change_password(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    jar: CookieJar,
    Json(req): Json<PasswordReq>,
) -> Result<(StatusCode, CookieJar), AppError> {
    password::validate(&req.new_password)?;
    let user = find_user_by_id(&st, caller.id)
        .await?
        .ok_or(AppError::Unauthorized)?;
    if !password::verify_async(&req.current_password, &user.password_hash).await {
        log(
            &st.db,
            Some(user.id),
            &user.username,
            "password_changed",
            Outcome::Failure,
            ip,
            json!({ "reason": "bad_current_password" }),
        )
        .await?;
        return Err(AppError::BadRequest("current password is incorrect".into()));
    }
    let hash = password::hash_async(&req.new_password).await?;
    let db_err = |e: sqlx::Error| AppError::Internal(e.into());
    let mut tx = st.db.begin().await.map_err(db_err)?;
    sqlx::query("UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2")
        .bind(hash)
        .bind(user.id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    log(
        &mut *tx,
        Some(user.id),
        &user.username,
        "password_changed",
        Outcome::Success,
        ip,
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    session::revoke_all(&st.redis, user.id)
        .await
        .map_err(redis_err)?;
    let raw = session::create(&st.redis, &user).await.map_err(redis_err)?;
    Ok((StatusCode::NO_CONTENT, jar.add(session_cookie(&st, raw))))
}
