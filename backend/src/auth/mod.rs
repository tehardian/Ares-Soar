pub mod password;
pub mod rate_limit;
pub mod routes;
pub mod session;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum_extra::extract::CookieJar;
use uuid::Uuid;

use crate::app::AppState;
use crate::error::AppError;
use crate::users::model::Role;

/// The logged-in caller. Missing/expired session → 401; Redis failure → 503.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: Uuid,
    pub username: String,
    pub role: Role,
    pub session_raw: String,
}

impl AuthUser {
    /// ARES itself, for automatic playbook runs. The extractor below never yields it, so no request
    /// can act as ARES.
    pub(crate) fn ares() -> Self {
        AuthUser {
            id: Uuid::nil(),
            username: crate::auto_incidents::ACTOR.into(),
            role: Role::Analyst,
            session_raw: String::new(),
        }
    }

    /// The account to record; None for ARES.
    pub(crate) fn user_id(&self) -> Option<Uuid> {
        (!self.id.is_nil()).then_some(self.id)
    }

    pub fn require(&self, allowed: &[Role]) -> Result<(), AppError> {
        if allowed.contains(&self.role) {
            Ok(())
        } else {
            Err(AppError::Forbidden)
        }
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, AppError> {
        let jar = CookieJar::from_headers(&parts.headers);
        let raw = jar
            .get(session::COOKIE)
            .map(|c| c.value().to_string())
            .ok_or(AppError::Unauthorized)?;
        let data = session::load(&st.redis, &raw)
            .await
            .map_err(|_| AppError::Unavailable("redis"))?
            .ok_or(AppError::Unauthorized)?;
        // The DB, not the cached session, decides active state and role: revocation can't fail open.
        let user = routes::find_user_by_id(st, data.user_id).await?;
        let Some(user) = user.filter(|u| u.is_active) else {
            let _ = session::destroy(&st.redis, &raw, data.user_id).await;
            return Err(AppError::Unauthorized);
        };
        Ok(AuthUser {
            id: user.id,
            username: user.username,
            role: user.role,
            session_raw: raw,
        })
    }
}

pub(crate) fn redis_err(_: redis::RedisError) -> AppError {
    AppError::Unavailable("redis")
}
