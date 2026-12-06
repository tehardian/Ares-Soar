use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::password;
use crate::error::AppError;
use crate::users::model::validate_username;

/// Creates an admin. Never modifies an existing account.
pub async fn create_admin(
    db: &PgPool,
    username: &str,
    password: &str,
    force: bool,
) -> Result<Uuid, AppError> {
    validate_username(username)?;
    password::validate(password)?;
    let db_err = |e: sqlx::Error| AppError::Internal(e.into());

    if !force {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND is_active)",
        )
        .fetch_one(db)
        .await
        .map_err(db_err)?;
        if exists {
            return Err(AppError::Conflict("admin already exists".into()));
        }
    }

    let hash = password::hash_async(password).await?;
    let mut tx = db.begin().await.map_err(db_err)?;
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, $2, 'admin')
         ON CONFLICT (username) DO NOTHING RETURNING id",
    )
    .bind(username)
    .bind(hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let id = id.ok_or_else(|| AppError::Conflict("username taken".into()))?;

    audit::record(
        &mut *tx,
        AuditEntry {
            actor_user_id: None,
            actor_username: "system",
            action: "admin_created_cli",
            target_type: Some("user"),
            target_id: Some(id.to_string()),
            outcome: Outcome::Success,
            source_ip: None,
            details: json!({ "username": username, "forced": force }),
        },
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(id)
}
