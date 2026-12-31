use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    Analyst,
    ReadOnly,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Analyst => "analyst",
            Role::ReadOnly => "read_only",
        }
    }
}

impl TryFrom<String> for Role {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        match s.as_str() {
            "admin" => Ok(Role::Admin),
            "analyst" => Ok(Role::Analyst),
            "read_only" => Ok(Role::ReadOnly),
            _ => Err(format!("unknown role {s}")),
        }
    }
}

/// 3 to 64 characters from [A-Za-z0-9._-].
pub fn validate_username(name: &str) -> Result<(), crate::error::AppError> {
    let ok = (3..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(crate::error::AppError::BadRequest(
            "username must be 3 to 64 characters: letters, digits, . _ -".into(),
        ))
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    pub password_hash: String,
    #[sqlx(try_from = "String")]
    pub role: Role,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    #[test]
    fn username_rules() {
        use super::validate_username as v;
        assert!(v("ab").is_err());
        assert!(v("a.b_c-1").is_ok());
        assert!(v("has space").is_err());
        assert!(v(&"x".repeat(65)).is_err());
    }
}
