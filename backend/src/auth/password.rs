use std::sync::LazyLock;

use argon2::{Argon2, PasswordHasher, PasswordVerifier};

use crate::error::AppError;

pub fn hash(password: &str) -> anyhow::Result<String> {
    Ok(Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow::anyhow!("hash failed: {e}"))?
        .to_string())
}

pub fn verify(password: &str, hash: &str) -> bool {
    Argon2::default()
        .verify_password(password.as_bytes(), hash)
        .is_ok()
}

pub fn validate(password: &str) -> Result<(), AppError> {
    match password.chars().count() {
        12..=128 => Ok(()),
        _ => Err(AppError::BadRequest(
            "password must be 12 to 128 characters".into(),
        )),
    }
}

static DUMMY: LazyLock<String> =
    LazyLock::new(|| hash(&uuid::Uuid::new_v4().to_string()).expect("dummy hash"));

/// Burns the same time as a real check, so unknown users can't be told apart by timing.
pub fn dummy_verify(password: &str) {
    let _ = verify(password, &DUMMY);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_roundtrip() {
        let h = hash("a-long-enough-pass").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify("a-long-enough-pass", &h));
        assert!(!verify("other-password-xx", &h));
    }

    #[test]
    fn length_limits() {
        assert!(validate(&"x".repeat(11)).is_err());
        assert!(validate(&"x".repeat(12)).is_ok());
        assert!(validate(&"x".repeat(128)).is_ok());
        assert!(validate(&"x".repeat(129)).is_err());
    }
}
