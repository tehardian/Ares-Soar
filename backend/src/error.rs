use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{0}")]
    BadRequest(String),
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden")]
    Forbidden,
    #[error("not found")]
    NotFound,
    #[error("{0}")]
    Conflict(String),
    #[error("too many requests")]
    TooManyRequests,
    #[error("{0}")]
    Unavailable(&'static str),
    /// An external service answered badly; the message names the service and status only.
    #[error("{0}")]
    BadGateway(String),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl AppError {
    /// The message without internal detail, for records that people read.
    pub fn public(&self) -> String {
        match self {
            AppError::Internal(_) => "internal error".into(),
            e => e.to_string(),
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            AppError::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            AppError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            AppError::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            AppError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            AppError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            AppError::TooManyRequests => (StatusCode::TOO_MANY_REQUESTS, "too_many_requests"),
            AppError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            AppError::BadGateway(_) => (StatusCode::BAD_GATEWAY, "bad_gateway"),
            AppError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        };
        let message = match &self {
            AppError::Internal(e) => {
                tracing::error!(error = ?e, "internal error");
                "internal error".to_string()
            }
            other => other.to_string(),
        };
        (status, Json(json!({ "error": code, "message": message }))).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    async fn body(e: AppError) -> (StatusCode, serde_json::Value) {
        let r = e.into_response();
        let s = r.status();
        let b = r.into_body().collect().await.unwrap().to_bytes();
        (s, serde_json::from_slice(&b).unwrap())
    }

    #[tokio::test]
    async fn internal_hides_detail() {
        let e = AppError::Internal(anyhow::anyhow!("db password=xyz"));
        assert_eq!(e.public(), "internal error");
        let (s, b) = body(AppError::Internal(anyhow::anyhow!("db password=xyz"))).await;
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!b.to_string().contains("xyz"));
        assert_eq!(b["error"], "internal");
    }

    #[tokio::test]
    async fn status_codes_and_codes() {
        let (s, b) = body(AppError::TooManyRequests).await;
        assert_eq!(
            (s, b["error"].as_str().unwrap()),
            (StatusCode::TOO_MANY_REQUESTS, "too_many_requests")
        );
        let (s, b) = body(AppError::Unavailable("redis")).await;
        assert_eq!(
            (s, b["message"].as_str().unwrap()),
            (StatusCode::SERVICE_UNAVAILABLE, "redis")
        );
        let (s, _) = body(AppError::Conflict("x".into())).await;
        assert_eq!(s, StatusCode::CONFLICT);
    }
}
