//! Canonical error codes, JSON error envelope, and optional Axum HTTP status mappings.
//!
//! Placement retry invariant:
//! - `ErrorCode::ResourceExhausted` maps to HTTP `503 Service Unavailable` so `apiserver`
//!   recognizes node-local admission rejection, excludes that `edge_id`, and retries placement.
//! - `ErrorCode::QuotaExceeded` maps to HTTP `429 Too Many Requests` (tenant IAM quota limit;
//!   not retried on other edges).

#[cfg(feature = "axum")]
use axum::http::StatusCode;
#[cfg(feature = "axum")]
use axum::response::{IntoResponse, Response};
#[cfg(feature = "axum")]
use axum::Json;
use serde::{Deserialize, Serialize};
use std::fmt;

pub type ApiResult<T> = Result<T, ApiError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    #[serde(alias = "quota_exceeded")]
    QuotaExceeded,
    #[serde(alias = "resource_exhausted")]
    ResourceExhausted,
    #[serde(alias = "unauthorized")]
    Unauthorized,
    #[serde(alias = "forbidden")]
    Forbidden,
    #[serde(alias = "not_found")]
    NotFound,
    #[serde(alias = "already_exists", alias = "conflict")]
    AlreadyExists,
    #[serde(alias = "sandbox_failed")]
    SandboxFailed,
    #[serde(alias = "timeout")]
    Timeout,
    #[serde(alias = "invalid_argument")]
    InvalidArgument,
    #[serde(alias = "internal")]
    Internal,
}

impl ErrorCode {
    /// Canonical HTTP status code for this `ErrorCode`.
    pub const fn http_status_u16(self) -> u16 {
        match self {
            Self::InvalidArgument => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::AlreadyExists => 409,
            Self::QuotaExceeded => 429,
            Self::Internal => 500,
            Self::SandboxFailed => 502,
            Self::ResourceExhausted => 503,
            Self::Timeout => 504,
        }
    }

    /// Canonical `http::StatusCode` for Axum/HTTP responses.
    #[cfg(feature = "axum")]
    pub fn status_code(self) -> StatusCode {
        StatusCode::from_u16(self.http_status_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }

    /// Returns `true` iff `apiserver` should exclude the rejecting `edge` and retry placement.
    pub const fn is_placement_retryable(self) -> bool {
        matches!(self, Self::ResourceExhausted)
    }

    /// Fallback mapping from raw HTTP status when parsing upstream errors without a JSON body.
    pub const fn from_http_status(status: u16) -> Self {
        match status {
            400 | 422 => Self::InvalidArgument,
            401 => Self::Unauthorized,
            403 => Self::Forbidden,
            404 => Self::NotFound,
            409 => Self::AlreadyExists,
            429 => Self::QuotaExceeded,
            502 => Self::SandboxFailed,
            503 => Self::ResourceExhausted,
            408 | 504 => Self::Timeout,
            _ => Self::Internal,
        }
    }

    /// Canonical `SCREAMING_SNAKE_CASE` wire code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuotaExceeded => "QUOTA_EXCEEDED",
            Self::ResourceExhausted => "RESOURCE_EXHAUSTED",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::Forbidden => "FORBIDDEN",
            Self::NotFound => "NOT_FOUND",
            Self::AlreadyExists => "ALREADY_EXISTS",
            Self::SandboxFailed => "SANDBOX_FAILED",
            Self::Timeout => "TIMEOUT",
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::Internal => "INTERNAL",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            edge_id: None,
            details: None,
        }
    }

    pub fn quota_exceeded(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::QuotaExceeded, msg)
    }

    pub fn resource_exhausted(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::ResourceExhausted, msg)
    }

    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unauthorized, msg)
    }

    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Forbidden, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, msg)
    }

    pub fn already_exists(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::AlreadyExists, msg)
    }

    pub fn sandbox_failed(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::SandboxFailed, msg)
    }

    pub fn timeout(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Timeout, msg)
    }

    pub fn invalid_argument(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, msg)
    }

    pub fn with_edge_id(mut self, edge_id: impl Into<String>) -> Self {
        self.edge_id = Some(edge_id.into());
        self
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    pub const fn status_u16(&self) -> u16 {
        self.code.http_status_u16()
    }

    #[cfg(feature = "axum")]
    pub fn status_code(&self) -> StatusCode {
        self.code.status_code()
    }

    pub const fn is_placement_retryable(&self) -> bool {
        self.code.is_placement_retryable()
    }
}

impl From<crate::id::IdParseError> for ApiError {
    fn from(err: crate::id::IdParseError) -> Self {
        Self::invalid_argument(err.to_string())
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(edge) = &self.edge_id {
            write!(f, "[{} @ {}] {}", self.code, edge, self.message)
        } else {
            write!(f, "[{}] {}", self.code, self.message)
        }
    }
}

impl std::error::Error for ApiError {}

#[cfg(feature = "axum")]
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        (status, Json(self)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_code_http_mappings_and_retryability() {
        assert_eq!(ErrorCode::ResourceExhausted.http_status_u16(), 503);
        assert!(ErrorCode::ResourceExhausted.is_placement_retryable());

        assert_eq!(ErrorCode::QuotaExceeded.http_status_u16(), 429);
        assert!(!ErrorCode::QuotaExceeded.is_placement_retryable());

        assert_eq!(ErrorCode::Unauthorized.http_status_u16(), 401);
        assert_eq!(ErrorCode::Forbidden.http_status_u16(), 403);
        assert_eq!(ErrorCode::NotFound.http_status_u16(), 404);
        assert_eq!(ErrorCode::SandboxFailed.http_status_u16(), 502);
        assert_eq!(ErrorCode::Timeout.http_status_u16(), 504);
        assert_eq!(ErrorCode::InvalidArgument.http_status_u16(), 400);
        assert_eq!(ErrorCode::Internal.http_status_u16(), 500);
    }

    #[test]
    fn api_error_json_roundtrip() {
        let err = ApiError::resource_exhausted("max sandboxes reached").with_edge_id("edge-01");
        let json = serde_json::to_string(&err).unwrap();
        assert!(json.contains("\"RESOURCE_EXHAUSTED\""));
        let decoded: ApiError = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, err);
        assert!(decoded.is_placement_retryable());
    }
}
