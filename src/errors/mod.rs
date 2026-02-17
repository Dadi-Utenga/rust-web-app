//! Global error handling module
//!
//! Provides unified error types and responses for the API.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;
use thiserror::Error;
use utoipa::ToSchema;
use validator::ValidationErrors;

/// API error response body
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorResponse {
    /// Error code for client handling
    pub code: String,
    /// Human-readable error message
    pub message: String,
    /// Optional field-level validation errors
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<FieldError>>,
}

/// Field-level validation error
#[derive(Debug, Serialize, ToSchema)]
pub struct FieldError {
    pub field: String,
    pub message: String,
}

/// Application-wide error type
#[derive(Debug, Error)]
pub enum AppError {
    // Authentication errors
    #[error("Invalid credentials")]
    InvalidCredentials,

    #[error("Invalid token")]
    InvalidToken,

    #[error("Token expired")]
    TokenExpired,

    #[error("Token revoked")]
    TokenRevoked,

    #[error("Missing authentication")]
    MissingAuth,

    // Authorization errors
    #[error("Access denied: insufficient permissions")]
    AccessDenied,

    // User errors
    #[error("User not found")]
    UserNotFound,

    #[error("Email already registered")]
    EmailAlreadyExists,

    #[error("Username already taken")]
    UsernameAlreadyExists,

    #[error("Email not verified")]
    EmailNotVerified,

    #[error("User is deactivated")]
    UserDeactivated,

    // Validation errors
    #[error("Validation failed")]
    ValidationFailed(ValidationErrors),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    // Rate limiting
    #[error("Too many requests. Please try again later.")]
    RateLimitExceeded,

    // Password reset
    #[error("Invalid or expired reset token")]
    InvalidResetToken,

    // Database errors
    #[error("Database error")]
    DatabaseError(#[from] sqlx::Error),

    // Internal errors
    #[error("Internal server error")]
    InternalError(#[from] anyhow::Error),

    #[error("Internal server error: {0}")]
    Internal(String),
}

impl AppError {
    /// Get the error code for client handling
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidCredentials => "INVALID_CREDENTIALS",
            Self::InvalidToken => "INVALID_TOKEN",
            Self::TokenExpired => "TOKEN_EXPIRED",
            Self::TokenRevoked => "TOKEN_REVOKED",
            Self::MissingAuth => "MISSING_AUTH",
            Self::AccessDenied => "ACCESS_DENIED",
            Self::UserNotFound => "USER_NOT_FOUND",
            Self::EmailAlreadyExists => "EMAIL_EXISTS",
            Self::UsernameAlreadyExists => "USERNAME_EXISTS",
            Self::EmailNotVerified => "EMAIL_NOT_VERIFIED",
            Self::UserDeactivated => "USER_DEACTIVATED",
            Self::ValidationFailed(_) => "VALIDATION_FAILED",
            Self::InvalidInput(_) => "INVALID_INPUT",
            Self::RateLimitExceeded => "RATE_LIMIT_EXCEEDED",
            Self::InvalidResetToken => "INVALID_RESET_TOKEN",
            Self::DatabaseError(_) => "DATABASE_ERROR",
            Self::InternalError(_) => "INTERNAL_ERROR",
            Self::Internal(_) => "INTERNAL_ERROR",
        }
    }

    /// Get the HTTP status code for this error
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidCredentials => StatusCode::UNAUTHORIZED,
            Self::InvalidToken => StatusCode::UNAUTHORIZED,
            Self::TokenExpired => StatusCode::UNAUTHORIZED,
            Self::TokenRevoked => StatusCode::UNAUTHORIZED,
            Self::MissingAuth => StatusCode::UNAUTHORIZED,
            Self::AccessDenied => StatusCode::FORBIDDEN,
            Self::UserNotFound => StatusCode::NOT_FOUND,
            Self::EmailAlreadyExists => StatusCode::CONFLICT,
            Self::UsernameAlreadyExists => StatusCode::CONFLICT,
            Self::EmailNotVerified => StatusCode::FORBIDDEN,
            Self::UserDeactivated => StatusCode::FORBIDDEN,
            Self::ValidationFailed(_) => StatusCode::BAD_REQUEST,
            Self::InvalidInput(_) => StatusCode::BAD_REQUEST,
            Self::RateLimitExceeded => StatusCode::TOO_MANY_REQUESTS,
            Self::InvalidResetToken => StatusCode::BAD_REQUEST,
            Self::DatabaseError(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::InternalError(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        // Log internal errors
        match &self {
            Self::DatabaseError(e) => {
                tracing::error!("Database error: {:?}", e);
            }
            Self::InternalError(e) => {
                tracing::error!("Internal error: {:?}", e);
            }
            Self::Internal(msg) => {
                tracing::error!("Internal error: {}", msg);
            }
            _ => {
                tracing::debug!("Application error: {}", self);
            }
        }

        let status = self.status_code();

        // Don't expose internal error details
        let message = match &self {
            Self::DatabaseError(_) | Self::InternalError(_) | Self::Internal(_) => {
                "An internal error occurred. Please try again later.".to_string()
            }
            Self::ValidationFailed(errors) => {
                let field_errors: Vec<FieldError> = errors
                    .field_errors()
                    .iter()
                    .flat_map(|(field, errors)| {
                        errors.iter().map(|e| FieldError {
                            field: field.to_string(),
                            message: e.message.as_ref().map(|m| m.to_string()).unwrap_or_else(|| {
                                e.code.to_string()
                            }),
                        })
                    })
                    .collect();

                let response = ErrorResponse {
                    code: self.code().to_string(),
                    message: self.to_string(),
                    errors: Some(field_errors),
                };

                return (status, Json(response)).into_response();
            }
            _ => self.to_string(),
        };

        let response = ErrorResponse {
            code: self.code().to_string(),
            message,
            errors: None,
        };

        (status, Json(response)).into_response()
    }
}

/// Result type alias for handlers
pub type AppResult<T> = Result<T, AppError>;
