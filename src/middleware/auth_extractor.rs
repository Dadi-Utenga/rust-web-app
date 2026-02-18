//! Authentication middleware and extractors

use axum::{
    async_trait,
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts},
};
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::auth::JwtService;
use crate::db::UserRepository;
use crate::errors::AppError;
use crate::models::{User, UserRole};

/// Authenticated user extracted from JWT
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: Uuid,
    pub role: UserRole,
}

impl AuthUser {
    /// Check if user is admin
    pub fn is_admin(&self) -> bool {
        self.role == UserRole::Admin
    }
}

/// Extract authenticated user from request
#[async_trait]
impl<S> FromRequestParts<S> for AuthUser
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        // Extract token from Authorization header
        let auth_header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(AppError::MissingAuth)?;

        // Check Bearer prefix
        let token = auth_header
            .strip_prefix("Bearer ")
            .ok_or(AppError::MissingAuth)?;

        // Validate token and extract claims
        let claims = JwtService::validate_access_token(token)?;
        
        let user_id = JwtService::extract_user_id(&claims)?;
        let role = JwtService::extract_role(&claims)?;

        Ok(AuthUser { id: user_id, role })
    }
}

/// Authenticated user with full user data (fetched from DB)
#[derive(Debug, Clone)]
pub struct AuthUserFull(pub User);

impl std::ops::Deref for AuthUserFull {
    type Target = User;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// State extractor for getting the database pool
pub struct DbPool(pub SqlitePool);

/// Require admin role
#[derive(Debug, Clone)]
pub struct RequireAdmin(pub AuthUser);

#[async_trait]
impl<S> FromRequestParts<S> for RequireAdmin
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_user = AuthUser::from_request_parts(parts, state).await?;

        if auth_user.role != UserRole::Admin {
            return Err(AppError::AccessDenied);
        }

        Ok(RequireAdmin(auth_user))
    }
}

/// Optional authentication - doesn't fail if no token present
#[derive(Debug, Clone)]
pub struct OptionalAuth(pub Option<AuthUser>);

#[async_trait]
impl<S> FromRequestParts<S> for OptionalAuth
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match AuthUser::from_request_parts(parts, state).await {
            Ok(user) => Ok(OptionalAuth(Some(user))),
            Err(AppError::MissingAuth) => Ok(OptionalAuth(None)),
            Err(e) => Err(e),
        }
    }
}

/// Extract client IP address from request
pub fn extract_client_ip(parts: &Parts) -> Option<String> {
    // Try X-Forwarded-For first (for proxies)
    if let Some(forwarded_for) = parts.headers.get("x-forwarded-for") {
        if let Ok(value) = forwarded_for.to_str() {
            // Get the first IP in the list
            if let Some(ip) = value.split(',').next() {
                return Some(ip.trim().to_string());
            }
        }
    }

    // Try X-Real-IP
    if let Some(real_ip) = parts.headers.get("x-real-ip") {
        if let Ok(value) = real_ip.to_str() {
            return Some(value.to_string());
        }
    }

    // Fall back to peer address (not available in all contexts)
    None
}

/// Extract user agent from request
pub fn extract_user_agent(parts: &Parts) -> Option<String> {
    parts
        .headers
        .get("user-agent")
        .and_then(|value| value.to_str().ok())
        .map(|s| s.to_string())
}

/// Verify user is active and not deleted (call after AuthUser extraction)
pub async fn verify_user_active(pool: &SqlitePool, user_id: Uuid) -> Result<User, AppError> {
    let user = UserRepository::find_active_by_id(pool, user_id)
        .await?
        .ok_or(AppError::UserNotFound)?;

    if !user.is_active {
        return Err(AppError::UserDeactivated);
    }

    Ok(user)
}
