//! User handlers

use axum::{extract::State, Json};
use sqlx::SqlitePool;
use validator::Validate;

use crate::db::{TokenRepository, UserRepository};
use crate::errors::{AppError, AppResult};
use crate::middleware::AuthUser;
use crate::models::{ActiveSessionsResponse, MessageResponse, SessionInfo, UpdateUserRequest, UserResponse};

/// Get current user profile
#[utoipa::path(
    get,
    path = "/api/users/me",
    responses(
        (status = 200, description = "User profile", body = UserResponse),
        (status = 401, description = "Not authenticated"),
    ),
    tag = "Users",
    security(("bearer_auth" = []))
)]
pub async fn get_current_user(
    State(pool): State<SqlitePool>,
    auth_user: AuthUser,
) -> AppResult<Json<UserResponse>> {
    let user = UserRepository::find_by_id(&pool, auth_user.id)
        .await?
        .ok_or(AppError::UserNotFound)?;

    Ok(Json(UserResponse::from(user)))
}

/// Update current user profile
#[utoipa::path(
    patch,
    path = "/api/users/me",
    request_body = UpdateUserRequest,
    responses(
        (status = 200, description = "User updated", body = UserResponse),
        (status = 400, description = "Validation error"),
        (status = 401, description = "Not authenticated"),
        (status = 409, description = "Username already taken"),
    ),
    tag = "Users",
    security(("bearer_auth" = []))
)]
pub async fn update_current_user(
    State(pool): State<SqlitePool>,
    auth_user: AuthUser,
    Json(payload): Json<UpdateUserRequest>,
) -> AppResult<Json<UserResponse>> {
    payload
        .validate()
        .map_err(AppError::ValidationFailed)?;

    let mut user = UserRepository::find_by_id(&pool, auth_user.id)
        .await?
        .ok_or(AppError::UserNotFound)?;

    // Update username if provided
    if let Some(username) = payload.username {
        // Check if username is taken by another user
        if let Some(existing) = UserRepository::find_by_username(&pool, &username).await? {
            if existing.id != auth_user.id {
                return Err(AppError::UsernameAlreadyExists);
            }
        }
        user = UserRepository::update_username(&pool, auth_user.id, &username).await?;
    }

    Ok(Json(UserResponse::from(user)))
}

/// Delete current user account (soft delete)
#[utoipa::path(
    delete,
    path = "/api/users/me",
    responses(
        (status = 200, description = "Account deleted", body = MessageResponse),
        (status = 401, description = "Not authenticated"),
    ),
    tag = "Users",
    security(("bearer_auth" = []))
)]
pub async fn delete_current_user(
    State(pool): State<SqlitePool>,
    auth_user: AuthUser,
) -> AppResult<Json<MessageResponse>> {
    // Soft delete user
    UserRepository::soft_delete(&pool, auth_user.id).await?;
    
    // Revoke all refresh tokens
    TokenRepository::revoke_all_user_tokens(&pool, auth_user.id).await?;

    Ok(Json(MessageResponse::new("Account deleted successfully")))
}

/// Get active sessions for current user
#[utoipa::path(
    get,
    path = "/api/users/me/sessions",
    responses(
        (status = 200, description = "Active sessions", body = ActiveSessionsResponse),
        (status = 401, description = "Not authenticated"),
    ),
    tag = "Users",
    security(("bearer_auth" = []))
)]
pub async fn get_sessions(
    State(pool): State<SqlitePool>,
    auth_user: AuthUser,
) -> AppResult<Json<ActiveSessionsResponse>> {
    let tokens = TokenRepository::get_user_sessions(&pool, auth_user.id).await?;

    let sessions: Vec<SessionInfo> = tokens
        .iter()
        .map(|t| SessionInfo {
            id: t.id,
            ip_address: t.ip_address.clone(),
            user_agent: t.user_agent.clone(),
            created_at: t.created_at,
            is_current: false, // Would need to compare with current token
        })
        .collect();

    Ok(Json(ActiveSessionsResponse { sessions }))
}

/// Revoke a specific session
#[utoipa::path(
    delete,
    path = "/api/users/me/sessions/{session_id}",
    params(
        ("session_id" = Uuid, Path, description = "Session ID to revoke")
    ),
    responses(
        (status = 200, description = "Session revoked", body = MessageResponse),
        (status = 401, description = "Not authenticated"),
        (status = 404, description = "Session not found"),
    ),
    tag = "Users",
    security(("bearer_auth" = []))
)]
pub async fn revoke_session(
    State(pool): State<SqlitePool>,
    auth_user: AuthUser,
    axum::extract::Path(session_id): axum::extract::Path<uuid::Uuid>,
) -> AppResult<Json<MessageResponse>> {
    let revoked = TokenRepository::revoke_token_by_id(&pool, session_id, auth_user.id).await?;

    if !revoked {
        return Err(AppError::InvalidInput("Session not found".to_string()));
    }

    Ok(Json(MessageResponse::new("Session revoked successfully")))
}
