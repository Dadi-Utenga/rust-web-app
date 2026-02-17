//! Authentication handlers

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::Utc;
use sqlx::PgPool;
use validator::Validate;

use crate::auth::{
    generate_email_verification_token, generate_password_reset_token, JwtService, PasswordService,
};
use crate::db::{TokenRepository, UserRepository};
use crate::errors::{AppError, AppResult};
use crate::middleware::AuthUser;
use crate::models::{
    AuthResponse, ChangePasswordRequest, LoginRequest, LogoutRequest, MessageResponse,
    PasswordResetConfirmRequest, PasswordResetRequest, RefreshTokenRequest, RegisterRequest,
    TokenRefreshResponse, UserResponse, UserRole, VerifyEmailRequest,
};

/// Register a new user
#[utoipa::path(
    post,
    path = "/api/auth/register",
    request_body = RegisterRequest,
    responses(
        (status = 201, description = "User registered successfully", body = AuthResponse),
        (status = 400, description = "Validation error"),
        (status = 409, description = "Email or username already exists"),
    ),
    tag = "Authentication"
)]
pub async fn register(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(payload): Json<RegisterRequest>,
) -> AppResult<(StatusCode, Json<AuthResponse>)> {
    // Validate input
    payload
        .validate()
        .map_err(AppError::ValidationFailed)?;

    // Additional password strength validation
    PasswordService::validate_password_strength(&payload.password)?;

    // Check if email exists
    if UserRepository::email_exists(&pool, &payload.email).await? {
        return Err(AppError::EmailAlreadyExists);
    }

    // Check if username exists
    if UserRepository::username_exists(&pool, &payload.username).await? {
        return Err(AppError::UsernameAlreadyExists);
    }

    // Hash password
    let password_hash = PasswordService::hash_password(&payload.password)?;

    // Create user
    let user = UserRepository::create(
        &pool,
        &payload.email,
        &payload.username,
        &password_hash,
        UserRole::User,
    )
    .await?;

    // Generate email verification token
    let verification_token = generate_email_verification_token();
    UserRepository::set_email_verification_token(&pool, user.id, &verification_token).await?;

    // TODO: Send verification email (implement email service)
    tracing::info!(
        user_id = %user.id,
        email = %user.email,
        "User registered, verification token: {}",
        verification_token
    );

    // Generate tokens
    let access_token = JwtService::create_access_token(user.id, user.role)?;
    let (refresh_token, _jti) = JwtService::create_refresh_token(user.id)?;

    // Extract client info from headers
    let parts = axum::http::request::Parts::default();
    let ip_address = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').next().unwrap_or("").trim().to_string());
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    // Store refresh token
    let expires_at = Utc::now()
        + chrono::Duration::seconds(JwtService::refresh_token_expires_in());
    TokenRepository::create_refresh_token(
        &pool,
        user.id,
        &refresh_token,
        expires_at,
        ip_address.as_deref(),
        user_agent.as_deref(),
    )
    .await?;

    let response = AuthResponse {
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in: JwtService::access_token_expires_in(),
        user: UserResponse::from(user),
    };

    Ok((StatusCode::CREATED, Json(response)))
}

/// Login user
#[utoipa::path(
    post,
    path = "/api/auth/login",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Login successful", body = AuthResponse),
        (status = 401, description = "Invalid credentials"),
        (status = 429, description = "Too many login attempts"),
    ),
    tag = "Authentication"
)]
pub async fn login(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> AppResult<Json<AuthResponse>> {
    // Validate input
    payload
        .validate()
        .map_err(AppError::ValidationFailed)?;

    // Get IP for logging (rate limiting is handled at middleware level in production)
    let ip_address = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').next().unwrap_or("unknown").trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    // Find user by email
    let user = UserRepository::find_by_email(&pool, &payload.email)
        .await?
        .ok_or(AppError::InvalidCredentials)?;

    // Check if user is active
    if !user.is_active {
        return Err(AppError::UserDeactivated);
    }

    // Verify password
    if !PasswordService::verify_password(&payload.password, &user.password_hash)? {
        return Err(AppError::InvalidCredentials);
    }

    // Generate tokens
    let access_token = JwtService::create_access_token(user.id, user.role)?;
    let (refresh_token, _jti) = JwtService::create_refresh_token(user.id)?;

    // Get user agent
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    // Store refresh token
    let expires_at = Utc::now()
        + chrono::Duration::seconds(JwtService::refresh_token_expires_in());
    TokenRepository::create_refresh_token(
        &pool,
        user.id,
        &refresh_token,
        expires_at,
        Some(&ip_address),
        user_agent.as_deref(),
    )
    .await?;

    let response = AuthResponse {
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in: JwtService::access_token_expires_in(),
        user: UserResponse::from(user),
    };

    Ok(Json(response))
}

/// Refresh access token
#[utoipa::path(
    post,
    path = "/api/auth/refresh",
    request_body = RefreshTokenRequest,
    responses(
        (status = 200, description = "Token refreshed", body = TokenRefreshResponse),
        (status = 401, description = "Invalid or expired refresh token"),
    ),
    tag = "Authentication"
)]
pub async fn refresh_token(
    State(pool): State<PgPool>,
    Json(payload): Json<RefreshTokenRequest>,
) -> AppResult<Json<TokenRefreshResponse>> {
    // Validate input
    payload
        .validate()
        .map_err(AppError::ValidationFailed)?;

    // Validate refresh token JWT
    let claims = JwtService::validate_refresh_token(&payload.refresh_token)?;

    // Check if token exists and is not revoked in DB
    let stored_token = TokenRepository::find_valid_refresh_token(&pool, &payload.refresh_token)
        .await?
        .ok_or(AppError::TokenRevoked)?;

    // Get user
    let user_id = uuid::Uuid::parse_str(&claims.sub).map_err(|_| AppError::InvalidToken)?;
    let user = UserRepository::find_active_by_id(&pool, user_id)
        .await?
        .ok_or(AppError::UserNotFound)?;

    if !user.is_active {
        return Err(AppError::UserDeactivated);
    }

    // Generate new access token
    let access_token = JwtService::create_access_token(user.id, user.role)?;

    let response = TokenRefreshResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: JwtService::access_token_expires_in(),
    };

    Ok(Json(response))
}

/// Logout user (revoke refresh token)
#[utoipa::path(
    post,
    path = "/api/auth/logout",
    request_body = LogoutRequest,
    responses(
        (status = 200, description = "Logged out successfully", body = MessageResponse),
    ),
    tag = "Authentication",
    security(("bearer_auth" = []))
)]
pub async fn logout(
    State(pool): State<PgPool>,
    auth_user: AuthUser,
    Json(payload): Json<LogoutRequest>,
) -> AppResult<Json<MessageResponse>> {
    // If refresh token provided, revoke it
    if let Some(refresh_token) = payload.refresh_token {
        TokenRepository::revoke_refresh_token(&pool, &refresh_token).await?;
    }

    Ok(Json(MessageResponse::new("Logged out successfully")))
}

/// Logout from all devices (revoke all refresh tokens)
#[utoipa::path(
    post,
    path = "/api/auth/logout-all",
    responses(
        (status = 200, description = "Logged out from all devices", body = MessageResponse),
    ),
    tag = "Authentication",
    security(("bearer_auth" = []))
)]
pub async fn logout_all(
    State(pool): State<PgPool>,
    auth_user: AuthUser,
) -> AppResult<Json<MessageResponse>> {
    let revoked = TokenRepository::revoke_all_user_tokens(&pool, auth_user.id).await?;
    
    Ok(Json(MessageResponse::new(format!(
        "Logged out from {} devices",
        revoked
    ))))
}

/// Verify email
#[utoipa::path(
    post,
    path = "/api/auth/verify-email",
    request_body = VerifyEmailRequest,
    responses(
        (status = 200, description = "Email verified successfully", body = MessageResponse),
        (status = 400, description = "Invalid or expired token"),
    ),
    tag = "Authentication"
)]
pub async fn verify_email(
    State(pool): State<PgPool>,
    Json(payload): Json<VerifyEmailRequest>,
) -> AppResult<Json<MessageResponse>> {
    payload
        .validate()
        .map_err(AppError::ValidationFailed)?;

    // Find user by verification token
    let user = UserRepository::find_by_email_verification_token(&pool, &payload.token)
        .await?
        .ok_or(AppError::InvalidInput("Invalid or expired verification token".to_string()))?;

    // Check if token is not too old (24 hours)
    if let Some(sent_at) = user.email_verification_sent_at {
        let age = Utc::now().signed_duration_since(sent_at);
        if age.num_hours() > 24 {
            return Err(AppError::InvalidInput("Verification token has expired".to_string()));
        }
    }

    // Mark email as verified
    UserRepository::verify_email(&pool, user.id).await?;

    Ok(Json(MessageResponse::new("Email verified successfully")))
}

/// Request password reset
#[utoipa::path(
    post,
    path = "/api/auth/forgot-password",
    request_body = PasswordResetRequest,
    responses(
        (status = 200, description = "Password reset email sent", body = MessageResponse),
    ),
    tag = "Authentication"
)]
pub async fn forgot_password(
    State(pool): State<PgPool>,
    Json(payload): Json<PasswordResetRequest>,
) -> AppResult<Json<MessageResponse>> {
    payload
        .validate()
        .map_err(AppError::ValidationFailed)?;

    // Always return success to prevent email enumeration
    let message = "If an account with that email exists, you will receive a password reset link.";

    // Find user by email
    if let Some(user) = UserRepository::find_by_email(&pool, &payload.email).await? {
        // Generate reset token
        let reset_token = generate_password_reset_token();
        
        // Store token (expires in 1 hour)
        UserRepository::set_password_reset_token(&pool, user.id, &reset_token, 1).await?;

        // TODO: Send password reset email
        tracing::info!(
            user_id = %user.id,
            email = %user.email,
            "Password reset requested, token: {}",
            reset_token
        );
    }

    Ok(Json(MessageResponse::new(message)))
}

/// Reset password with token
#[utoipa::path(
    post,
    path = "/api/auth/reset-password",
    request_body = PasswordResetConfirmRequest,
    responses(
        (status = 200, description = "Password reset successfully", body = MessageResponse),
        (status = 400, description = "Invalid or expired reset token"),
    ),
    tag = "Authentication"
)]
pub async fn reset_password(
    State(pool): State<PgPool>,
    Json(payload): Json<PasswordResetConfirmRequest>,
) -> AppResult<Json<MessageResponse>> {
    payload
        .validate()
        .map_err(AppError::ValidationFailed)?;

    // Validate password strength
    PasswordService::validate_password_strength(&payload.new_password)?;

    // Find user by reset token
    let user = UserRepository::find_by_password_reset_token(&pool, &payload.token)
        .await?
        .ok_or(AppError::InvalidResetToken)?;

    // Hash new password
    let password_hash = PasswordService::hash_password(&payload.new_password)?;

    // Update password
    UserRepository::update_password(&pool, user.id, &password_hash).await?;

    // Clear reset token
    UserRepository::clear_password_reset_token(&pool, user.id).await?;

    // Revoke all refresh tokens for security
    TokenRepository::revoke_all_user_tokens(&pool, user.id).await?;

    Ok(Json(MessageResponse::new("Password reset successfully. Please login with your new password.")))
}

/// Resend email verification
#[utoipa::path(
    post,
    path = "/api/auth/resend-verification",
    responses(
        (status = 200, description = "Verification email sent", body = MessageResponse),
    ),
    tag = "Authentication",
    security(("bearer_auth" = []))
)]
pub async fn resend_verification(
    State(pool): State<PgPool>,
    auth_user: AuthUser,
) -> AppResult<Json<MessageResponse>> {
    // Get user
    let user = UserRepository::find_by_id(&pool, auth_user.id)
        .await?
        .ok_or(AppError::UserNotFound)?;

    // Check if already verified
    if user.email_verified {
        return Ok(Json(MessageResponse::new("Email is already verified")));
    }

    // Generate new verification token
    let verification_token = generate_email_verification_token();
    UserRepository::set_email_verification_token(&pool, user.id, &verification_token).await?;

    // TODO: Send verification email
    tracing::info!(
        user_id = %user.id,
        email = %user.email,
        "Verification email resent, token: {}",
        verification_token
    );

    Ok(Json(MessageResponse::new("Verification email sent")))
}

/// Change password (requires current password)
#[utoipa::path(
    post,
    path = "/api/auth/change-password",
    request_body = ChangePasswordRequest,
    responses(
        (status = 200, description = "Password changed successfully", body = MessageResponse),
        (status = 400, description = "Validation error"),
        (status = 401, description = "Invalid current password"),
    ),
    tag = "Authentication",
    security(("bearer_auth" = []))
)]
pub async fn change_password(
    State(pool): State<PgPool>,
    auth_user: AuthUser,
    Json(payload): Json<ChangePasswordRequest>,
) -> AppResult<Json<MessageResponse>> {
    payload
        .validate()
        .map_err(AppError::ValidationFailed)?;

    // Validate password strength
    PasswordService::validate_password_strength(&payload.new_password)?;

    // Get user
    let user = UserRepository::find_by_id(&pool, auth_user.id)
        .await?
        .ok_or(AppError::UserNotFound)?;

    // Verify current password
    if !PasswordService::verify_password(&payload.current_password, &user.password_hash)? {
        return Err(AppError::InvalidCredentials);
    }

    // Hash new password
    let password_hash = PasswordService::hash_password(&payload.new_password)?;

    // Update password
    UserRepository::update_password(&pool, user.id, &password_hash).await?;

    Ok(Json(MessageResponse::new("Password changed successfully")))
}
