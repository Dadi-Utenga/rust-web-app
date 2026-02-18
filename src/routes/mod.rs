//! Routes module
//!
//! Configures all API routes and assembles the application router.

use axum::{
    extract::FromRef,
    routing::{delete, get, patch, post},
    Router,
};
use sqlx::SqlitePool;
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::handlers::{admin, auth, health, users};
use crate::middleware::RateLimitState;
use crate::models::*;
use crate::errors::*;

/// OpenAPI documentation
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Auth API",
        version = "1.0.0",
        description = "Production-ready authentication API with JWT, role-based access control, and secure password handling.",
        license(name = "MIT"),
    ),
    paths(
        // Auth routes
        auth::register,
        auth::login,
        auth::refresh_token,
        auth::logout,
        auth::logout_all,
        auth::verify_email,
        auth::forgot_password,
        auth::reset_password,
        auth::resend_verification,
        auth::change_password,
        // User routes
        users::get_current_user,
        users::update_current_user,
        users::delete_current_user,
        users::get_sessions,
        users::revoke_session,
        // Admin routes
        admin::dashboard,
        // Health routes
        health::health_check,
        health::liveness,
        health::readiness,
    ),
    components(
        schemas(
            // Request schemas
            RegisterRequest,
            LoginRequest,
            RefreshTokenRequest,
            LogoutRequest,
            PasswordResetRequest,
            PasswordResetConfirmRequest,
            VerifyEmailRequest,
            UpdateUserRequest,
            ChangePasswordRequest,
            // Response schemas
            AuthResponse,
            TokenRefreshResponse,
            UserResponse,
            MessageResponse,
            AdminDashboardResponse,
            RoleCount,
            ActiveSessionsResponse,
            SessionInfo,
            health::HealthResponse,
            // Common
            UserRole,
            ErrorResponse,
            FieldError,
        )
    ),
    tags(
        (name = "Authentication", description = "User authentication and token management"),
        (name = "Users", description = "User profile and session management"),
        (name = "Admin", description = "Administrative endpoints (requires admin role)"),
        (name = "Health", description = "Health check endpoints"),
    ),
    modifiers(&SecurityAddon),
)]
pub struct ApiDoc;

struct SecurityAddon;

impl utoipa::Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "bearer_auth",
                utoipa::openapi::security::SecurityScheme::Http(
                    utoipa::openapi::security::Http::new(
                        utoipa::openapi::security::HttpAuthScheme::Bearer,
                    ),
                ),
            );
        }
    }
}

/// Application state shared across handlers
#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub rate_limit: RateLimitState,
}

impl AppState {
    pub fn new(pool: SqlitePool, rate_limit: RateLimitState) -> Self {
        Self { pool, rate_limit }
    }
}

// Implement FromRef for extracting sub-states
impl FromRef<AppState> for SqlitePool {
    fn from_ref(state: &AppState) -> Self {
        state.pool.clone()
    }
}

impl FromRef<AppState> for RateLimitState {
    fn from_ref(state: &AppState) -> Self {
        state.rate_limit.clone()
    }
}

/// Build the complete application router
pub fn create_router(state: AppState) -> Router {
    Router::new()
        // Health routes
        .route("/health", get(health::health_check))
        .route("/healthz", get(health::liveness))
        .route("/readyz", get(health::readiness))
        // API routes
        .nest("/api", api_routes())
        // Swagger UI
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()))
        // State
        .with_state(state)
}

/// API routes under /api prefix
fn api_routes() -> Router<AppState> {
    Router::new()
        .nest("/auth", auth_routes())
        .nest("/users", user_routes())
        .nest("/admin", admin_routes())
}

/// Authentication routes
fn auth_routes() -> Router<AppState> {
    Router::new()
        .route("/register", post(auth::register))
        .route("/login", post(auth::login))
        .route("/refresh", post(auth::refresh_token))
        .route("/logout", post(auth::logout))
        .route("/logout-all", post(auth::logout_all))
        .route("/verify-email", post(auth::verify_email))
        .route("/forgot-password", post(auth::forgot_password))
        .route("/reset-password", post(auth::reset_password))
        .route("/resend-verification", post(auth::resend_verification))
        .route("/change-password", post(auth::change_password))
}

/// User routes
fn user_routes() -> Router<AppState> {
    Router::new()
        .route("/me", get(users::get_current_user))
        .route("/me", patch(users::update_current_user))
        .route("/me", delete(users::delete_current_user))
        .route("/me/sessions", get(users::get_sessions))
        .route("/me/sessions/:session_id", delete(users::revoke_session))
}

/// Admin routes
fn admin_routes() -> Router<AppState> {
    Router::new().route("/dashboard", get(admin::dashboard))
}
