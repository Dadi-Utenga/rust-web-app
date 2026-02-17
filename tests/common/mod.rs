//! Test utilities and common setup

use axum::{body::Body, http::Response, Router};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use std::sync::Once;

static INIT: Once = Once::new();

/// Initialize test environment (runs once)
fn init_test_env() {
    INIT.call_once(|| {
        std::env::set_var("RUST_LOG", "error");
        std::env::set_var("DATABASE_URL", "postgres://postgres:password@localhost:5432/auth_test_db");
        std::env::set_var("JWT_SECRET", "test-jwt-secret-that-is-at-least-32-characters-long");
        std::env::set_var("ARGON2_MEMORY_SIZE", "4096");
        std::env::set_var("ARGON2_ITERATIONS", "1");
        std::env::set_var("ARGON2_PARALLELISM", "1");
    });
}

/// Create a test application with in-memory state
pub async fn create_test_app() -> Router {
    init_test_env();
    
    // In a real test, you'd connect to a test database
    // For unit tests, we can mock the state
    todo!("Implement test app creation with mock database")
}

/// Create a test application with real database pool
pub async fn create_test_app_with_pool() -> (Router, PgPool) {
    init_test_env();
    
    // Connect to test database
    todo!("Implement test app creation with test database")
}

/// Extract JSON body from response
pub async fn response_body(response: Response<Body>) -> Value {
    let body = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap_or(Value::Null)
}

/// Generate a random email for testing
pub fn random_email() -> String {
    use rand::Rng;
    let random: u32 = rand::thread_rng().gen();
    format!("test{}@example.com", random)
}

/// Generate a random username for testing
pub fn random_username() -> String {
    use rand::Rng;
    let random: u32 = rand::thread_rng().gen();
    format!("user{}", random)
}
