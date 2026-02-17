//! Production-ready Authentication API
//!
//! A secure, scalable authentication API built with Rust and Axum.
//! Features JWT authentication, role-based access control, and secure password handling.

use std::net::SocketAddr;

use axum::{
    http::{
        header::{AUTHORIZATION, CONTENT_TYPE},
        Method,
    },
    routing::get,
    Router,
};
use tokio::net::TcpListener;
use tower_http::{
    cors::{Any, CorsLayer},
    trace::TraceLayer,
};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

mod auth;
mod config;
mod db;
mod errors;
mod handlers;
mod middleware;
mod models;
mod routes;

use config::Config;
use db::{create_pool, run_migrations};
use middleware::RateLimitState;
use routes::{create_router, AppState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialize configuration
    let config = Config::init()?;

    // Initialize tracing/logging
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| config.rust_log.clone().into()),
        )
        .with(tracing_subscriber::fmt::layer().json())
        .init();

    tracing::info!(
        app = %config.app_name,
        version = env!("CARGO_PKG_VERSION"),
        "Starting server..."
    );

    // Create database pool
    tracing::info!("Connecting to database...");
    let pool = create_pool(&config.database_url).await?;
    tracing::info!("Database connected");

    // Run migrations
    tracing::info!("Running database migrations...");
    run_migrations(&pool).await?;
    tracing::info!("Migrations completed");

    // Initialize rate limiter
    let rate_limit = RateLimitState::new();

    // Create application state
    let state = AppState::new(pool, rate_limit);

    // Configure CORS
    let cors = CorsLayer::new()
        .allow_origin(Any) // In production, configure specific origins
        .allow_methods([Method::GET, Method::POST, Method::PATCH, Method::DELETE, Method::OPTIONS])
        .allow_headers([AUTHORIZATION, CONTENT_TYPE]);

    // Build the application router
    let app = create_router(state)
        .route("/", get(root_handler))
        .layer(TraceLayer::new_for_http())
        .layer(cors);

    // Start the server
    let addr: SocketAddr = config.server_addr().parse()?;
    let listener = TcpListener::bind(addr).await?;
    
    tracing::info!(
        address = %addr,
        swagger = format!("http://{}/swagger-ui", addr),
        "Server is running"
    );

    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;

    Ok(())
}

/// Root handler - API information
async fn root_handler() -> &'static str {
    r#"{"name":"Auth API","version":"1.0.0","docs":"/swagger-ui"}"#
}

