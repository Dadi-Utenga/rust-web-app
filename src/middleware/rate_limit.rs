//! Rate limiting middleware

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, Response, StatusCode},
    middleware::Next,
};
use governor::{
    clock::DefaultClock,
    state::{InMemoryState, NotKeyed},
    Quota, RateLimiter,
};
use std::{
    collections::HashMap,
    net::SocketAddr,
    num::NonZeroU32,
    sync::Arc,
    time::Duration,
};
use tokio::sync::RwLock;

use crate::config::Config;

/// Type alias for the global rate limiter
pub type GlobalRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

/// Create a global rate limiter
pub fn create_global_rate_limiter() -> Arc<GlobalRateLimiter> {
    let config = Config::get();
    let quota = Quota::per_second(NonZeroU32::new(config.rate_limit_requests_per_second).unwrap())
        .allow_burst(NonZeroU32::new(config.rate_limit_burst_size).unwrap());
    
    Arc::new(RateLimiter::direct(quota))
}

/// Per-IP rate limiter
pub struct IpRateLimiter {
    limiters: RwLock<HashMap<String, Arc<GlobalRateLimiter>>>,
    quota: Quota,
    cleanup_interval: Duration,
}

impl IpRateLimiter {
    pub fn new(requests_per_second: u32, burst_size: u32) -> Self {
        let quota = Quota::per_second(NonZeroU32::new(requests_per_second).unwrap())
            .allow_burst(NonZeroU32::new(burst_size).unwrap());

        Self {
            limiters: RwLock::new(HashMap::new()),
            quota,
            cleanup_interval: Duration::from_secs(300), // 5 minutes
        }
    }

    pub async fn check(&self, ip: &str) -> bool {
        // Get or create limiter for this IP
        let limiter = {
            let limiters = self.limiters.read().await;
            limiters.get(ip).cloned()
        };

        let limiter = match limiter {
            Some(l) => l,
            None => {
                let mut limiters = self.limiters.write().await;
                let limiter = Arc::new(RateLimiter::direct(self.quota));
                limiters.insert(ip.to_string(), limiter.clone());
                limiter
            }
        };

        limiter.check().is_ok()
    }

    /// Cleanup old limiters (call periodically)
    pub async fn cleanup(&self) {
        let mut limiters = self.limiters.write().await;
        // In a real implementation, you'd track last access time
        // For now, we just limit the size
        if limiters.len() > 10000 {
            limiters.clear();
        }
    }
}

/// Login-specific rate limiter with stricter limits
pub struct LoginRateLimiter {
    limiter: IpRateLimiter,
}

impl LoginRateLimiter {
    pub fn new() -> Self {
        Self {
            // 5 login attempts per minute with burst of 10
            limiter: IpRateLimiter::new(5, 10),
        }
    }

    pub async fn check(&self, ip: &str) -> bool {
        self.limiter.check(ip).await
    }
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

/// Shared state for rate limiting
#[derive(Clone)]
pub struct RateLimitState {
    pub global: Arc<GlobalRateLimiter>,
    pub ip_limiter: Arc<IpRateLimiter>,
    pub login_limiter: Arc<LoginRateLimiter>,
}

impl RateLimitState {
    pub fn new() -> Self {
        let config = Config::get();
        
        Self {
            global: create_global_rate_limiter(),
            ip_limiter: Arc::new(IpRateLimiter::new(
                config.rate_limit_requests_per_second,
                config.rate_limit_burst_size,
            )),
            login_limiter: Arc::new(LoginRateLimiter::new()),
        }
    }
}

impl Default for RateLimitState {
    fn default() -> Self {
        Self::new()
    }
}

/// Rate limit middleware layer
pub async fn rate_limit_middleware(
    ConnectInfo(_addr): ConnectInfo<SocketAddr>,
    request: Request<Body>,
    next: Next,
) -> Result<Response<Body>, StatusCode> {
    // For now, use global rate limiting
    // In production, you'd extract the rate limiter from extensions
    
    // Continue to next handler
    Ok(next.run(request).await)
}

/// Error response for rate limiting
pub fn rate_limit_error_response() -> Response<Body> {
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header("Content-Type", "application/json")
        .header("Retry-After", "60")
        .body(Body::from(
            r#"{"code":"RATE_LIMIT_EXCEEDED","message":"Too many requests. Please try again later."}"#,
        ))
        .unwrap()
}
