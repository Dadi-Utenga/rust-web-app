//! Application configuration module
//! 
//! Handles loading and validating environment variables.

use std::env;
use std::sync::OnceLock;

/// Global configuration instance
static CONFIG: OnceLock<Config> = OnceLock::new();

/// Application configuration
#[derive(Debug, Clone)]
pub struct Config {
    // Server
    pub host: String,
    pub port: u16,
    pub rust_log: String,

    // Database
    pub database_url: String,

    // JWT
    pub jwt_secret: String,
    pub jwt_access_token_expires_in: i64,  // in seconds
    pub jwt_refresh_token_expires_in: i64, // in seconds

    // Argon2
    pub argon2_memory_size: u32,
    pub argon2_iterations: u32,
    pub argon2_parallelism: u32,

    // CORS
    pub cors_allowed_origins: Vec<String>,

    // Email
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_username: String,
    pub smtp_password: String,
    pub from_email: String,

    // Rate Limiting
    pub rate_limit_requests_per_second: u32,
    pub rate_limit_burst_size: u32,

    // Application
    pub app_name: String,
    pub app_url: String,
}

impl Config {
    /// Load configuration from environment variables
    pub fn from_env() -> Result<Self, ConfigError> {
        dotenvy::dotenv().ok();

        Ok(Self {
            // Server
            host: env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string()),
            port: env::var("PORT")
                .unwrap_or_else(|_| "3000".to_string())
                .parse()
                .map_err(|_| ConfigError::InvalidValue("PORT"))?,
            rust_log: env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string()),

            // Database
            database_url: env::var("DATABASE_URL")
                .map_err(|_| ConfigError::MissingEnvVar("DATABASE_URL"))?,

            // JWT
            jwt_secret: env::var("JWT_SECRET")
                .map_err(|_| ConfigError::MissingEnvVar("JWT_SECRET"))?,
            jwt_access_token_expires_in: parse_duration(
                &env::var("JWT_ACCESS_TOKEN_EXPIRES_IN").unwrap_or_else(|_| "15m".to_string()),
            )?,
            jwt_refresh_token_expires_in: parse_duration(
                &env::var("JWT_REFRESH_TOKEN_EXPIRES_IN").unwrap_or_else(|_| "7d".to_string()),
            )?,

            // Argon2
            argon2_memory_size: env::var("ARGON2_MEMORY_SIZE")
                .unwrap_or_else(|_| "65536".to_string())
                .parse()
                .map_err(|_| ConfigError::InvalidValue("ARGON2_MEMORY_SIZE"))?,
            argon2_iterations: env::var("ARGON2_ITERATIONS")
                .unwrap_or_else(|_| "3".to_string())
                .parse()
                .map_err(|_| ConfigError::InvalidValue("ARGON2_ITERATIONS"))?,
            argon2_parallelism: env::var("ARGON2_PARALLELISM")
                .unwrap_or_else(|_| "4".to_string())
                .parse()
                .map_err(|_| ConfigError::InvalidValue("ARGON2_PARALLELISM"))?,

            // CORS
            cors_allowed_origins: env::var("CORS_ALLOWED_ORIGINS")
                .unwrap_or_else(|_| "http://localhost:3000".to_string())
                .split(',')
                .map(|s| s.trim().to_string())
                .collect(),

            // Email
            smtp_host: env::var("SMTP_HOST").unwrap_or_else(|_| "smtp.gmail.com".to_string()),
            smtp_port: env::var("SMTP_PORT")
                .unwrap_or_else(|_| "587".to_string())
                .parse()
                .map_err(|_| ConfigError::InvalidValue("SMTP_PORT"))?,
            smtp_username: env::var("SMTP_USERNAME").unwrap_or_default(),
            smtp_password: env::var("SMTP_PASSWORD").unwrap_or_default(),
            from_email: env::var("FROM_EMAIL").unwrap_or_else(|_| "noreply@localhost".to_string()),

            // Rate Limiting
            rate_limit_requests_per_second: env::var("RATE_LIMIT_REQUESTS_PER_SECOND")
                .unwrap_or_else(|_| "10".to_string())
                .parse()
                .map_err(|_| ConfigError::InvalidValue("RATE_LIMIT_REQUESTS_PER_SECOND"))?,
            rate_limit_burst_size: env::var("RATE_LIMIT_BURST_SIZE")
                .unwrap_or_else(|_| "30".to_string())
                .parse()
                .map_err(|_| ConfigError::InvalidValue("RATE_LIMIT_BURST_SIZE"))?,

            // Application
            app_name: env::var("APP_NAME").unwrap_or_else(|_| "Auth API".to_string()),
            app_url: env::var("APP_URL").unwrap_or_else(|_| "http://localhost:3000".to_string()),
        })
    }

    /// Initialize global configuration
    pub fn init() -> Result<&'static Config, ConfigError> {
        let config = Self::from_env()?;
        CONFIG.set(config).map_err(|_| ConfigError::AlreadyInitialized)?;
        Ok(CONFIG.get().unwrap())
    }

    /// Get the global configuration
    pub fn get() -> &'static Config {
        CONFIG.get().expect("Config not initialized. Call Config::init() first.")
    }

    /// Get server address
    pub fn server_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Configuration errors
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("Missing required environment variable: {0}")]
    MissingEnvVar(&'static str),

    #[error("Invalid value for environment variable: {0}")]
    InvalidValue(&'static str),

    #[error("Invalid duration format: {0}")]
    InvalidDuration(String),

    #[error("Configuration already initialized")]
    AlreadyInitialized,
}

/// Parse a duration string like "15m", "1h", "7d" into seconds
fn parse_duration(s: &str) -> Result<i64, ConfigError> {
    let s = s.trim();
    if s.is_empty() {
        return Err(ConfigError::InvalidDuration(s.to_string()));
    }

    let (num_str, unit) = s.split_at(s.len() - 1);
    let num: i64 = num_str
        .parse()
        .map_err(|_| ConfigError::InvalidDuration(s.to_string()))?;

    let multiplier = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        "w" => 604800,
        _ => return Err(ConfigError::InvalidDuration(s.to_string())),
    };

    Ok(num * multiplier)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_duration() {
        assert_eq!(parse_duration("15m").unwrap(), 900);
        assert_eq!(parse_duration("1h").unwrap(), 3600);
        assert_eq!(parse_duration("7d").unwrap(), 604800);
        assert_eq!(parse_duration("30s").unwrap(), 30);
        assert!(parse_duration("invalid").is_err());
    }
}
