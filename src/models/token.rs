//! Token models for refresh tokens and session tracking

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;
use uuid::Uuid;

/// Refresh token row from database (raw SQLite data)
#[derive(Debug, Clone, FromRow)]
pub struct RefreshTokenRow {
    pub id: String,
    pub user_id: String,
    pub token: String,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

/// Refresh token with typed fields
#[derive(Debug, Clone)]
pub struct RefreshToken {
    pub id: Uuid,
    pub user_id: Uuid,
    pub token: String,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    /// IP address of the client
    pub ip_address: Option<String>,
    /// User agent / device info
    pub user_agent: Option<String>,
}

impl TryFrom<RefreshTokenRow> for RefreshToken {
    type Error = String;

    fn try_from(row: RefreshTokenRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: Uuid::parse_str(&row.id).map_err(|e| e.to_string())?,
            user_id: Uuid::parse_str(&row.user_id).map_err(|e| e.to_string())?,
            token: row.token,
            expires_at: row.expires_at,
            revoked: row.revoked,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
            ip_address: row.ip_address,
            user_agent: row.user_agent,
        })
    }
}

/// JWT claims for access tokens
#[derive(Debug, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    /// Subject (user ID)
    pub sub: String,
    /// User role
    pub role: String,
    /// Issued at timestamp
    pub iat: i64,
    /// Expiration timestamp
    pub exp: i64,
    /// Token type
    pub token_type: String,
}

/// JWT claims for refresh tokens  
#[derive(Debug, Serialize, Deserialize)]
pub struct RefreshTokenClaims {
    /// Subject (user ID)
    pub sub: String,
    /// Token ID (for revocation)
    pub jti: String,
    /// Issued at timestamp
    pub iat: i64,
    /// Expiration timestamp
    pub exp: i64,
    /// Token type
    pub token_type: String,
}

/// Token blacklist entry
#[derive(Debug, Clone, FromRow)]
pub struct TokenBlacklist {
    pub id: Uuid,
    pub token_jti: String,
    pub user_id: Uuid,
    pub blacklisted_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub reason: Option<String>,
}

/// Session information for tracking
#[derive(Debug, Serialize, ToSchema)]
pub struct SessionInfo {
    pub id: Uuid,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
    pub is_current: bool,
}

/// Active sessions response
#[derive(Debug, Serialize, ToSchema)]
pub struct ActiveSessionsResponse {
    pub sessions: Vec<SessionInfo>,
}
