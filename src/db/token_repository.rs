//! Token repository for database operations

use chrono::{DateTime, Duration, Utc};
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::errors::AppResult;
use crate::models::{RefreshToken, RefreshTokenRow, SessionInfo};

/// Token repository for database operations
pub struct TokenRepository;

impl TokenRepository {
    /// Store a refresh token
    pub async fn create_refresh_token(
        pool: &SqlitePool,
        user_id: Uuid,
        token: &str,
        expires_at: DateTime<Utc>,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> AppResult<RefreshToken> {
        let id = Uuid::new_v4();
        let now = Utc::now();
        
        sqlx::query(
            r#"
            INSERT INTO refresh_tokens (id, user_id, token, expires_at, revoked, ip_address, user_agent, created_at)
            VALUES ($1, $2, $3, $4, 0, $5, $6, $7)
            "#,
        )
        .bind(id.to_string())
        .bind(user_id.to_string())
        .bind(token)
        .bind(expires_at)
        .bind(ip_address)
        .bind(user_agent)
        .bind(now)
        .execute(pool)
        .await?;

        Ok(RefreshToken {
            id,
            user_id,
            token: token.to_string(),
            expires_at,
            revoked: false,
            revoked_at: None,
            created_at: now,
            ip_address: ip_address.map(String::from),
            user_agent: user_agent.map(String::from),
        })
    }

    /// Find refresh token by token string
    pub async fn find_refresh_token(pool: &SqlitePool, token: &str) -> AppResult<Option<RefreshToken>> {
        let row = sqlx::query_as::<_, RefreshTokenRow>(
            r#"
            SELECT * FROM refresh_tokens
            WHERE token = $1
            "#,
        )
        .bind(token)
        .fetch_optional(pool)
        .await?;

        match row {
            Some(r) => Ok(Some(RefreshToken::try_from(r).map_err(|e| crate::errors::AppError::Internal(e))?)),
            None => Ok(None),
        }
    }

    /// Find valid (not expired, not revoked) refresh token
    pub async fn find_valid_refresh_token(
        pool: &SqlitePool,
        token: &str,
    ) -> AppResult<Option<RefreshToken>> {
        let now = Utc::now();
        
        let row = sqlx::query_as::<_, RefreshTokenRow>(
            r#"
            SELECT * FROM refresh_tokens
            WHERE token = $1 
                AND revoked = 0 
                AND expires_at > $2
            "#,
        )
        .bind(token)
        .bind(now)
        .fetch_optional(pool)
        .await?;

        match row {
            Some(r) => Ok(Some(RefreshToken::try_from(r).map_err(|e| crate::errors::AppError::Internal(e))?)),
            None => Ok(None),
        }
    }

    /// Revoke a refresh token
    pub async fn revoke_refresh_token(pool: &SqlitePool, token: &str) -> AppResult<()> {
        let now = Utc::now();
        
        sqlx::query(
            r#"
            UPDATE refresh_tokens
            SET revoked = 1, revoked_at = $2
            WHERE token = $1
            "#,
        )
        .bind(token)
        .bind(now)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Revoke all refresh tokens for a user
    pub async fn revoke_all_user_tokens(pool: &SqlitePool, user_id: Uuid) -> AppResult<u64> {
        let now = Utc::now();
        
        let result = sqlx::query(
            r#"
            UPDATE refresh_tokens
            SET revoked = 1, revoked_at = $2
            WHERE user_id = $1 AND revoked = 0
            "#,
        )
        .bind(user_id.to_string())
        .bind(now)
        .execute(pool)
        .await?;

        Ok(result.rows_affected())
    }

    /// Revoke a specific token by ID
    pub async fn revoke_token_by_id(pool: &SqlitePool, id: Uuid, user_id: Uuid) -> AppResult<bool> {
        let now = Utc::now();
        
        let result = sqlx::query(
            r#"
            UPDATE refresh_tokens
            SET revoked = 1, revoked_at = $3
            WHERE id = $1 AND user_id = $2
            "#,
        )
        .bind(id.to_string())
        .bind(user_id.to_string())
        .bind(now)
        .execute(pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    /// Get active sessions for a user
    pub async fn get_user_sessions(pool: &SqlitePool, user_id: Uuid) -> AppResult<Vec<RefreshToken>> {
        let now = Utc::now();
        
        let rows = sqlx::query_as::<_, RefreshTokenRow>(
            r#"
            SELECT * FROM refresh_tokens
            WHERE user_id = $1 
                AND revoked = 0 
                AND expires_at > $2
            ORDER BY created_at DESC
            "#,
        )
        .bind(user_id.to_string())
        .bind(now)
        .fetch_all(pool)
        .await?;

        let tokens = rows
            .into_iter()
            .filter_map(|r| RefreshToken::try_from(r).ok())
            .collect();

        Ok(tokens)
    }

    /// Clean up expired tokens
    pub async fn cleanup_expired_tokens(pool: &SqlitePool) -> AppResult<u64> {
        let cutoff = Utc::now() - Duration::days(30);
        
        let result = sqlx::query(
            r#"
            DELETE FROM refresh_tokens
            WHERE expires_at < $1
            "#,
        )
        .bind(cutoff)
        .execute(pool)
        .await?;

        Ok(result.rows_affected())
    }

    /// Add token to blacklist
    pub async fn blacklist_token(
        pool: &SqlitePool,
        token_jti: &str,
        user_id: Uuid,
        expires_at: DateTime<Utc>,
        reason: Option<&str>,
    ) -> AppResult<()> {
        let id = Uuid::new_v4();
        let now = Utc::now();
        
        sqlx::query(
            r#"
            INSERT OR IGNORE INTO token_blacklist (id, token_jti, user_id, blacklisted_at, expires_at, reason)
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
        )
        .bind(id.to_string())
        .bind(token_jti)
        .bind(user_id.to_string())
        .bind(now)
        .bind(expires_at)
        .bind(reason)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Check if token is blacklisted
    pub async fn is_token_blacklisted(pool: &SqlitePool, token_jti: &str) -> AppResult<bool> {
        let now = Utc::now();
        
        let count: (i64,) = sqlx::query_as(
            r#"
            SELECT COUNT(*) FROM token_blacklist 
            WHERE token_jti = $1 AND expires_at > $2
            "#,
        )
        .bind(token_jti)
        .bind(now)
        .fetch_one(pool)
        .await?;

        Ok(count.0 > 0)
    }

    /// Clean up expired blacklist entries
    pub async fn cleanup_blacklist(pool: &SqlitePool) -> AppResult<u64> {
        let now = Utc::now();
        
        let result = sqlx::query(
            r#"
            DELETE FROM token_blacklist
            WHERE expires_at < $1
            "#,
        )
        .bind(now)
        .execute(pool)
        .await?;

        Ok(result.rows_affected())
    }

    /// Convert RefreshToken to SessionInfo
    pub fn to_session_info(token: &RefreshToken, current_token: Option<&str>) -> SessionInfo {
        SessionInfo {
            id: token.id,
            ip_address: token.ip_address.clone(),
            user_agent: token.user_agent.clone(),
            created_at: token.created_at,
            is_current: current_token.map(|t| t == token.token).unwrap_or(false),
        }
    }
}
