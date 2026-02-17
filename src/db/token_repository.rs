//! Token repository for database operations

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::errors::AppResult;
use crate::models::{RefreshToken, SessionInfo, TokenBlacklist};

/// Token repository for database operations
pub struct TokenRepository;

impl TokenRepository {
    /// Store a refresh token
    pub async fn create_refresh_token(
        pool: &PgPool,
        user_id: Uuid,
        token: &str,
        expires_at: DateTime<Utc>,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> AppResult<RefreshToken> {
        let refresh_token = sqlx::query_as::<_, RefreshToken>(
            r#"
            INSERT INTO refresh_tokens (id, user_id, token, expires_at, revoked, ip_address, user_agent, created_at)
            VALUES ($1, $2, $3, $4, false, $5, $6, NOW())
            RETURNING *
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(token)
        .bind(expires_at)
        .bind(ip_address)
        .bind(user_agent)
        .fetch_one(pool)
        .await?;

        Ok(refresh_token)
    }

    /// Find refresh token by token string
    pub async fn find_refresh_token(pool: &PgPool, token: &str) -> AppResult<Option<RefreshToken>> {
        let refresh_token = sqlx::query_as::<_, RefreshToken>(
            r#"
            SELECT * FROM refresh_tokens
            WHERE token = $1
            "#,
        )
        .bind(token)
        .fetch_optional(pool)
        .await?;

        Ok(refresh_token)
    }

    /// Find valid (not expired, not revoked) refresh token
    pub async fn find_valid_refresh_token(
        pool: &PgPool,
        token: &str,
    ) -> AppResult<Option<RefreshToken>> {
        let refresh_token = sqlx::query_as::<_, RefreshToken>(
            r#"
            SELECT * FROM refresh_tokens
            WHERE token = $1 
                AND revoked = false 
                AND expires_at > NOW()
            "#,
        )
        .bind(token)
        .fetch_optional(pool)
        .await?;

        Ok(refresh_token)
    }

    /// Revoke a refresh token
    pub async fn revoke_refresh_token(pool: &PgPool, token: &str) -> AppResult<()> {
        sqlx::query(
            r#"
            UPDATE refresh_tokens
            SET revoked = true, revoked_at = NOW()
            WHERE token = $1
            "#,
        )
        .bind(token)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Revoke all refresh tokens for a user
    pub async fn revoke_all_user_tokens(pool: &PgPool, user_id: Uuid) -> AppResult<u64> {
        let result = sqlx::query(
            r#"
            UPDATE refresh_tokens
            SET revoked = true, revoked_at = NOW()
            WHERE user_id = $1 AND revoked = false
            "#,
        )
        .bind(user_id)
        .execute(pool)
        .await?;

        Ok(result.rows_affected())
    }

    /// Revoke a specific token by ID
    pub async fn revoke_token_by_id(pool: &PgPool, id: Uuid, user_id: Uuid) -> AppResult<bool> {
        let result = sqlx::query(
            r#"
            UPDATE refresh_tokens
            SET revoked = true, revoked_at = NOW()
            WHERE id = $1 AND user_id = $2
            "#,
        )
        .bind(id)
        .bind(user_id)
        .execute(pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    /// Get active sessions for a user
    pub async fn get_user_sessions(pool: &PgPool, user_id: Uuid) -> AppResult<Vec<RefreshToken>> {
        let tokens = sqlx::query_as::<_, RefreshToken>(
            r#"
            SELECT * FROM refresh_tokens
            WHERE user_id = $1 
                AND revoked = false 
                AND expires_at > NOW()
            ORDER BY created_at DESC
            "#,
        )
        .bind(user_id)
        .fetch_all(pool)
        .await?;

        Ok(tokens)
    }

    /// Clean up expired tokens
    pub async fn cleanup_expired_tokens(pool: &PgPool) -> AppResult<u64> {
        let result = sqlx::query(
            r#"
            DELETE FROM refresh_tokens
            WHERE expires_at < NOW() - INTERVAL '30 days'
            "#,
        )
        .execute(pool)
        .await?;

        Ok(result.rows_affected())
    }

    /// Add token to blacklist
    pub async fn blacklist_token(
        pool: &PgPool,
        token_jti: &str,
        user_id: Uuid,
        expires_at: DateTime<Utc>,
        reason: Option<&str>,
    ) -> AppResult<()> {
        sqlx::query(
            r#"
            INSERT INTO token_blacklist (id, token_jti, user_id, blacklisted_at, expires_at, reason)
            VALUES ($1, $2, $3, NOW(), $4, $5)
            ON CONFLICT (token_jti) DO NOTHING
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(token_jti)
        .bind(user_id)
        .bind(expires_at)
        .bind(reason)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Check if token is blacklisted
    pub async fn is_token_blacklisted(pool: &PgPool, token_jti: &str) -> AppResult<bool> {
        let exists: (bool,) = sqlx::query_as(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM token_blacklist 
                WHERE token_jti = $1 AND expires_at > NOW()
            )
            "#,
        )
        .bind(token_jti)
        .fetch_one(pool)
        .await?;

        Ok(exists.0)
    }

    /// Clean up expired blacklist entries
    pub async fn cleanup_blacklist(pool: &PgPool) -> AppResult<u64> {
        let result = sqlx::query(
            r#"
            DELETE FROM token_blacklist
            WHERE expires_at < NOW()
            "#,
        )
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
