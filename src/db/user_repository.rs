//! User repository for database operations

use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::errors::{AppError, AppResult};
use crate::models::{User, UserRole};

/// User repository for database operations
pub struct UserRepository;

impl UserRepository {
    /// Create a new user
    pub async fn create(
        pool: &PgPool,
        email: &str,
        username: &str,
        password_hash: &str,
        role: UserRole,
    ) -> AppResult<User> {
        let user = sqlx::query_as::<_, User>(
            r#"
            INSERT INTO users (id, email, username, password_hash, role, email_verified, is_active, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, false, true, NOW(), NOW())
            RETURNING *
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(email.to_lowercase())
        .bind(username)
        .bind(password_hash)
        .bind(role)
        .fetch_one(pool)
        .await?;

        Ok(user)
    }

    /// Find user by ID
    pub async fn find_by_id(pool: &PgPool, id: Uuid) -> AppResult<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            r#"
            SELECT * FROM users
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await?;

        Ok(user)
    }

    /// Find user by email
    pub async fn find_by_email(pool: &PgPool, email: &str) -> AppResult<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            r#"
            SELECT * FROM users
            WHERE LOWER(email) = LOWER($1) AND deleted_at IS NULL
            "#,
        )
        .bind(email)
        .fetch_optional(pool)
        .await?;

        Ok(user)
    }

    /// Find user by username
    pub async fn find_by_username(pool: &PgPool, username: &str) -> AppResult<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            r#"
            SELECT * FROM users
            WHERE LOWER(username) = LOWER($1) AND deleted_at IS NULL
            "#,
        )
        .bind(username)
        .fetch_optional(pool)
        .await?;

        Ok(user)
    }

    /// Find active user by ID (not deleted, active)
    pub async fn find_active_by_id(pool: &PgPool, id: Uuid) -> AppResult<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            r#"
            SELECT * FROM users
            WHERE id = $1 AND deleted_at IS NULL AND is_active = true
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await?;

        Ok(user)
    }

    /// Check if email exists
    pub async fn email_exists(pool: &PgPool, email: &str) -> AppResult<bool> {
        let exists: (bool,) = sqlx::query_as(
            r#"
            SELECT EXISTS(SELECT 1 FROM users WHERE LOWER(email) = LOWER($1) AND deleted_at IS NULL)
            "#,
        )
        .bind(email)
        .fetch_one(pool)
        .await?;

        Ok(exists.0)
    }

    /// Check if username exists
    pub async fn username_exists(pool: &PgPool, username: &str) -> AppResult<bool> {
        let exists: (bool,) = sqlx::query_as(
            r#"
            SELECT EXISTS(SELECT 1 FROM users WHERE LOWER(username) = LOWER($1) AND deleted_at IS NULL)
            "#,
        )
        .bind(username)
        .fetch_one(pool)
        .await?;

        Ok(exists.0)
    }

    /// Update username
    pub async fn update_username(pool: &PgPool, id: Uuid, username: &str) -> AppResult<User> {
        let user = sqlx::query_as::<_, User>(
            r#"
            UPDATE users
            SET username = $2, updated_at = NOW()
            WHERE id = $1 AND deleted_at IS NULL
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(username)
        .fetch_one(pool)
        .await?;

        Ok(user)
    }

    /// Update password
    pub async fn update_password(pool: &PgPool, id: Uuid, password_hash: &str) -> AppResult<()> {
        sqlx::query(
            r#"
            UPDATE users
            SET password_hash = $2, updated_at = NOW()
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id)
        .bind(password_hash)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Set email verification token
    pub async fn set_email_verification_token(
        pool: &PgPool,
        id: Uuid,
        token: &str,
    ) -> AppResult<()> {
        sqlx::query(
            r#"
            UPDATE users
            SET email_verification_token = $2, email_verification_sent_at = NOW(), updated_at = NOW()
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id)
        .bind(token)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Find user by email verification token
    pub async fn find_by_email_verification_token(
        pool: &PgPool,
        token: &str,
    ) -> AppResult<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            r#"
            SELECT * FROM users
            WHERE email_verification_token = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(token)
        .fetch_optional(pool)
        .await?;

        Ok(user)
    }

    /// Mark email as verified
    pub async fn verify_email(pool: &PgPool, id: Uuid) -> AppResult<()> {
        sqlx::query(
            r#"
            UPDATE users
            SET email_verified = true, email_verification_token = NULL, updated_at = NOW()
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Set password reset token
    pub async fn set_password_reset_token(
        pool: &PgPool,
        id: Uuid,
        token: &str,
        expires_in_hours: i64,
    ) -> AppResult<()> {
        let expires_at = Utc::now() + Duration::hours(expires_in_hours);
        
        sqlx::query(
            r#"
            UPDATE users
            SET password_reset_token = $2, password_reset_expires_at = $3, updated_at = NOW()
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id)
        .bind(token)
        .bind(expires_at)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Find user by password reset token (only if not expired)
    pub async fn find_by_password_reset_token(
        pool: &PgPool,
        token: &str,
    ) -> AppResult<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            r#"
            SELECT * FROM users
            WHERE password_reset_token = $1 
                AND password_reset_expires_at > NOW()
                AND deleted_at IS NULL
            "#,
        )
        .bind(token)
        .fetch_optional(pool)
        .await?;

        Ok(user)
    }

    /// Clear password reset token
    pub async fn clear_password_reset_token(pool: &PgPool, id: Uuid) -> AppResult<()> {
        sqlx::query(
            r#"
            UPDATE users
            SET password_reset_token = NULL, password_reset_expires_at = NULL, updated_at = NOW()
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Soft delete user
    pub async fn soft_delete(pool: &PgPool, id: Uuid) -> AppResult<()> {
        sqlx::query(
            r#"
            UPDATE users
            SET deleted_at = NOW(), is_active = false, updated_at = NOW()
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Deactivate user
    pub async fn deactivate(pool: &PgPool, id: Uuid) -> AppResult<()> {
        sqlx::query(
            r#"
            UPDATE users
            SET is_active = false, updated_at = NOW()
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Activate user
    pub async fn activate(pool: &PgPool, id: Uuid) -> AppResult<()> {
        sqlx::query(
            r#"
            UPDATE users
            SET is_active = true, updated_at = NOW()
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Get total user count
    pub async fn count_total(pool: &PgPool) -> AppResult<i64> {
        let count: (i64,) = sqlx::query_as(
            r#"SELECT COUNT(*) FROM users WHERE deleted_at IS NULL"#,
        )
        .fetch_one(pool)
        .await?;

        Ok(count.0)
    }

    /// Get active user count
    pub async fn count_active(pool: &PgPool) -> AppResult<i64> {
        let count: (i64,) = sqlx::query_as(
            r#"SELECT COUNT(*) FROM users WHERE deleted_at IS NULL AND is_active = true"#,
        )
        .fetch_one(pool)
        .await?;

        Ok(count.0)
    }

    /// Get verified user count
    pub async fn count_verified(pool: &PgPool) -> AppResult<i64> {
        let count: (i64,) = sqlx::query_as(
            r#"SELECT COUNT(*) FROM users WHERE deleted_at IS NULL AND email_verified = true"#,
        )
        .fetch_one(pool)
        .await?;

        Ok(count.0)
    }

    /// Get user counts by role
    pub async fn count_by_role(pool: &PgPool) -> AppResult<Vec<(String, i64)>> {
        let counts: Vec<(String, i64)> = sqlx::query_as(
            r#"
            SELECT role::text, COUNT(*) 
            FROM users 
            WHERE deleted_at IS NULL 
            GROUP BY role
            "#,
        )
        .fetch_all(pool)
        .await?;

        Ok(counts)
    }

    /// Get count of users registered in the last N days
    pub async fn count_recent_registrations(pool: &PgPool, days: i32) -> AppResult<i64> {
        let count: (i64,) = sqlx::query_as(
            r#"
            SELECT COUNT(*) FROM users 
            WHERE deleted_at IS NULL 
                AND created_at > NOW() - INTERVAL '1 day' * $1
            "#,
        )
        .bind(days)
        .fetch_one(pool)
        .await?;

        Ok(count.0)
    }
}
