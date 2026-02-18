//! User repository for database operations

use chrono::{Duration, Utc};
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::errors::{AppError, AppResult};
use crate::models::{User, UserRole, UserRow};

/// User repository for database operations
pub struct UserRepository;

impl UserRepository {
    /// Create a new user (email_verified is true by default - email verification disabled)
    pub async fn create(
        pool: &SqlitePool,
        email: &str,
        username: &str,
        password_hash: &str,
        role: UserRole,
    ) -> AppResult<User> {
        let id = Uuid::new_v4();
        let now = Utc::now();
        
        sqlx::query(
            r#"
            INSERT INTO users (id, email, username, password_hash, role, email_verified, is_active, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, 1, 1, $6, $6)
            "#,
        )
        .bind(id.to_string())
        .bind(email.to_lowercase())
        .bind(username)
        .bind(password_hash)
        .bind(role.as_db_str())
        .bind(now)
        .execute(pool)
        .await?;

        // Fetch the created user
        Self::find_by_id(pool, id)
            .await?
            .ok_or_else(|| AppError::Internal("Failed to create user".to_string()))
    }

    /// Find user by ID
    pub async fn find_by_id(pool: &SqlitePool, id: Uuid) -> AppResult<Option<User>> {
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT * FROM users
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.to_string())
        .fetch_optional(pool)
        .await?;

        match row {
            Some(r) => Ok(Some(User::try_from(r).map_err(|e| AppError::Internal(e))?)),
            None => Ok(None),
        }
    }

    /// Find user by email
    pub async fn find_by_email(pool: &SqlitePool, email: &str) -> AppResult<Option<User>> {
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT * FROM users
            WHERE LOWER(email) = LOWER($1) AND deleted_at IS NULL
            "#,
        )
        .bind(email)
        .fetch_optional(pool)
        .await?;

        match row {
            Some(r) => Ok(Some(User::try_from(r).map_err(|e| AppError::Internal(e))?)),
            None => Ok(None),
        }
    }

    /// Find user by username
    pub async fn find_by_username(pool: &SqlitePool, username: &str) -> AppResult<Option<User>> {
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT * FROM users
            WHERE LOWER(username) = LOWER($1) AND deleted_at IS NULL
            "#,
        )
        .bind(username)
        .fetch_optional(pool)
        .await?;

        match row {
            Some(r) => Ok(Some(User::try_from(r).map_err(|e| AppError::Internal(e))?)),
            None => Ok(None),
        }
    }

    /// Find active user by ID (not deleted, active)
    pub async fn find_active_by_id(pool: &SqlitePool, id: Uuid) -> AppResult<Option<User>> {
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT * FROM users
            WHERE id = $1 AND deleted_at IS NULL AND is_active = 1
            "#,
        )
        .bind(id.to_string())
        .fetch_optional(pool)
        .await?;

        match row {
            Some(r) => Ok(Some(User::try_from(r).map_err(|e| AppError::Internal(e))?)),
            None => Ok(None),
        }
    }

    /// Check if email exists
    pub async fn email_exists(pool: &SqlitePool, email: &str) -> AppResult<bool> {
        let count: (i64,) = sqlx::query_as(
            r#"
            SELECT COUNT(*) FROM users WHERE LOWER(email) = LOWER($1) AND deleted_at IS NULL
            "#,
        )
        .bind(email)
        .fetch_one(pool)
        .await?;

        Ok(count.0 > 0)
    }

    /// Check if username exists
    pub async fn username_exists(pool: &SqlitePool, username: &str) -> AppResult<bool> {
        let count: (i64,) = sqlx::query_as(
            r#"
            SELECT COUNT(*) FROM users WHERE LOWER(username) = LOWER($1) AND deleted_at IS NULL
            "#,
        )
        .bind(username)
        .fetch_one(pool)
        .await?;

        Ok(count.0 > 0)
    }

    /// Update username
    pub async fn update_username(pool: &SqlitePool, id: Uuid, username: &str) -> AppResult<User> {
        let now = Utc::now();
        
        sqlx::query(
            r#"
            UPDATE users
            SET username = $2, updated_at = $3
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.to_string())
        .bind(username)
        .bind(now)
        .execute(pool)
        .await?;

        Self::find_by_id(pool, id)
            .await?
            .ok_or_else(|| AppError::UserNotFound)
    }

    /// Update password
    pub async fn update_password(pool: &SqlitePool, id: Uuid, password_hash: &str) -> AppResult<()> {
        let now = Utc::now();
        
        sqlx::query(
            r#"
            UPDATE users
            SET password_hash = $2, updated_at = $3
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.to_string())
        .bind(password_hash)
        .bind(now)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Set email verification token
    pub async fn set_email_verification_token(
        pool: &SqlitePool,
        id: Uuid,
        token: &str,
    ) -> AppResult<()> {
        let now = Utc::now();
        
        sqlx::query(
            r#"
            UPDATE users
            SET email_verification_token = $2, email_verification_sent_at = $3, updated_at = $3
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.to_string())
        .bind(token)
        .bind(now)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Find user by email verification token
    pub async fn find_by_email_verification_token(
        pool: &SqlitePool,
        token: &str,
    ) -> AppResult<Option<User>> {
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT * FROM users
            WHERE email_verification_token = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(token)
        .fetch_optional(pool)
        .await?;

        match row {
            Some(r) => Ok(Some(User::try_from(r).map_err(|e| AppError::Internal(e))?)),
            None => Ok(None),
        }
    }

    /// Mark email as verified
    pub async fn verify_email(pool: &SqlitePool, id: Uuid) -> AppResult<()> {
        let now = Utc::now();
        
        sqlx::query(
            r#"
            UPDATE users
            SET email_verified = 1, email_verification_token = NULL, updated_at = $2
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.to_string())
        .bind(now)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Set password reset token
    pub async fn set_password_reset_token(
        pool: &SqlitePool,
        id: Uuid,
        token: &str,
        expires_in_hours: i64,
    ) -> AppResult<()> {
        let now = Utc::now();
        let expires_at = now + Duration::hours(expires_in_hours);
        
        sqlx::query(
            r#"
            UPDATE users
            SET password_reset_token = $2, password_reset_expires_at = $3, updated_at = $4
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.to_string())
        .bind(token)
        .bind(expires_at)
        .bind(now)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Find user by password reset token (only if not expired)
    pub async fn find_by_password_reset_token(
        pool: &SqlitePool,
        token: &str,
    ) -> AppResult<Option<User>> {
        let now = Utc::now();
        
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT * FROM users
            WHERE password_reset_token = $1 
                AND password_reset_expires_at > $2
                AND deleted_at IS NULL
            "#,
        )
        .bind(token)
        .bind(now)
        .fetch_optional(pool)
        .await?;

        match row {
            Some(r) => Ok(Some(User::try_from(r).map_err(|e| AppError::Internal(e))?)),
            None => Ok(None),
        }
    }

    /// Clear password reset token
    pub async fn clear_password_reset_token(pool: &SqlitePool, id: Uuid) -> AppResult<()> {
        let now = Utc::now();
        
        sqlx::query(
            r#"
            UPDATE users
            SET password_reset_token = NULL, password_reset_expires_at = NULL, updated_at = $2
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.to_string())
        .bind(now)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Soft delete user
    pub async fn soft_delete(pool: &SqlitePool, id: Uuid) -> AppResult<()> {
        let now = Utc::now();
        
        sqlx::query(
            r#"
            UPDATE users
            SET deleted_at = $2, is_active = 0, updated_at = $2
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.to_string())
        .bind(now)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Deactivate user
    pub async fn deactivate(pool: &SqlitePool, id: Uuid) -> AppResult<()> {
        let now = Utc::now();
        
        sqlx::query(
            r#"
            UPDATE users
            SET is_active = 0, updated_at = $2
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.to_string())
        .bind(now)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Activate user
    pub async fn activate(pool: &SqlitePool, id: Uuid) -> AppResult<()> {
        let now = Utc::now();
        
        sqlx::query(
            r#"
            UPDATE users
            SET is_active = 1, updated_at = $2
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.to_string())
        .bind(now)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Get total user count
    pub async fn count_total(pool: &SqlitePool) -> AppResult<i64> {
        let count: (i64,) = sqlx::query_as(
            r#"SELECT COUNT(*) FROM users WHERE deleted_at IS NULL"#,
        )
        .fetch_one(pool)
        .await?;

        Ok(count.0)
    }

    /// Get active user count
    pub async fn count_active(pool: &SqlitePool) -> AppResult<i64> {
        let count: (i64,) = sqlx::query_as(
            r#"SELECT COUNT(*) FROM users WHERE deleted_at IS NULL AND is_active = 1"#,
        )
        .fetch_one(pool)
        .await?;

        Ok(count.0)
    }

    /// Get verified user count
    pub async fn count_verified(pool: &SqlitePool) -> AppResult<i64> {
        let count: (i64,) = sqlx::query_as(
            r#"SELECT COUNT(*) FROM users WHERE deleted_at IS NULL AND email_verified = 1"#,
        )
        .fetch_one(pool)
        .await?;

        Ok(count.0)
    }

    /// Get user counts by role
    pub async fn count_by_role(pool: &SqlitePool) -> AppResult<Vec<(String, i64)>> {
        let counts: Vec<(String, i64)> = sqlx::query_as(
            r#"
            SELECT role, COUNT(*) 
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
    pub async fn count_recent_registrations(pool: &SqlitePool, days: i32) -> AppResult<i64> {
        let cutoff = Utc::now() - Duration::days(days as i64);
        
        let count: (i64,) = sqlx::query_as(
            r#"
            SELECT COUNT(*) FROM users 
            WHERE deleted_at IS NULL 
                AND created_at > $1
            "#,
        )
        .bind(cutoff)
        .fetch_one(pool)
        .await?;

        Ok(count.0)
    }
}
