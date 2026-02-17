//! JWT token handling

use chrono::Utc;
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, TokenData, Validation};
use uuid::Uuid;

use crate::config::Config;
use crate::errors::{AppError, AppResult};
use crate::models::{AccessTokenClaims, RefreshTokenClaims, UserRole};

/// JWT service for creating and validating tokens
pub struct JwtService;

impl JwtService {
    /// Create an access token for a user
    pub fn create_access_token(user_id: Uuid, role: UserRole) -> AppResult<String> {
        let config = Config::get();
        let now = Utc::now().timestamp();
        
        let claims = AccessTokenClaims {
            sub: user_id.to_string(),
            role: role.to_string(),
            iat: now,
            exp: now + config.jwt_access_token_expires_in,
            token_type: "access".to_string(),
        };

        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(config.jwt_secret.as_bytes()),
        )
        .map_err(|e| AppError::Internal(format!("Failed to create access token: {}", e)))?;

        Ok(token)
    }

    /// Create a refresh token for a user
    pub fn create_refresh_token(user_id: Uuid) -> AppResult<(String, String)> {
        let config = Config::get();
        let now = Utc::now().timestamp();
        let jti = Uuid::new_v4().to_string();

        let claims = RefreshTokenClaims {
            sub: user_id.to_string(),
            jti: jti.clone(),
            iat: now,
            exp: now + config.jwt_refresh_token_expires_in,
            token_type: "refresh".to_string(),
        };

        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(config.jwt_secret.as_bytes()),
        )
        .map_err(|e| AppError::Internal(format!("Failed to create refresh token: {}", e)))?;

        Ok((token, jti))
    }

    /// Validate an access token and extract claims
    pub fn validate_access_token(token: &str) -> AppResult<AccessTokenClaims> {
        let config = Config::get();
        
        let mut validation = Validation::default();
        validation.validate_exp = true;

        let token_data: TokenData<AccessTokenClaims> = decode(
            token,
            &DecodingKey::from_secret(config.jwt_secret.as_bytes()),
            &validation,
        )
        .map_err(|e| match e.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => AppError::TokenExpired,
            _ => AppError::InvalidToken,
        })?;

        // Validate token type
        if token_data.claims.token_type != "access" {
            return Err(AppError::InvalidToken);
        }

        Ok(token_data.claims)
    }

    /// Validate a refresh token and extract claims
    pub fn validate_refresh_token(token: &str) -> AppResult<RefreshTokenClaims> {
        let config = Config::get();
        
        let mut validation = Validation::default();
        validation.validate_exp = true;

        let token_data: TokenData<RefreshTokenClaims> = decode(
            token,
            &DecodingKey::from_secret(config.jwt_secret.as_bytes()),
            &validation,
        )
        .map_err(|e| match e.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => AppError::TokenExpired,
            _ => AppError::InvalidToken,
        })?;

        // Validate token type
        if token_data.claims.token_type != "refresh" {
            return Err(AppError::InvalidToken);
        }

        Ok(token_data.claims)
    }

    /// Extract user ID from access token claims
    pub fn extract_user_id(claims: &AccessTokenClaims) -> AppResult<Uuid> {
        Uuid::parse_str(&claims.sub)
            .map_err(|_| AppError::InvalidToken)
    }

    /// Extract user role from access token claims
    pub fn extract_role(claims: &AccessTokenClaims) -> AppResult<UserRole> {
        claims.role.parse()
            .map_err(|_| AppError::InvalidToken)
    }

    /// Get access token expiration time in seconds
    pub fn access_token_expires_in() -> i64 {
        Config::get().jwt_access_token_expires_in
    }

    /// Get refresh token expiration time in seconds
    pub fn refresh_token_expires_in() -> i64 {
        Config::get().jwt_refresh_token_expires_in
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn setup() {
        env::set_var("DATABASE_URL", "postgres://test:test@localhost/test");
        env::set_var("JWT_SECRET", "test-secret-key-that-is-long-enough-for-testing");
        let _ = Config::init();
    }

    #[test]
    fn test_create_and_validate_access_token() {
        setup();
        let user_id = Uuid::new_v4();
        let role = UserRole::User;

        let token = JwtService::create_access_token(user_id, role).unwrap();
        let claims = JwtService::validate_access_token(&token).unwrap();

        assert_eq!(claims.sub, user_id.to_string());
        assert_eq!(claims.role, "USER");
        assert_eq!(claims.token_type, "access");
    }

    #[test]
    fn test_create_and_validate_refresh_token() {
        setup();
        let user_id = Uuid::new_v4();

        let (token, jti) = JwtService::create_refresh_token(user_id).unwrap();
        let claims = JwtService::validate_refresh_token(&token).unwrap();

        assert_eq!(claims.sub, user_id.to_string());
        assert_eq!(claims.jti, jti);
        assert_eq!(claims.token_type, "refresh");
    }
}
