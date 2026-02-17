//! Password hashing with Argon2

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};

use crate::config::Config;
use crate::errors::{AppError, AppResult};

/// Password service for hashing and verification
pub struct PasswordService;

impl PasswordService {
    /// Hash a password using Argon2
    pub fn hash_password(password: &str) -> AppResult<String> {
        let config = Config::get();
        
        let params = Params::new(
            config.argon2_memory_size,
            config.argon2_iterations,
            config.argon2_parallelism,
            None,
        )
        .map_err(|e| AppError::Internal(format!("Invalid Argon2 params: {}", e)))?;

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let salt = SaltString::generate(&mut OsRng);

        let hash = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| AppError::Internal(format!("Failed to hash password: {}", e)))?
            .to_string();

        Ok(hash)
    }

    /// Verify a password against a hash
    pub fn verify_password(password: &str, hash: &str) -> AppResult<bool> {
        let parsed_hash = PasswordHash::new(hash)
            .map_err(|_| AppError::Internal("Invalid password hash format".to_string()))?;

        // Use default Argon2 for verification (it reads params from the hash)
        let argon2 = Argon2::default();
        
        match argon2.verify_password(password.as_bytes(), &parsed_hash) {
            Ok(()) => Ok(true),
            Err(argon2::password_hash::Error::Password) => Ok(false),
            Err(e) => Err(AppError::Internal(format!("Password verification error: {}", e))),
        }
    }

    /// Validate password strength
    pub fn validate_password_strength(password: &str) -> AppResult<()> {
        if password.len() < 8 {
            return Err(AppError::InvalidInput(
                "Password must be at least 8 characters long".to_string(),
            ));
        }

        if password.len() > 128 {
            return Err(AppError::InvalidInput(
                "Password must not exceed 128 characters".to_string(),
            ));
        }

        // Check for at least one uppercase, one lowercase, and one digit
        let has_uppercase = password.chars().any(|c| c.is_uppercase());
        let has_lowercase = password.chars().any(|c| c.is_lowercase());
        let has_digit = password.chars().any(|c| c.is_ascii_digit());

        if !has_uppercase || !has_lowercase || !has_digit {
            return Err(AppError::InvalidInput(
                "Password must contain at least one uppercase letter, one lowercase letter, and one digit".to_string(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn setup() {
        env::set_var("DATABASE_URL", "postgres://test:test@localhost/test");
        env::set_var("JWT_SECRET", "test-secret-key-that-is-long-enough-for-testing");
        env::set_var("ARGON2_MEMORY_SIZE", "4096");  // Lower for tests
        env::set_var("ARGON2_ITERATIONS", "1");
        env::set_var("ARGON2_PARALLELISM", "1");
        let _ = Config::init();
    }

    #[test]
    fn test_hash_and_verify_password() {
        setup();
        let password = "MySecurePassword123!";
        
        let hash = PasswordService::hash_password(password).unwrap();
        
        assert!(PasswordService::verify_password(password, &hash).unwrap());
        assert!(!PasswordService::verify_password("wrong-password", &hash).unwrap());
    }

    #[test]
    fn test_password_strength_validation() {
        setup();
        
        // Valid password
        assert!(PasswordService::validate_password_strength("Password1").is_ok());
        
        // Too short
        assert!(PasswordService::validate_password_strength("Pass1").is_err());
        
        // No uppercase
        assert!(PasswordService::validate_password_strength("password1").is_err());
        
        // No lowercase
        assert!(PasswordService::validate_password_strength("PASSWORD1").is_err());
        
        // No digit
        assert!(PasswordService::validate_password_strength("Password").is_err());
    }
}
