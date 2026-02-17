//! Token generation utilities

use rand::{distributions::Alphanumeric, Rng};

/// Generate a secure random token
pub fn generate_secure_token(length: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(length)
        .map(char::from)
        .collect()
}

/// Generate an email verification token
pub fn generate_email_verification_token() -> String {
    generate_secure_token(64)
}

/// Generate a password reset token
pub fn generate_password_reset_token() -> String {
    generate_secure_token(64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_secure_token() {
        let token1 = generate_secure_token(32);
        let token2 = generate_secure_token(32);

        assert_eq!(token1.len(), 32);
        assert_eq!(token2.len(), 32);
        assert_ne!(token1, token2); // Should be unique
    }

    #[test]
    fn test_email_verification_token() {
        let token = generate_email_verification_token();
        assert_eq!(token.len(), 64);
    }

    #[test]
    fn test_password_reset_token() {
        let token = generate_password_reset_token();
        assert_eq!(token.len(), 64);
    }
}
