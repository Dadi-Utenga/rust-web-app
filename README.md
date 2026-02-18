# Auth API

A production-ready authentication API built with Rust, featuring JWT authentication, role-based access control, and secure password handling.

## Features

- **JWT Authentication**: Access tokens (15 min) and refresh tokens (7 days)
- **Role-Based Access Control**: USER and ADMIN roles
- **Secure Password Storage**: Argon2id hashing
- **Rate Limiting**: Configurable per-IP rate limiting
- **Password Reset**: Secure password reset with expiring tokens
- **Session Management**: Track and revoke active sessions
- **Soft Delete**: Users are soft-deleted, not permanently removed
- **OpenAPI Documentation**: Auto-generated Swagger UI
- **Structured Logging**: JSON-formatted logs for production
- **Docker Ready**: Multi-stage Dockerfile and docker-compose
- **SQLite Database**: Simple file-based database (no external server required)

## Tech Stack

| Component | Technology |
|-----------|------------|
| Framework | Axum 0.7 |
| Runtime | Tokio |
| Database | SQLite |
| Query Layer | SQLx |
| Auth | JWT (jsonwebtoken) |
| Password Hashing | Argon2 |
| Documentation | utoipa + Swagger UI |
| Logging | tracing |

## Project Structure

```
src/
├── main.rs           # Application entry point
├── config/           # Configuration management
├── auth/             # JWT and password utilities
│   ├── jwt.rs        # JWT token handling
│   ├── password.rs   # Argon2 password hashing
│   └── token.rs      # Secure token generation
├── db/               # Database layer
│   ├── pool.rs       # Connection pool
│   ├── user_repository.rs
│   └── token_repository.rs
├── errors/           # Error handling
├── handlers/         # HTTP handlers
│   ├── auth.rs       # Authentication endpoints
│   ├── users.rs      # User management
│   ├── admin.rs      # Admin endpoints
│   └── health.rs     # Health checks
├── middleware/       # Middleware
│   ├── auth_extractor.rs  # JWT extraction
│   └── rate_limit.rs      # Rate limiting
├── models/           # Data models & DTOs
│   ├── user.rs       # User-related models
│   └── token.rs      # Token models
└── routes/           # Route configuration
```

## Quick Start

### Prerequisites

- Rust 1.75+
- Docker (optional)

### Manual Setup

```bash
# 1. Clone the repository
git clone <repository-url>
cd rust-web-app

# 2. Configure environment
cp .env.example .env
# Edit .env with your settings (DATABASE_URL defaults to sqlite:./data.db)

# 3. Build and run (migrations run automatically on startup)
cargo run

# API is available at http://localhost:3000
# Swagger UI at http://localhost:3000/swagger-ui
```

### Using Docker Compose

```bash
# Start services
docker-compose up -d

# API is available at http://localhost:3000
# Swagger UI at http://localhost:3000/swagger-ui
```

## API Endpoints

### Authentication

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/register` | Register new user |
| POST | `/api/auth/login` | Login and get tokens |
| POST | `/api/auth/refresh` | Refresh access token |
| POST | `/api/auth/logout` | Logout (revoke refresh token) |
| POST | `/api/auth/logout-all` | Logout from all devices |
| POST | `/api/auth/verify-email` | Verify email address |
| POST | `/api/auth/forgot-password` | Request password reset |
| POST | `/api/auth/reset-password` | Reset password with token |
| POST | `/api/auth/resend-verification` | Resend verification email |
| POST | `/api/auth/change-password` | Change password (authenticated) |

### Users

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/users/me` | Get current user profile |
| PATCH | `/api/users/me` | Update current user |
| DELETE | `/api/users/me` | Delete account (soft delete) |
| GET | `/api/users/me/sessions` | List active sessions |
| DELETE | `/api/users/me/sessions/:id` | Revoke a session |

### Admin

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/admin/dashboard` | Dashboard statistics |

### Health

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Full health check |
| GET | `/healthz` | Liveness probe |
| GET | `/readyz` | Readiness probe |

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `HOST` | Server host | `0.0.0.0` |
| `PORT` | Server port | `3000` |
| `DATABASE_URL` | SQLite connection string | Required (e.g., `sqlite:./data.db`) |
| `JWT_SECRET` | JWT signing secret (min 32 chars) | Required |
| `JWT_ACCESS_TOKEN_EXPIRES_IN` | Access token TTL | `15m` |
| `JWT_REFRESH_TOKEN_EXPIRES_IN` | Refresh token TTL | `7d` |
| `ARGON2_MEMORY_SIZE` | Argon2 memory cost | `65536` |
| `ARGON2_ITERATIONS` | Argon2 time cost | `3` |
| `ARGON2_PARALLELISM` | Argon2 parallelism | `4` |
| `CORS_ALLOWED_ORIGINS` | Comma-separated origins | `*` |
| `RUST_LOG` | Log level | `info` |

## Security Decisions

### Password Hashing
- **Algorithm**: Argon2id (winner of PHC competition)
- **Memory Cost**: 64 MB (configurable)
- **Iterations**: 3 passes
- **Parallelism**: 4 lanes
- **Rationale**: Argon2id provides the best defense against both GPU attacks (via memory-hardness) and side-channel attacks (via data-independent access patterns).

### JWT Strategy
- **Access Token**: 15 minutes, stateless validation
- **Refresh Token**: 7 days, stored in database, revocable
- **Rationale**: Short-lived access tokens minimize exposure if compromised. Database-backed refresh tokens allow for secure session management and revocation.

### Password Requirements
- Minimum 8 characters
- At least one uppercase letter
- At least one lowercase letter
- At least one digit
- **Rationale**: Balance security with usability. NIST guidelines favor length over complexity.

### Rate Limiting
- Per-IP rate limiting for general routes
- Stricter limits for login attempts (5/minute)
- **Rationale**: Prevent brute-force attacks while maintaining usability.

### Soft Delete
- Users are never permanently deleted immediately
- Enables account recovery and audit trails
- **Rationale**: Compliance with data retention policies and user experience.

## Tradeoffs

| Decision | Tradeoff |
|----------|----------|
| **Argon2 parameters** | Higher memory cost = more secure but more resource-intensive |
| **Access token lifetime** | Shorter = more secure but more refresh requests |
| **Database-backed refresh tokens** | Revocable but requires DB hit on refresh |
| **Email verification optional** | Better UX but less secure |
| **Soft delete** | Better for recovery but uses more storage |

## Future Improvements

1. **OAuth Integration**: Google, GitHub, Microsoft login
2. **2FA/MFA**: TOTP and backup codes
3. **Device Tracking**: Track login devices and locations
4. **Account Lockout**: Temporary lockout after failed attempts
5. **Audit Logging**: Comprehensive security event logging
6. **Email Service**: Proper email integration (SendGrid, AWS SES)
7. **Session Binding**: Bind tokens to device fingerprint
8. **Token Blacklist Cache**: Redis-backed blacklist for performance
9. **Metrics**: Prometheus metrics endpoint
10. **Internationalization**: Multi-language error messages

## Testing

```bash
# Run all tests
cargo test

# Run with coverage
cargo tarpaulin --out Html

# Run specific test
cargo test test_register_success
```

## Development

```bash
# Watch mode
cargo watch -x run

# Format code
cargo fmt

# Lint
cargo clippy

# Security audit
cargo audit
```

## License

MIT License - see LICENSE file for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests and linting
5. Submit a pull request

---

Built with Rust
