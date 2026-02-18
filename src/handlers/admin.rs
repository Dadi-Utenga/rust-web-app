//! Admin handlers

use axum::{extract::State, Json};
use sqlx::SqlitePool;

use crate::db::UserRepository;
use crate::errors::AppResult;
use crate::middleware::RequireAdmin;
use crate::models::{AdminDashboardResponse, RoleCount};

/// Admin dashboard with statistics
#[utoipa::path(
    get,
    path = "/api/admin/dashboard",
    responses(
        (status = 200, description = "Dashboard statistics", body = AdminDashboardResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Not authorized (admin only)"),
    ),
    tag = "Admin",
    security(("bearer_auth" = []))
)]
pub async fn dashboard(
    State(pool): State<SqlitePool>,
    RequireAdmin(_admin_user): RequireAdmin,
) -> AppResult<Json<AdminDashboardResponse>> {
    let total_users = UserRepository::count_total(&pool).await?;
    let active_users = UserRepository::count_active(&pool).await?;
    let verified_users = UserRepository::count_verified(&pool).await?;
    let role_counts = UserRepository::count_by_role(&pool).await?;
    let recent_registrations = UserRepository::count_recent_registrations(&pool, 7).await?;

    let users_by_role: Vec<RoleCount> = role_counts
        .into_iter()
        .map(|(role, count)| RoleCount {
            role: role.to_uppercase(),
            count,
        })
        .collect();

    let response = AdminDashboardResponse {
        total_users,
        active_users,
        verified_users,
        users_by_role,
        recent_registrations,
    };

    Ok(Json(response))
}
