use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use serde::Serialize;

use crate::state::AppState;

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}

/// Liveness probe: returns 200 OK if the process is running.
pub async fn liveness() -> impl IntoResponse {
    (StatusCode::OK, Json(HealthResponse { status: "ok" }))
}

/// Readiness probe: verifies PostgreSQL connectivity.
pub async fn readiness(State(state): State<AppState>) -> impl IntoResponse {
    match sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.db)
        .await
    {
        Ok(_) => (StatusCode::OK, Json(HealthResponse { status: "ready" })),
        Err(err) => {
            tracing::error!(error = %err, "Readiness check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(HealthResponse {
                    status: "unavailable",
                }),
            )
        }
    }
}

/// Prometheus-compatible metrics endpoint.
pub async fn metrics(State(state): State<AppState>) -> impl IntoResponse {
    let pool_size = state.db.size();
    let pool_idle = state.db.num_idle();
    let body = format!(
        "# HELP identity_db_pool_connections Total DB pool connections\n\
         # TYPE identity_db_pool_connections gauge\n\
         identity_db_pool_connections {pool_size}\n\
         # HELP identity_db_pool_idle_connections Idle DB pool connections\n\
         # TYPE identity_db_pool_idle_connections gauge\n\
         identity_db_pool_idle_connections {pool_idle}\n"
    );
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        body,
    )
}
