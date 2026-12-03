use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use uuid::Uuid;

use crate::{
    error::AppError, middleware::auth::AuthenticatedUser, modules::sessions::SessionRepository,
    state::AppState,
};

pub async fn list_sessions(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    let sessions =
        SessionRepository::list_active(&state.db, state.config.default_tenant_id, auth.user_id)
            .await?;
    Ok((StatusCode::OK, Json(sessions)))
}

pub async fn revoke_session(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(session_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    SessionRepository::revoke_one(
        &state.db,
        state.config.default_tenant_id,
        auth.user_id,
        session_id,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn revoke_all_sessions(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    SessionRepository::revoke_all(&state.db, state.config.default_tenant_id, auth.user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}
