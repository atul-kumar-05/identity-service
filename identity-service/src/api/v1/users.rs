use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    error::AppError, middleware::auth::AuthenticatedUser, modules::users::UserRepository,
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct UpdateProfileRequest {
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub preferences: Option<Value>,
}

pub async fn get_me(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    let user = UserRepository::find_by_id(&state.db, state.config.default_tenant_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".to_string()))?;

    Ok((StatusCode::OK, Json(user)))
}

pub async fn update_me(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Json(req): Json<UpdateProfileRequest>,
) -> Result<impl IntoResponse, AppError> {
    let user = UserRepository::update_profile(
        &state.db,
        state.config.default_tenant_id,
        auth.user_id,
        req.display_name.as_deref(),
        req.avatar_url.as_deref(),
        req.preferences.as_ref(),
    )
    .await?;

    Ok((StatusCode::OK, Json(user)))
}

pub async fn delete_me(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    UserRepository::soft_delete(&state.db, state.config.default_tenant_id, auth.user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}
