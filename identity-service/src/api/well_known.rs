use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};

use crate::{
    error::AppError,
    modules::{oidc::OidcService, tokens::KeyManager},
    state::AppState,
};

pub async fn jwks(State(state): State<AppState>) -> Result<impl IntoResponse, AppError> {
    let doc = KeyManager::get_jwks(&state.db).await?;
    Ok((StatusCode::OK, Json(doc)))
}

pub async fn openid_configuration(State(state): State<AppState>) -> impl IntoResponse {
    let doc = OidcService::discovery_document(&state.config.issuer_url);
    (StatusCode::OK, Json(doc))
}
