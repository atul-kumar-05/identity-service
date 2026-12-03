use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    error::AppError,
    middleware::auth::AuthenticatedUser,
    modules::{
        authorization::{
            require_permission, AuthorizationRepository, CreatePermissionRequest, CreateRoleRequest,
        },
        clients::{CreateClientRequest, OAuthClientRepository},
        tokens::KeyManager,
        users::User,
    },
    state::AppState,
};

#[derive(Serialize)]
pub struct RotateSecretResponse {
    pub client_secret: String,
}

#[derive(Serialize)]
pub struct RotateKeyResponse {
    pub kid: String,
    pub algorithm: String,
}

pub async fn create_client(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Json(req): Json<CreateClientRequest>,
) -> Result<impl IntoResponse, AppError> {
    require_permission(&auth, "client:manage")?;
    let tenant_id = req.tenant_id.unwrap_or(state.config.default_tenant_id);
    let resp = OAuthClientRepository::create(&state.db, tenant_id, req).await?;
    Ok((StatusCode::CREATED, Json(resp)))
}

pub async fn list_clients(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    require_permission(&auth, "client:manage")?;
    let clients =
        OAuthClientRepository::list_for_tenant(&state.db, state.config.default_tenant_id).await?;
    Ok((StatusCode::OK, Json(clients)))
}

#[derive(serde::Deserialize)]
pub struct UpdateClientRequest {
    pub name: Option<String>,
    pub is_active: Option<bool>,
}

pub async fn update_client(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateClientRequest>,
) -> Result<impl IntoResponse, AppError> {
    require_permission(&auth, "client:manage")?;
    let client = OAuthClientRepository::update_status_and_name(
        &state.db,
        state.config.default_tenant_id,
        id,
        req.name.as_deref(),
        req.is_active,
    )
    .await?;
    Ok((StatusCode::OK, Json(client)))
}

pub async fn delete_client(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    require_permission(&auth, "client:manage")?;
    OAuthClientRepository::delete_for_tenant(&state.db, state.config.default_tenant_id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn rotate_client_secret(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    require_permission(&auth, "client:manage")?;
    let client_secret =
        OAuthClientRepository::rotate_secret(&state.db, state.config.default_tenant_id, id).await?;
    Ok((StatusCode::OK, Json(RotateSecretResponse { client_secret })))
}

pub async fn list_users(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    require_permission(&auth, "user:read")?;
    let users = sqlx::query_as::<_, User>(
        r#"
        SELECT id, tenant_id, email::text AS email, email_verified, display_name, avatar_url,
               status, preferences, last_login_at, created_at, updated_at
        FROM users
        WHERE tenant_id = $1 AND status != 'deleted'
        ORDER BY created_at DESC
        LIMIT 100
        "#,
    )
    .bind(state.config.default_tenant_id)
    .fetch_all(&state.db)
    .await?;

    Ok((StatusCode::OK, Json(users)))
}

pub async fn list_roles(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    require_permission(&auth, "role:manage")?;
    let roles =
        AuthorizationRepository::list_roles(&state.db, state.config.default_tenant_id).await?;
    Ok((StatusCode::OK, Json(roles)))
}

pub async fn create_role(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Json(req): Json<CreateRoleRequest>,
) -> Result<impl IntoResponse, AppError> {
    require_permission(&auth, "role:manage")?;
    let role = AuthorizationRepository::create_role(&state.db, state.config.default_tenant_id, req)
        .await?;
    Ok((StatusCode::CREATED, Json(role)))
}

pub async fn create_permission(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Json(req): Json<CreatePermissionRequest>,
) -> Result<impl IntoResponse, AppError> {
    require_permission(&auth, "role:manage")?;
    let perm =
        AuthorizationRepository::create_permission(&state.db, state.config.default_tenant_id, req)
            .await?;
    Ok((StatusCode::CREATED, Json(perm)))
}

pub async fn rotate_signing_key(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    require_permission(&auth, "key:manage")?;
    let meta = KeyManager::rotate_key(&state.db, &state.key_store).await?;
    Ok((
        StatusCode::OK,
        Json(RotateKeyResponse {
            kid: meta.kid,
            algorithm: meta.algorithm,
        }),
    ))
}
