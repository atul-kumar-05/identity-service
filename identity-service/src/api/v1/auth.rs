use axum::{
    extract::State,
    http::{header::USER_AGENT, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::Serialize;

use crate::{
    error::{AppError, OAuthError},
    middleware::auth::AuthenticatedUser,
    modules::{
        authentication::{
            AuthService, ChangePasswordRequest, ForgotPasswordRequest, LoginRequest, LogoutRequest,
            RegisterRequest, ResetPasswordRequest, VerifyEmailRequest,
        },
        oauth::{OAuthService, TokenRequest},
    },
    state::AppState,
};

#[derive(Serialize)]
struct MessageResponse {
    message: String,
}

fn extract_ua(headers: &HeaderMap) -> Option<&str> {
    headers.get(USER_AGENT).and_then(|v| v.to_str().ok())
}

pub async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<impl IntoResponse, AppError> {
    let resp = AuthService::register(&state, req, None, extract_ua(&headers)).await?;
    Ok((StatusCode::CREATED, Json(resp)))
}

pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<impl IntoResponse, AppError> {
    let resp = AuthService::login(&state, req, None, extract_ua(&headers)).await?;
    Ok((StatusCode::OK, Json(resp)))
}

pub async fn logout(
    State(state): State<AppState>,
    Json(req): Json<LogoutRequest>,
) -> Result<impl IntoResponse, AppError> {
    AuthService::logout(&state, req).await?;
    Ok((
        StatusCode::OK,
        Json(MessageResponse {
            message: "Logged out successfully".to_string(),
        }),
    ))
}

pub async fn verify_email(
    State(state): State<AppState>,
    Json(req): Json<VerifyEmailRequest>,
) -> Result<impl IntoResponse, AppError> {
    AuthService::verify_email(&state, &req.token).await?;
    Ok((
        StatusCode::OK,
        Json(MessageResponse {
            message: "Email verified successfully".to_string(),
        }),
    ))
}

pub async fn forgot_password(
    State(state): State<AppState>,
    Json(req): Json<ForgotPasswordRequest>,
) -> Result<impl IntoResponse, AppError> {
    AuthService::forgot_password(&state, req).await?;
    Ok((
        StatusCode::OK,
        Json(MessageResponse {
            message: "If an account exists, a password reset email has been dispatched."
                .to_string(),
        }),
    ))
}

pub async fn reset_password(
    State(state): State<AppState>,
    Json(req): Json<ResetPasswordRequest>,
) -> Result<impl IntoResponse, AppError> {
    AuthService::reset_password(&state, req).await?;
    Ok((
        StatusCode::OK,
        Json(MessageResponse {
            message: "Password reset successfully".to_string(),
        }),
    ))
}

#[derive(serde::Deserialize)]
pub struct RefreshApiRequest {
    pub refresh_token: String,
}

pub async fn refresh(
    State(state): State<AppState>,
    Json(req): Json<RefreshApiRequest>,
) -> Result<impl IntoResponse, OAuthError> {
    let token_req = TokenRequest {
        grant_type: "refresh_token".to_string(),
        code: None,
        redirect_uri: None,
        code_verifier: None,
        refresh_token: Some(req.refresh_token),
        scope: None,
        client_id: None,
        client_secret: None,
    };
    let resp = OAuthService::handle_token_request(&state, token_req, None).await?;
    Ok((StatusCode::OK, Json(resp)))
}

pub async fn change_password(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<impl IntoResponse, AppError> {
    AuthService::change_password(&state, auth.user_id, req).await?;
    Ok((
        StatusCode::OK,
        Json(MessageResponse {
            message: "Password updated successfully".to_string(),
        }),
    ))
}
