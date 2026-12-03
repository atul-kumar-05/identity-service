use axum::{
    extract::State,
    http::{
        header::{COOKIE, SET_COOKIE, USER_AGENT},
        HeaderMap, HeaderValue, StatusCode,
    },
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};

use crate::{
    config::AppConfig,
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

pub const REFRESH_COOKIE_NAME: &str = "id_refresh";

#[derive(Serialize)]
struct MessageResponse {
    message: String,
}

#[derive(Deserialize, Default)]
pub struct OptionalRefreshRequest {
    pub refresh_token: Option<String>,
}

fn extract_ua(headers: &HeaderMap) -> Option<&str> {
    headers.get(USER_AGENT).and_then(|v| v.to_str().ok())
}

pub fn build_refresh_cookie(token: &str, max_age_seconds: i64, config: &AppConfig) -> String {
    let mut parts = vec![
        format!("{REFRESH_COOKIE_NAME}={token}"),
        "HttpOnly".to_string(),
        "SameSite=Lax".to_string(),
        "Path=/api/v1/auth".to_string(),
        format!("Max-Age={max_age_seconds}"),
    ];
    if config.cookie_secure {
        parts.push("Secure".to_string());
    }
    if let Some(domain) = &config.cookie_domain {
        parts.push(format!("Domain={domain}"));
    }
    parts.join("; ")
}

pub fn clear_refresh_cookie(config: &AppConfig) -> String {
    build_refresh_cookie("", 0, config)
}

pub fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        if let Some((k, v)) = pair.trim().split_once('=') {
            if k.trim() == name {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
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
    let cookie = build_refresh_cookie(
        &resp.refresh_token,
        state.config.refresh_token_ttl_seconds,
        &state.config,
    );
    let mut out_headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        out_headers.insert(SET_COOKIE, val);
    }
    Ok((StatusCode::OK, out_headers, Json(resp)))
}

pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Option<Json<OptionalRefreshRequest>>,
) -> Result<impl IntoResponse, AppError> {
    let token = req
        .and_then(|Json(r)| r.refresh_token)
        .or_else(|| extract_cookie_value(&headers, REFRESH_COOKIE_NAME));

    if let Some(refresh_token) = token {
        AuthService::logout(&state, LogoutRequest { refresh_token }).await?;
    }

    let cookie = clear_refresh_cookie(&state.config);
    let mut out_headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        out_headers.insert(SET_COOKIE, val);
    }

    Ok((
        StatusCode::OK,
        out_headers,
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

pub async fn refresh(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Option<Json<OptionalRefreshRequest>>,
) -> Result<impl IntoResponse, OAuthError> {
    let refresh_token = req
        .and_then(|Json(r)| r.refresh_token)
        .or_else(|| extract_cookie_value(&headers, REFRESH_COOKIE_NAME))
        .ok_or_else(|| OAuthError::InvalidRequest("missing refresh_token".to_string()))?;

    let token_req = TokenRequest {
        grant_type: "refresh_token".to_string(),
        code: None,
        redirect_uri: None,
        code_verifier: None,
        refresh_token: Some(refresh_token),
        scope: None,
        client_id: None,
        client_secret: None,
    };
    let resp = OAuthService::handle_token_request(&state, token_req, None).await?;

    let mut out_headers = HeaderMap::new();
    if let Some(new_rt) = &resp.refresh_token {
        let cookie = build_refresh_cookie(
            new_rt,
            state.config.refresh_token_ttl_seconds,
            &state.config,
        );
        if let Ok(val) = HeaderValue::from_str(&cookie) {
            out_headers.insert(SET_COOKIE, val);
        }
    }

    Ok((StatusCode::OK, out_headers, Json(resp)))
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
