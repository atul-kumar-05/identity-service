use axum::{
    extract::{Query, State},
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use url::Url;

use crate::{
    error::{AppError, OAuthError},
    middleware::auth::AuthenticatedUser,
    modules::{
        oauth::{
            AuthorizeQuery, AuthorizeSubmit, IntrospectRequest, OAuthService, RevokeRequest,
            TokenRequest,
        },
        oidc::OidcService,
        tokens::RefreshTokenRepository,
        users::UserRepository,
    },
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/authorize", get(authorize_get).post(authorize_post))
        .route("/token", post(token))
        .route("/revoke", post(revoke))
        .route("/introspect", post(introspect))
        .route("/userinfo", get(userinfo))
}

async fn authorize_get(
    State(state): State<AppState>,
    Query(query): Query<AuthorizeQuery>,
) -> Result<Response, OAuthError> {
    let (client, resolved_scope) = OAuthService::validate_authorize_request(&state, &query).await?;

    if let Some(login_ui_url) = &state.config.login_ui_url {
        let mut target = Url::parse(login_ui_url)
            .map_err(|e| OAuthError::ServerError(format!("invalid LOGIN_UI_URL: {e}")))?;
        {
            let mut pairs = target.query_pairs_mut();
            pairs.append_pair("client_id", &client.client_id);
            pairs.append_pair("redirect_uri", &query.redirect_uri);
            pairs.append_pair("scope", &resolved_scope);
            if let Some(s) = &query.state {
                pairs.append_pair("state", s);
            }
            if let Some(c) = &query.code_challenge {
                pairs.append_pair("code_challenge", c);
            }
            if let Some(m) = &query.code_challenge_method {
                pairs.append_pair("code_challenge_method", m);
            }
            if let Some(n) = &query.nonce {
                pairs.append_pair("nonce", n);
            }
        }
        return Ok(Redirect::to(target.as_str()).into_response());
    }

    // Minimal built-in HTML login & consent form fallback when LOGIN_UI_URL is not configured
    let state_input = query.state.as_deref().unwrap_or("");
    let challenge_input = query.code_challenge.as_deref().unwrap_or("");
    let method_input = query.code_challenge_method.as_deref().unwrap_or("");
    let nonce_input = query.nonce.as_deref().unwrap_or("");

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Sign In - {client_name}</title></head>
<body style="font-family:sans-serif;max-width:420px;margin:4rem auto;padding:1rem;">
  <h2>Sign in to {client_name}</h2>
  <p>Requested scopes: <code>{scope}</code></p>
  <form method="post" action="/oauth2/authorize">
    <input type="hidden" name="client_id" value="{client_id}" />
    <input type="hidden" name="redirect_uri" value="{redirect_uri}" />
    <input type="hidden" name="scope" value="{scope}" />
    <input type="hidden" name="state" value="{state_val}" />
    <input type="hidden" name="code_challenge" value="{challenge_val}" />
    <input type="hidden" name="code_challenge_method" value="{method_val}" />
    <input type="hidden" name="nonce" value="{nonce_val}" />
    <div style="margin-bottom:1rem;"><label>Email<br><input type="email" name="email" required style="width:100%;padding:0.5rem;"></label></div>
    <div style="margin-bottom:1rem;"><label>Password<br><input type="password" name="password" required style="width:100%;padding:0.5rem;"></label></div>
    <button type="submit" style="padding:0.6rem 1.2rem;">Sign In &amp; Authorize</button>
  </form>
</body>
</html>"#,
        client_name = html_escape(&client.name),
        client_id = html_escape(&client.client_id),
        redirect_uri = html_escape(&query.redirect_uri),
        scope = html_escape(&resolved_scope),
        state_val = html_escape(state_input),
        challenge_val = html_escape(challenge_input),
        method_val = html_escape(method_input),
        nonce_val = html_escape(nonce_input),
    );

    Ok(Html(html).into_response())
}

async fn authorize_post(
    State(state): State<AppState>,
    Form(form): Form<AuthorizeSubmit>,
) -> Result<Response, OAuthError> {
    let code = OAuthService::issue_authorization_code(&state, &form).await?;

    let mut redirect = Url::parse(&form.redirect_uri)
        .map_err(|e| OAuthError::InvalidRequest(format!("invalid redirect_uri: {e}")))?;
    {
        let mut pairs = redirect.query_pairs_mut();
        pairs.append_pair("code", &code);
        if let Some(s) = &form.state {
            if !s.is_empty() {
                pairs.append_pair("state", s);
            }
        }
    }

    Ok(Redirect::to(redirect.as_str()).into_response())
}

async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(req): Form<TokenRequest>,
) -> Result<impl IntoResponse, OAuthError> {
    let basic_auth = parse_basic_auth(&headers);
    let resp = OAuthService::handle_token_request(&state, req, basic_auth).await?;
    Ok((StatusCode::OK, Json(resp)))
}

async fn revoke(
    State(state): State<AppState>,
    Form(req): Form<RevokeRequest>,
) -> Result<impl IntoResponse, OAuthError> {
    RefreshTokenRepository::revoke_by_raw_token(&state.db, &req.token)
        .await
        .map_err(|e| OAuthError::ServerError(e.to_string()))?;
    Ok(StatusCode::OK)
}

async fn introspect(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(req): Form<IntrospectRequest>,
) -> Result<impl IntoResponse, OAuthError> {
    let basic_auth = parse_basic_auth(&headers);
    let resp = OAuthService::introspect(&state, req, basic_auth).await?;
    Ok((StatusCode::OK, Json(resp)))
}

async fn userinfo(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    if !auth.claims.scope.split_whitespace().any(|s| s == "openid") {
        return Err(AppError::Forbidden(
            "openid scope is required for userinfo".to_string(),
        ));
    }

    let user = UserRepository::find_by_id(&state.db, state.config.default_tenant_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".to_string()))?;

    let info = OidcService::build_userinfo(&user, &auth.claims);
    Ok((StatusCode::OK, Json(info)))
}

fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let b64 = raw.strip_prefix("Basic ")?;
    let decoded = STANDARD.decode(b64).ok()?;
    let creds = String::from_utf8(decoded).ok()?;
    let (id, secret) = creds.split_once(':')?;
    Some((id.to_string(), secret.to_string()))
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct UnusedPlaceholder;
