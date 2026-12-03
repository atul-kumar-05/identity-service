use axum::{routing::get, Json, Router};
use identity_sdk::{HasJwtVerifier, JwtVerifier, VerifiedAuth};
use serde_json::json;

#[derive(Clone)]
struct AppState {
    verifier: JwtVerifier,
}

impl HasJwtVerifier for AppState {
    fn jwt_verifier(&self) -> &JwtVerifier {
        &self.verifier
    }
}

async fn protected_products(auth: VerifiedAuth) -> Result<Json<serde_json::Value>, identity_sdk::SdkError> {
    auth.require_scope("products:read")?;
    Ok(Json(json!({
        "sub": auth.0.sub,
        "roles": auth.0.roles,
        "products": ["GlowWise Serum", "GlowWise Cleanser"]
    })))
}

#[allow(dead_code)]
fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/products", get(protected_products))
        .with_state(state)
}
