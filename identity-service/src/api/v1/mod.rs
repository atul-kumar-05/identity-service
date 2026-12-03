pub mod admin;
pub mod auth;
pub mod sessions;
pub mod users;

use axum::{
    routing::{delete, get, post},
    Router,
};

use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/register", post(auth::register))
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/refresh", post(auth::refresh))
        .route("/auth/verify-email", post(auth::verify_email))
        .route("/auth/forgot-password", post(auth::forgot_password))
        .route("/auth/reset-password", post(auth::reset_password))
        .route("/auth/change-password", post(auth::change_password))
        .route(
            "/users/me",
            get(users::get_me)
                .put(users::update_me)
                .delete(users::delete_me),
        )
        .route(
            "/sessions",
            get(sessions::list_sessions).delete(sessions::revoke_all_sessions),
        )
        .route("/sessions/{id}", delete(sessions::revoke_session))
        .route(
            "/admin/clients",
            get(admin::list_clients).post(admin::create_client),
        )
        .route(
            "/admin/clients/{id}",
            axum::routing::put(admin::update_client).delete(admin::delete_client),
        )
        .route(
            "/admin/clients/{id}/rotate-secret",
            post(admin::rotate_client_secret),
        )
        .route("/admin/users", get(admin::list_users))
        .route(
            "/admin/roles",
            get(admin::list_roles).post(admin::create_role),
        )
        .route("/admin/permissions", post(admin::create_permission))
        .route("/admin/keys/rotate", post(admin::rotate_signing_key))
}
