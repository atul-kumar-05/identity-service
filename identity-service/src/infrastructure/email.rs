use std::future::Future;
use std::pin::Pin;

use crate::error::AppError;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pluggable transactional email delivery interface.
pub trait EmailSender: Send + Sync {
    fn send_verification_email<'a>(
        &'a self,
        to_email: &'a str,
        verification_token: &'a str,
    ) -> BoxFuture<'a, Result<(), AppError>>;

    fn send_password_reset_email<'a>(
        &'a self,
        to_email: &'a str,
        reset_token: &'a str,
    ) -> BoxFuture<'a, Result<(), AppError>>;
}

/// Development email sender that logs delivery events without leaking secrets in production.
pub struct LogEmailSender;

impl EmailSender for LogEmailSender {
    fn send_verification_email<'a>(
        &'a self,
        to_email: &'a str,
        _verification_token: &'a str,
    ) -> BoxFuture<'a, Result<(), AppError>> {
        Box::pin(async move {
            tracing::info!(recipient = %to_email, "Dispatched email verification message (dev log)");
            Ok(())
        })
    }

    fn send_password_reset_email<'a>(
        &'a self,
        to_email: &'a str,
        _reset_token: &'a str,
    ) -> BoxFuture<'a, Result<(), AppError>> {
        Box::pin(async move {
            tracing::info!(recipient = %to_email, "Dispatched password reset message (dev log)");
            Ok(())
        })
    }
}
