use std::{net::SocketAddr, path::PathBuf};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    MissingVar(&'static str),
    #[error("invalid environment variable {name}: {reason}")]
    InvalidVar { name: &'static str, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogFormat {
    Pretty,
    Json,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub server_addr: SocketAddr,
    pub log_format: LogFormat,
    pub database_url: String,
    pub database_max_connections: u32,
    pub issuer_url: String,
    pub default_tenant_id: Uuid,
    pub access_token_ttl_seconds: i64,
    pub id_token_ttl_seconds: i64,
    pub refresh_token_ttl_seconds: i64,
    pub auth_code_ttl_seconds: i64,
    pub max_failed_login_attempts: i32,
    pub lockout_duration_seconds: i64,
    pub key_encryption_key: [u8; 32],
    pub key_store_dir: PathBuf,
    pub login_ui_url: Option<String>,
    pub cors_allowed_origins: Vec<String>,
    pub cookie_secure: bool,
    pub cookie_domain: Option<String>,
}

impl AppConfig {
    /// Load configuration from environment variables (loading `.env` if present).
    pub fn from_env() -> Result<Self, ConfigError> {
        let _ = dotenvy::dotenv();

        let host = std::env::var("SERVER_HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
        let port: u16 = std::env::var("SERVER_PORT")
            .unwrap_or_else(|_| "8080".to_string())
            .parse()
            .map_err(|e| ConfigError::InvalidVar {
                name: "SERVER_PORT",
                reason: format!("{e}"),
            })?;

        let server_addr: SocketAddr =
            format!("{host}:{port}")
                .parse()
                .map_err(|e| ConfigError::InvalidVar {
                    name: "SERVER_HOST/SERVER_PORT",
                    reason: format!("{e}"),
                })?;

        let log_format = match std::env::var("LOG_FORMAT")
            .unwrap_or_else(|_| "pretty".to_string())
            .to_lowercase()
            .as_str()
        {
            "json" => LogFormat::Json,
            _ => LogFormat::Pretty,
        };

        let database_url =
            std::env::var("DATABASE_URL").map_err(|_| ConfigError::MissingVar("DATABASE_URL"))?;

        let database_max_connections: u32 = std::env::var("DATABASE_MAX_CONNECTIONS")
            .unwrap_or_else(|_| "20".to_string())
            .parse()
            .map_err(|e| ConfigError::InvalidVar {
                name: "DATABASE_MAX_CONNECTIONS",
                reason: format!("{e}"),
            })?;

        let raw_issuer =
            std::env::var("ISSUER_URL").map_err(|_| ConfigError::MissingVar("ISSUER_URL"))?;
        let parsed_issuer = Url::parse(&raw_issuer).map_err(|e| ConfigError::InvalidVar {
            name: "ISSUER_URL",
            reason: format!("must be a valid URL: {e}"),
        })?;
        let issuer_url = parsed_issuer.as_str().trim_end_matches('/').to_string();

        let default_tenant_id = match std::env::var("DEFAULT_TENANT_ID") {
            Ok(val) => Uuid::parse_str(val.trim()).map_err(|e| ConfigError::InvalidVar {
                name: "DEFAULT_TENANT_ID",
                reason: format!("{e}"),
            })?,
            Err(_) => Uuid::parse_str("00000000-0000-0000-0000-000000000001").map_err(|e| {
                ConfigError::InvalidVar {
                    name: "DEFAULT_TENANT_ID",
                    reason: format!("{e}"),
                }
            })?,
        };

        let access_token_ttl_seconds = parse_i64_env("ACCESS_TOKEN_TTL_SECONDS", 900)?;
        let id_token_ttl_seconds = parse_i64_env("ID_TOKEN_TTL_SECONDS", 900)?;
        let refresh_token_ttl_seconds = parse_i64_env("REFRESH_TOKEN_TTL_SECONDS", 2_592_000)?;
        let auth_code_ttl_seconds = parse_i64_env("AUTH_CODE_TTL_SECONDS", 300)?;
        let max_failed_login_attempts = parse_i64_env("MAX_FAILED_LOGIN_ATTEMPTS", 5)? as i32;
        let lockout_duration_seconds = parse_i64_env("LOCKOUT_DURATION_SECONDS", 900)?;

        let kek_hex = std::env::var("KEY_ENCRYPTION_KEY")
            .map_err(|_| ConfigError::MissingVar("KEY_ENCRYPTION_KEY"))?;
        let kek_bytes = hex::decode(kek_hex.trim()).map_err(|e| ConfigError::InvalidVar {
            name: "KEY_ENCRYPTION_KEY",
            reason: format!("must be valid hex: {e}"),
        })?;
        let key_encryption_key: [u8; 32] =
            kek_bytes.try_into().map_err(|_| ConfigError::InvalidVar {
                name: "KEY_ENCRYPTION_KEY",
                reason: "must be exactly 32 bytes (64 hex characters)".to_string(),
            })?;

        let key_store_dir = PathBuf::from(
            std::env::var("KEY_STORE_DIR").unwrap_or_else(|_| "./data/keys".to_string()),
        );

        let login_ui_url = std::env::var("LOGIN_UI_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let cors_allowed_origins = std::env::var("CORS_ALLOWED_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        // HTTPS-only cookies by default; set COOKIE_SECURE=false only for plain-HTTP local dev.
        let cookie_secure = std::env::var("COOKIE_SECURE")
            .map(|v| !matches!(v.trim().to_lowercase().as_str(), "false" | "0" | "no"))
            .unwrap_or(true);

        let cookie_domain = std::env::var("COOKIE_DOMAIN")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        Ok(Self {
            server_addr,
            log_format,
            database_url,
            database_max_connections,
            issuer_url,
            default_tenant_id,
            access_token_ttl_seconds,
            id_token_ttl_seconds,
            refresh_token_ttl_seconds,
            auth_code_ttl_seconds,
            max_failed_login_attempts,
            lockout_duration_seconds,
            key_encryption_key,
            key_store_dir,
            login_ui_url,
            cors_allowed_origins,
            cookie_secure,
            cookie_domain,
        })
    }
}

fn parse_i64_env(name: &'static str, default: i64) -> Result<i64, ConfigError> {
    match std::env::var(name) {
        Ok(val) => {
            let parsed: i64 = val.parse().map_err(|e| ConfigError::InvalidVar {
                name,
                reason: format!("{e}"),
            })?;
            if parsed <= 0 {
                return Err(ConfigError::InvalidVar {
                    name,
                    reason: "must be greater than 0".to_string(),
                });
            }
            Ok(parsed)
        }
        Err(_) => Ok(default),
    }
}
