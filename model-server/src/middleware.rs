//! Authentication middleware.

use crate::config::Config;
use axum::extract::Request;
use axum::extract::State;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// Middleware to require API key authentication.
///
/// If `config.api_key` is set, requires an `Authorization: Bearer <key>` or
/// `x-api-key: <key>` header.
/// Uses constant-time comparison to prevent timing attacks.
pub async fn require_api_key(
    State(cfg): State<Arc<Config>>,
    req: Request,
    next: Next,
) -> Result<Response, (StatusCode, &'static str)> {
    if let Some(expected) = &cfg.api_key {
        let header = |name| req.headers().get(name).and_then(|h| h.to_str().ok());

        // "Authorization: Bearer <token>" (OpenAI style) or "x-api-key: <token>" (Anthropic)
        let provided = header(axum::http::header::AUTHORIZATION.as_str())
            .and_then(|auth| auth.strip_prefix("Bearer "))
            .or_else(|| header("x-api-key"));
        let Some(provided) = provided else {
            return Err((StatusCode::UNAUTHORIZED, "missing or invalid API key"));
        };

        // Constant-time comparison to avoid timing side-channels
        let ok: bool = provided.as_bytes().ct_eq(expected.as_bytes()).into();

        if !ok {
            return Err((StatusCode::UNAUTHORIZED, "missing or invalid API key"));
        }
    }
    Ok(next.run(req).await)
}
