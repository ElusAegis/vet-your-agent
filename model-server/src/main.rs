//! Demo model server with OpenAI-compatible API.
//!
//! This server provides a mock implementation of the OpenAI chat completions API
//! for testing purposes. It can generate responses that respect word count
//! requests in prompts and max_tokens limits.
//!
//! # Configuration
//!
//! Environment variables:
//! - `MODEL_API_PORT` (optional, default: 3000): Port to bind to
//! - `MODEL_API_KEY` (optional): API key for authentication
//! - `MODEL_SERVER_TLS_CERT` (required): Path to TLS certificate
//! - `MODEL_SERVER_TLS_KEY` (required): Path to TLS private key
//! - `MODEL_SERVER_GUARD_POLICY` (optional): how `/v1/messages` answers a
//!   request with a `GUARD-CONTEXT` line: `first-candidate` (default),
//!   `no-action`, `candidate:<id>` or `arbiter` (see the `guard` module)
//! - `MODEL_SERVER_CHUNKED` (optional): `1` answers completions with
//!   `transfer-encoding: chunked`, at least 3 chunks per body
//! - `MODEL_SERVER_THINKING` (optional): `1` starts each `/v1/messages` reply
//!   with an empty `thinking` block, as models that think by default do
//!
//! Routes: `GET /v1/models`, `POST /v1/chat/completions` (OpenAI shape) and
//! `POST /v1/messages` (Anthropic Messages shape; accepts `x-api-key`), and
//! `POST /v1/messages/count_tokens` for the hold request of a committed
//! session. As api.anthropic.com, the server closes a connection that says
//! nothing for 15 s after the TLS handshake, but not one that has had a reply.

mod chunked;
mod config;
mod guard;
mod handlers;
mod middleware;
mod native;
mod response;
mod tls;
mod types;

use anyhow::Result;
use axum::http::Method;
use axum::middleware::{from_fn_with_state, map_response};
use axum::routing::{get, post};
use axum::Router;
use axum_server::tls_rustls::RustlsAcceptor;
use std::sync::Arc;
use std::time::Duration;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;
use tracing::info;
use tracing_subscriber::{fmt, EnvFilter};

use chunked::send_chunked;
use config::Config;
use handlers::{chat_completions, count_tokens, list_models, messages, AppState};
use middleware::require_api_key;
use tls::{rustls_config_from_paths, CloseSilent};
use types::demo_models;

/// Of a new connection.
const MAX_SILENCE: Duration = Duration::from_secs(15);

#[tokio::main]
async fn main() -> Result<()> {
    // Default to debug for model_server, info for dependencies
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("debug,hyper=info,rustls=info,tower_http=info"));
    fmt().with_env_filter(env_filter).with_target(false).init();

    let config = Arc::new(Config::from_env()?);

    info!(
        addr = %config.bind_addr,
        api_key = config.api_key.is_some(),
        guard_policy = ?config.guard_policy,
        chunked = config.chunked,
        "starting model server"
    );

    let state = AppState {
        models: Arc::new(demo_models()),
        guard_policy: config.guard_policy.clone(),
        thinking: config.thinking,
    };

    // CORS for local dev (allows any origin; tighten later if needed)
    let cors = CorsLayer::new()
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers(Any)
        .allow_origin(Any);

    let public = Router::new()
        .route("/v1/models", get(list_models))
        .with_state(state.clone());

    let mut completions = Router::new()
        .route("/v1/chat/completions", post(chat_completions))
        .route("/v1/messages", post(messages))
        .with_state(state.clone());
    if config.chunked {
        completions = completions.layer(map_response(send_chunked));
    }
    // These routes are protected by API key
    let protected = completions
        .route("/v1/messages/count_tokens", post(count_tokens))
        .route_layer(from_fn_with_state(config.clone(), require_api_key));

    let app = public
        .merge(protected)
        .layer(TraceLayer::new_for_http())
        .layer(cors);

    let tls = rustls_config_from_paths(&config.cert_path, &config.key_path).await?;

    info!("listening on https://{}", config.bind_addr);
    axum_server::bind(config.bind_addr)
        .acceptor(CloseSilent(RustlsAcceptor::new(tls), MAX_SILENCE))
        .serve(app.into_make_service())
        .await?;

    Ok(())
}
