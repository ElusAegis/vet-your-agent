//! Server configuration.

use crate::guard::GuardPolicy;
use anyhow::Context;
use std::env;
use std::net::SocketAddr;
use std::ops::Add;
use std::time::Duration;

/// Server configuration loaded from environment variables.
#[derive(Clone)]
pub struct Config {
    pub bind_addr: SocketAddr,
    pub api_key: Option<String>,
    pub cert_path: String,
    pub key_path: String,
    pub guard_policy: GuardPolicy,
    /// Time the server waits before answering a chat request, standing in for
    /// a real API's response time (time to first token plus generation).
    pub response_delay: Duration,
}

impl Config {
    /// Load configuration from environment variables.
    ///
    /// Required:
    /// - `MODEL_SERVER_TLS_CERT`: Path to TLS certificate
    /// - `MODEL_SERVER_TLS_KEY`: Path to TLS private key
    ///
    /// Optional:
    /// - `MODEL_API_PORT`: Port to bind to (default: 3000)
    /// - `MODEL_API_KEY`: API key for authentication (if set, enables auth)
    /// - `MODEL_SERVER_RESPONSE_DELAY_MS`: wait this long before answering
    ///   `/v1/messages` and `/v1/chat/completions` (default 0), to model a real
    ///   API's response time in measurements
    pub fn from_env() -> anyhow::Result<Self> {
        dotenvy::dotenv().ok();

        let bind_addr: SocketAddr = "0.0.0.0:"
            .to_string()
            .add(
                env::var("MODEL_API_PORT")
                    .unwrap_or_else(|_| "3000".into())
                    .as_str(),
            )
            .parse()?;
        let api_key = env::var("MODEL_API_KEY").ok().filter(|s| !s.is_empty());
        let cert_path =
            env::var("MODEL_SERVER_TLS_CERT").context("MODEL_SERVER_TLS_CERT must be set")?;
        let key_path =
            env::var("MODEL_SERVER_TLS_KEY").context("MODEL_SERVER_TLS_KEY must be set")?;

        let guard_policy =
            GuardPolicy::parse(&env::var("MODEL_SERVER_GUARD_POLICY").unwrap_or_default())?;

        let response_delay = match env::var("MODEL_SERVER_RESPONSE_DELAY_MS") {
            Ok(v) if !v.trim().is_empty() => Duration::from_millis(
                v.trim()
                    .parse()
                    .context("MODEL_SERVER_RESPONSE_DELAY_MS must be a whole number of milliseconds")?,
            ),
            _ => Duration::ZERO,
        };

        Ok(Self {
            guard_policy,
            response_delay,
            bind_addr,
            api_key,
            cert_path,
            key_path,
        })
    }
}
