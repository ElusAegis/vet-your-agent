//! Server configuration.

use crate::guard::GuardPolicy;
use anyhow::Context;
use std::env;
use std::net::{Ipv4Addr, SocketAddr};

/// Server configuration loaded from environment variables.
#[derive(Clone)]
pub struct Config {
    pub bind_addr: SocketAddr,
    pub api_key: Option<String>,
    pub cert_path: String,
    pub key_path: String,
    pub guard_policy: GuardPolicy,
    /// Answer the completion routes with chunked bodies.
    pub chunked: bool,
    /// Start each `/v1/messages` reply with an empty `thinking` block.
    pub thinking: bool,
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
    /// - `MODEL_SERVER_GUARD_POLICY`: see [`GuardPolicy`]
    /// - `MODEL_SERVER_CHUNKED`: `1` answers completions with chunked bodies
    /// - `MODEL_SERVER_THINKING`: `1` starts Messages replies with a thinking block
    pub fn from_env() -> anyhow::Result<Self> {
        dotenvy::dotenv().ok();

        let port: u16 = env::var("MODEL_API_PORT")
            .unwrap_or_else(|_| "3000".into())
            .parse()
            .context("MODEL_API_PORT is not a port number")?;
        let bind_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
        let api_key = env::var("MODEL_API_KEY").ok().filter(|s| !s.is_empty());
        let cert_path =
            env::var("MODEL_SERVER_TLS_CERT").context("MODEL_SERVER_TLS_CERT must be set")?;
        let key_path =
            env::var("MODEL_SERVER_TLS_KEY").context("MODEL_SERVER_TLS_KEY must be set")?;

        let guard_policy =
            GuardPolicy::parse(&env::var("MODEL_SERVER_GUARD_POLICY").unwrap_or_default())?;

        let chunked = env::var("MODEL_SERVER_CHUNKED").is_ok_and(|v| v == "1");

        Ok(Self {
            chunked,
            thinking: env::var("MODEL_SERVER_THINKING").is_ok_and(|v| v == "1"),
            guard_policy,
            bind_addr,
            api_key,
            cert_path,
            key_path,
        })
    }
}
