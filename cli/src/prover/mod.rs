//! Prover implementations for different proving strategies.
//!
//! Each prover type holds its own configuration and implements the [`Prover`] trait.
//! The shared interaction logic lives in [`crate::providers::interaction`] and is used by TLS provers.

pub(crate) mod capacity;
mod direct;
mod proxy;
mod tls_per_message;
mod tls_single_shot;

pub use direct::{ask_about_model, DirectProver};
pub use proxy::{
    AttestedResponse, ProxyConfig, ProxyProver, DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT,
};
pub use tls_per_message::TlsPerMessageProver;
pub use tls_single_shot::TlsSingleShotProver;

use crate::cli::ProveArgs;
use crate::config::ProveConfig;
use crate::NotaryConfig;
use anyhow::Result;
use async_trait::async_trait;
use std::path::PathBuf;
use std::str::FromStr;
use strum::IntoStaticStr;

/// Trait for all prover implementations.
///
/// Each prover holds its own configuration and implements `run` to execute
/// the proving session with a given model configuration.
#[async_trait]
pub trait Prover: Send + Sync {
    /// Run the proving session.
    ///
    /// The prover uses its internal configuration (notary settings, size limits, etc.)
    /// combined with the provided model configuration (API endpoint, credentials, model ID).
    ///
    /// Returns the paths of the proofs/attestations written (empty for `direct`).
    async fn run(&self, config: &ProveConfig) -> Result<Vec<PathBuf>>;
}

/// Prover kind - used for CLI selection and configuration loading
#[derive(Debug, Clone)]
pub enum ProverKind {
    /// Direct passthrough, no proving
    Direct,
    /// Proxy-based attestation
    Proxy,
    /// Single TLS session, proof at end
    TlsSingleShot,
    /// Fresh TLS per message, proof per message
    TlsPerMessage,
}

impl FromStr for ProverKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "direct" | "passthrough" | "none" => Ok(Self::Direct),
            "proxy" => Ok(Self::Proxy),
            // "single" and "multi" are the values of the old --session-mode.
            "tls-single" | "tls-single-shot" | "single" => Ok(Self::TlsSingleShot),
            "tls-per-message" | "tls-multi" | "multi" => Ok(Self::TlsPerMessage),
            other => Err(format!(
                "invalid PROVER '{other}'; expected one of: direct, proxy, tls-single, tls-per-message (aliases: single, multi)"
            )),
        }
    }
}

/// Enum holding a concrete prover instance.
///
/// This allows runtime selection of prover type while keeping static dispatch
/// within each variant.
#[derive(Debug, Clone, IntoStaticStr, serde::Serialize, serde::Deserialize)]
#[strum(serialize_all = "snake_case")]
pub enum AgentProver {
    Direct(DirectProver),
    Proxy(ProxyProver),
    TlsSingleShot(TlsSingleShotProver),
    TlsPerMessage(TlsPerMessageProver),
}

#[async_trait]
impl Prover for AgentProver {
    async fn run(&self, config: &ProveConfig) -> Result<Vec<PathBuf>> {
        match self {
            Self::Direct(p) => p.run(config).await,
            Self::Proxy(p) => p.run(config).await,
            Self::TlsSingleShot(p) => p.run(config).await,
            Self::TlsPerMessage(p) => p.run(config).await,
        }
    }
}

impl AgentProver {
    /// The prover of `kind`, which uses `proxy` or `notary` if it needs one.
    pub fn new(kind: ProverKind, proxy: ProxyConfig, notary: NotaryConfig) -> Self {
        match kind {
            ProverKind::Direct => Self::Direct(DirectProver::new()),
            ProverKind::Proxy => Self::Proxy(ProxyProver::new(proxy)),
            ProverKind::TlsSingleShot => Self::TlsSingleShot(TlsSingleShotProver::new(notary)),
            ProverKind::TlsPerMessage => Self::TlsPerMessage(TlsPerMessageProver::new(notary)),
        }
    }
}

impl TryFrom<ProveArgs> for AgentProver {
    type Error = anyhow::Error;

    fn try_from(args: ProveArgs) -> Result<Self, Self::Error> {
        let notary = args.notary.try_into()?;
        Ok(Self::new(args.prover, args.proxy.into(), notary))
    }
}
