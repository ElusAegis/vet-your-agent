//! Prover presets for automated benchmarking.

use ai_passport::{
    AgentProver, DirectProver, ProxyConfig, ProxyProver, TlsPerMessageProver, TlsSingleShotProver,
};
use dotenvy::var;

use super::notary::NotaryPreset;
use super::select;

/// Prover preset - a named function that builds an AgentProver.
pub struct ProverPreset {
    /// Human-readable name for the preset.
    pub name: &'static str,
    /// Whether this prover requires a notary.
    pub requires_notary: bool,
    /// Function to build the prover (takes notary preset).
    build_fn: fn(&NotaryPreset) -> AgentProver,
}

impl ProverPreset {
    /// Build an AgentProver from this preset.
    pub fn build(&self, notary: &NotaryPreset) -> AgentProver {
        (self.build_fn)(notary)
    }
}

/// Direct prover preset (no TLS notary, passthrough).
const PROVER_DIRECT: ProverPreset = ProverPreset {
    name: "direct",
    requires_notary: false,
    build_fn: |_| AgentProver::Direct(DirectProver::new()),
};

/// Proxy config from `<prefix>_HOST` / `<prefix>_PORT` (default localhost:8443).
fn proxy_from_env(prefix: &str) -> ProxyConfig {
    ProxyConfig {
        host: var(format!("{prefix}_HOST"))
            .ok()
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "localhost".to_string()),
        port: var(format!("{prefix}_PORT"))
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(8443),
    }
}

/// Attestation proxy preset (`PROXY_HOST`/`PROXY_PORT`, default localhost:8443).
const PROVER_PROXY: ProverPreset = ProverPreset {
    name: "proxy",
    requires_notary: false,
    build_fn: |_| AgentProver::Proxy(ProxyProver::new(proxy_from_env("PROXY"))),
};

/// Attestation proxy in a TEE (`PROXY_TEE_HOST`/`PROXY_TEE_PORT`, default localhost:8443).
const PROVER_PROXY_TEE: ProverPreset = ProverPreset {
    name: "proxy_tee",
    requires_notary: false,
    build_fn: |_| AgentProver::Proxy(ProxyProver::new(proxy_from_env("PROXY_TEE"))),
};

/// TLS Single-Shot prover preset (single TLS session, proof at end).
const PROVER_TLS_SINGLE: ProverPreset = ProverPreset {
    name: "tls_single_shot",
    requires_notary: true,
    build_fn: |notary| {
        let config = notary.to_notary_config();
        AgentProver::TlsSingleShot(TlsSingleShotProver::new(config))
    },
};

/// TLS Per-Message prover preset (fresh TLS per message).
const PROVER_TLS_PER_MESSAGE: ProverPreset = ProverPreset {
    name: "tls_per_message",
    requires_notary: true,
    build_fn: |notary| {
        let config = notary.to_notary_config();
        AgentProver::TlsPerMessage(TlsPerMessageProver::new(config))
    },
};

/// All prover presets.
const PROVER_PRESETS: &[ProverPreset] = &[
    PROVER_DIRECT,
    PROVER_PROXY,
    PROVER_PROXY_TEE,
    PROVER_TLS_SINGLE,
    PROVER_TLS_PER_MESSAGE,
];

/// The presets named in `PROVER_PRESETS` (comma-separated; maybe none is
/// valid), or all if it is not set.
pub fn load_prover_presets() -> Vec<&'static ProverPreset> {
    match var("PROVER_PRESETS") {
        Ok(names) => select("PROVER_PRESETS", &names, PROVER_PRESETS, |p| p.name),
        Err(_) => PROVER_PRESETS.iter().collect(),
    }
}
