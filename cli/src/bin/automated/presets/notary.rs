//! Notary presets for automated benchmarking.

use ai_passport::{NetworkSetting, NotaryConfig, NotaryMode};
use dotenvy::var;

const KIB: usize = 1024;

/// Notary preset configuration.
#[derive(Debug, Clone)]
pub struct NotaryPreset {
    /// Human-readable name for the preset.
    pub name: &'static str,
    /// Default notary server domain.
    pub domain: &'static str,
    /// Environment variable overriding `domain` (deployment-specific hosts).
    pub domain_env: Option<&'static str>,
    /// Notary server port.
    pub port: u16,
    /// Connection mode.
    pub mode: NotaryMode,
    /// Maximum bytes that can be sent.
    pub max_sent_bytes: usize,
    /// Maximum bytes that can be received.
    pub max_recv_bytes: usize,
    /// Network optimization strategy.
    pub network_optimization: NetworkSetting,
}

impl NotaryPreset {
    /// The notary domain: `domain_env` if set, else the default.
    pub fn resolved_domain(&self) -> String {
        self.domain_env
            .and_then(|e| var(e).ok())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| self.domain.to_string())
    }

    /// Build a NotaryConfig from this preset.
    pub fn to_notary_config(&self) -> NotaryConfig {
        NotaryConfig::builder()
            .domain(self.resolved_domain())
            .port(self.port)
            .mode(self.mode)
            .max_total_sent(self.max_sent_bytes)
            .max_total_recv(self.max_recv_bytes)
            .max_decrypted_online(self.max_recv_bytes)
            .defer_decryption(false)
            .network_optimization(self.network_optimization)
            .build()
            .expect("Failed to build NotaryConfig from preset")
    }
}

/// Parse a network setting from string.
pub fn parse_network_setting(s: &str) -> Option<NetworkSetting> {
    match s.to_lowercase().as_str() {
        "latency" | "lt" | "low-latency" => Some(NetworkSetting::Latency),
        "bandwidth" | "bw" | "throughput" | "tp" => Some(NetworkSetting::Bandwidth),
        _ => None,
    }
}

/// Local notary preset (localhost:7047, no TLS).
pub const NOTARY_LOCAL: NotaryPreset = NotaryPreset {
    name: "notary-local",
    domain: "localhost",
    domain_env: None,
    port: 7047,
    mode: NotaryMode::RemoteNonTLS,
    max_sent_bytes: 64 * KIB,
    max_recv_bytes: 64 * KIB,
    network_optimization: NetworkSetting::Latency,
};

/// In-process notary (TLSNotary public test key): no notary server needed.
pub const NOTARY_EPHEMERAL: NotaryPreset = NotaryPreset {
    name: "notary-ephemeral",
    domain: "localhost",
    domain_env: None,
    port: 0,
    mode: NotaryMode::Ephemeral,
    max_sent_bytes: 64 * KIB,
    max_recv_bytes: 64 * KIB,
    network_optimization: NetworkSetting::Latency,
};

/// Remote notary preset (TLS on :7047; host from `BENCH_NOTARY_REMOTE_DOMAIN`).
pub const NOTARY_REMOTE: NotaryPreset = NotaryPreset {
    name: "notary-remote",
    domain: "localhost",
    domain_env: Some("BENCH_NOTARY_REMOTE_DOMAIN"),
    port: 7047,
    mode: NotaryMode::RemoteTLS,
    max_sent_bytes: 64 * KIB,
    max_recv_bytes: 64 * KIB,
    network_optimization: NetworkSetting::Bandwidth,
};

/// Remote notary in a TEE (TLS on :7047; host from `BENCH_NOTARY_TEE_DOMAIN`).
pub const NOTARY_REMOTE_TEE: NotaryPreset = NotaryPreset {
    name: "notary-remote-tee",
    domain: "localhost",
    domain_env: Some("BENCH_NOTARY_TEE_DOMAIN"),
    port: 7047,
    mode: NotaryMode::RemoteTLS,
    max_sent_bytes: 64 * KIB,
    max_recv_bytes: 64 * KIB,
    network_optimization: NetworkSetting::Bandwidth,
};

/// All static notary presets.
const STATIC_NOTARY_PRESETS: &[&NotaryPreset] = &[
    &NOTARY_LOCAL,
    &NOTARY_EPHEMERAL,
    &NOTARY_REMOTE,
    &NOTARY_REMOTE_TEE,
];

/// Get all available notary presets.
pub fn all_notary_presets() -> Vec<&'static NotaryPreset> {
    STATIC_NOTARY_PRESETS.to_vec()
}

/// Find a notary preset by name.
pub fn find_notary_preset(name: &str) -> Option<&'static NotaryPreset> {
    STATIC_NOTARY_PRESETS
        .iter()
        .find(|p| p.name == name)
        .copied()
}

/// Load notary presets based on environment configuration.
///
/// If `NOTARY_PRESETS` is set (comma-separated), use those presets only.
/// If none of the specified presets are valid, return empty list.
/// Otherwise, return all available presets.
pub fn load_notary_presets() -> Vec<&'static NotaryPreset> {
    if let Ok(preset_names) = var("NOTARY_PRESETS") {
        let names: Vec<&str> = preset_names.split(',').map(|s| s.trim()).collect();
        let mut presets = Vec::new();

        for name in &names {
            if let Some(preset) = find_notary_preset(name) {
                presets.push(preset);
            } else {
                tracing::warn!("Unknown notary preset '{}', skipping", name);
            }
        }

        if presets.is_empty() {
            let available: Vec<_> = STATIC_NOTARY_PRESETS.iter().map(|p| p.name).collect();
            tracing::warn!(
                "No valid notary presets found in NOTARY_PRESETS. Available: {}",
                available.join(", ")
            );
        } else {
            tracing::info!(
                "Using {} notary preset(s) from NOTARY_PRESETS",
                presets.len()
            );
        }

        return presets;
    }

    // Fall back to all presets
    all_notary_presets()
}
