//! Agent configuration: `agent.toml` + environment + CLI flags.
//!
//! Precedence (highest first): CLI flags, their environment variables
//! (`MODEL_API_DOMAIN`, `PROVER`, ...), the config file, built-in defaults.
//! The config file is `--config <path>` / `AGENT_CONFIG`, else `./agent.toml`
//! if present. The model API key is only ever read from `MODEL_API_KEY`.
//!
//! See `agent/agent.example.toml` for a documented example.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// Default model API domain when neither file nor flags set one.
pub const DEFAULT_MODEL_DOMAIN: &str = "api.anthropic.com";
/// Default TEE/attestation proxy (a local `proxy-server`).
pub const DEFAULT_PROXY_HOST: &str = "localhost";
pub const DEFAULT_PROXY_PORT: u16 = 8443;

/// Top-level configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfig {
    /// `trade` (free-form trading loop) or `guard` (GUARD action envelopes)
    pub mode: Option<String>,
    /// Number of rounds (trade) or consecutive slots (guard)
    pub rounds: Option<usize>,
    /// Delay between rounds in seconds
    pub round_delay_secs: Option<u64>,
    pub model: ModelSection,
    pub prover: ProverSection,
    pub notary: NotarySection,
    pub proxy: ProxySection,
    pub tools: ToolsSection,
    pub portfolio: PortfolioSection,
    pub guard: GuardSection,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModelSection {
    /// API flavour: auto | anthropic | openai | custom | fireworks | mistral | redpill
    pub provider: Option<String>,
    pub domain: Option<String>,
    pub port: Option<u16>,
    /// Model id (GUARD mode: that of the AID, which it may repeat)
    pub model: Option<String>,
    /// GUARD: response size used for MPC-TLS capacity planning (at least what the AID's
    /// `max_tokens` takes)
    pub max_response_kib: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProverSection {
    /// direct | proxy | tls-single | tls-per-message
    pub kind: Option<String>,
    /// Directory for proofs (trade mode; GUARD mode writes under `guard.out_dir`)
    pub proofs_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotarySection {
    /// ephemeral | remote_non_tls | remote
    pub mode: Option<String>,
    pub domain: Option<String>,
    pub port: Option<u16>,
    /// secp256k1 | secp256k1eth
    pub signature: Option<String>,
    pub max_sent_kib: Option<usize>,
    pub max_recv_kib: Option<usize>,
    /// GUARD, tests and demos only: see `--allow-test-beacon`
    pub allow_test_beacon: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxySection {
    pub host: Option<String>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ToolsSection {
    /// direct | proxy (route tool calls through the attestation proxy)
    pub attestation: Option<String>,
    /// Tools to run: portfolio, coingecko, polymarket
    pub enabled: Option<Vec<String>>,
    pub polymarket_limit: Option<usize>,
    pub polymarket_random_page: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PortfolioSection {
    /// simulated (state file / assets below) | rpc (ERC-20 balances of `guard.account`)
    pub source: Option<String>,
    /// JSON file holding the simulated portfolio between runs
    pub state_file: Option<PathBuf>,
    /// JSON-RPC endpoint for `source = "rpc"` (defaults to `guard.rpc_url`)
    pub rpc_url: Option<String>,
    /// Asset registry: symbol, token address, decimals, initial amount, fallback price
    pub assets: Vec<AssetConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AssetConfig {
    pub symbol: String,
    /// ERC-20 address (required for GUARD actions and `source = "rpc"`)
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default = "default_decimals")]
    pub decimals: u8,
    /// Initial simulated amount (whole tokens)
    #[serde(default)]
    pub amount: f64,
    /// Price used when no price tool is enabled (offline runs)
    #[serde(default)]
    pub price_usd: f64,
}

fn default_decimals() -> u8 {
    18
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GuardSection {
    /// Agent Identity Document (JSON, `guard-aid/2`)
    pub aid: Option<PathBuf>,
    /// File with the exact system prompt bytes (sha256 must match the AID)
    pub system_prompt: Option<PathBuf>,
    pub chain_id: Option<u64>,
    pub account: Option<String>,
    pub identity_registry: Option<String>,
    /// uint256 as a decimal string
    pub agent_id: Option<String>,
    /// First slot; default: the account's `nextSlot()`
    pub slot: Option<u64>,
    /// Slot proof (SP1) mode: the time one proof takes on the proving machine.
    /// When set, the agent refuses a decision window shorter than
    /// [`crate::guard::context::SESSION_BUDGET_SECS`] + 2 x this, so the proof can
    /// land before the deadline even after one retry (audit A1). Required, and at
    /// least [`crate::guard::context::MIN_ZK_PROVING_SECS`], when the account's
    /// verifier is a `ZkSlotVerifier`; a smaller value is refused.
    pub zk_proving_secs: Option<u64>,
    /// JSON-RPC endpoint of the chain
    pub rpc_url: Option<String>,
    /// Output directory for presentations and per-slot manifests
    pub out_dir: Option<PathBuf>,
    /// Name of the environment variable that holds the secret key (hex) of the
    /// account's operator, which pays for the commitments (default
    /// `GUARD_HOST_KEY`). The key itself never goes in this file.
    pub host_key_env: Option<String>,
    /// The address the host delivers its slots' evidence from, when it is
    /// not the operator's (audit V7-6: checked at start to be a plain key: a smart wallet or an EIP-7702 delegated
    /// key gets no excuse for a failed delivery, `DeliveryNotDirect`)
    pub delivery_address: Option<String>,
    /// The TraceVerifier contract
    pub trace_verifier: Option<String>,
    /// First block searched for `MemoryWritten` logs when the
    /// local memory store lacks the account's current memory (default 0)
    pub trace_logs_from_block: Option<u64>,
    /// The `zk` tool prover command (see `--zk-prover`)
    pub zk_prover: Option<String>,
    /// `HOST[:PORT]=ADDR:PORT` fetch address overrides (see `--fetch-resolve`)
    pub fetch_resolve: Option<Vec<String>>,
    /// The ProviderPool contract, which names the duty
    pub pool: Option<String>,
    /// The SessionLog contract, which takes a commitment
    /// per notarised step
    pub session_log: Option<String>,
    /// For an AID that takes the random value from drand: a
    /// drand HTTP API; rounds are read from
    /// `<drand_url>/<drand_chain_hash>/public/<round>`
    pub drand_url: Option<String>,
    /// Likewise: the drand chain of the SessionLog's rounds
    pub drand_chain_hash: Option<String>,
    /// For an AID that takes it from the beacon chain: the HTTP
    /// API of a beacon node. Default: the SessionLog, one block later
    pub beacon_url: Option<String>,
    /// When the beacon chain's slot 0 started
    pub slot_genesis: Option<u64>,
    /// Seconds per slot (default 12)
    pub slot_secs: Option<u64>,
    /// How long before its slot a connection is opened
    /// (default 3)
    pub connect_lead_secs: Option<u64>,
    /// With a random value from the next block: how long
    /// after that block's slot starts the request may leave (default 4)
    pub settle_secs: Option<u64>,
    /// Least priority fee of a commitment (default 2)
    pub min_priority_fee_gwei: Option<u64>,
    /// Put the system prompt and the note that the agent
    /// keeps between runs into the run file (default false)
    pub run_file_private: Option<bool>,
}

impl AgentConfig {
    /// Load `path`, or `./agent.toml` if `path` is None and the file exists,
    /// or the defaults.
    pub fn load(path: Option<&Path>) -> Result<(Self, Option<PathBuf>)> {
        let path = match path {
            Some(p) => Some(p.to_path_buf()),
            None => Some(PathBuf::from("agent.toml")).filter(|p| p.exists()),
        };
        let Some(path) = path else {
            return Ok((Self::default(), None));
        };
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg = Self::parse(&text).with_context(|| format!("parsing {}", path.display()))?;
        Ok((cfg, Some(path)))
    }

    pub fn parse(text: &str) -> Result<Self> {
        Ok(toml::from_str(text)?)
    }
}

/// Resolve a path from the config file relative to the file's directory.
pub fn resolve(base: Option<&Path>, p: &Path) -> PathBuf {
    match base.and_then(Path::parent) {
        Some(dir) if p.is_relative() && !dir.as_os_str().is_empty() => dir.join(p),
        _ => p.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let text = include_str!("../agent.example.toml");
        let cfg = AgentConfig::parse(text).unwrap();
        assert_eq!(cfg.model.provider.as_deref(), Some("anthropic"));
        assert!(!cfg.portfolio.assets.is_empty());
        assert!(cfg.guard.pool.is_some());
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(AgentConfig::parse("[model]\nfoo = 1\n").is_err());
    }

    /// A file for an earlier version must not be read as if it said something else.
    #[test]
    fn removed_keys_fail_by_name() {
        for (section, key) in [
            ("guard", "sessions = \"committed\""),
            ("guard", "target = \"0x01\""),
            ("guard", "validity_secs = 600"),
            ("notary", "session_label = true"),
            ("notary", "ack_mode = \"client\""),
            ("model", "max_request_kib = 24"),
        ] {
            let e = AgentConfig::parse(&format!("[{section}]\n{key}\n")).unwrap_err();
            let name = key.split(' ').next().unwrap();
            let want = format!("unknown field `{name}`");
            assert!(e.to_string().contains(&want), "{e}");
        }
        let e = AgentConfig::parse("[market]\n").unwrap_err();
        assert!(e.to_string().contains("unknown field `market`"), "{e}");
    }

    #[test]
    fn empty_is_default() {
        let cfg = AgentConfig::parse("").unwrap();
        assert!(cfg.model.domain.is_none());
    }

    #[test]
    fn resolves_relative_to_config() {
        let base = Path::new("/etc/vet/agent.toml");
        assert_eq!(
            resolve(Some(base), Path::new("aid.json")),
            PathBuf::from("/etc/vet/aid.json")
        );
        assert_eq!(
            resolve(Some(base), Path::new("/abs.json")),
            PathBuf::from("/abs.json")
        );
        assert_eq!(
            resolve(None, Path::new("aid.json")),
            PathBuf::from("aid.json")
        );
    }
}
