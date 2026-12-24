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
    pub market: Option<MarketSection>,
}

/// GUARD: prices read from chain through `guard.rpc_url`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketSection {
    /// uniswap-v3 (the pool's `slot0()`)
    pub source: String,
    /// Address of the pool that trades exactly `base` and `quote`
    pub pool: String,
    /// Symbol in `[[portfolio.assets]]` that the pool prices
    pub base: String,
    /// Symbol of the numeraire, valued at 1.0
    pub quote: String,
    /// Look-backs for the prompt's price history, in blocks before the anchor
    #[serde(default)]
    pub history_blocks: Vec<u64>,
    /// Block of the current price (see `--market-block`); default: the freshness block
    #[serde(default)]
    pub anchor_block: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModelSection {
    /// API flavour: auto | anthropic | openai | custom | fireworks | mistral | redpill
    pub provider: Option<String>,
    pub domain: Option<String>,
    pub port: Option<u16>,
    /// Model id (in GUARD mode defaults to the AID's `model.model`)
    pub model: Option<String>,
    /// Request/response size limits used for MPC-TLS capacity planning
    pub max_request_kib: Option<u32>,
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
    /// GUARD: send the session label (chainId, account, slot) to the notary
    /// (session label v1; the notary must run with --session-log)
    pub session_label: Option<bool>,
    /// GUARD: base URL of the notary's public session feed (see
    /// `--notary-session-feed`)
    pub session_feed: Option<String>,
    /// GUARD: drand chain info JSON (see `--drand-chain`)
    pub drand_chain: Option<std::path::PathBuf>,
    /// GUARD, tests and demos only: see `--allow-test-beacon`
    pub allow_test_beacon: Option<bool>,
    /// GUARD: see `--max-session-age`
    pub max_session_age_secs: Option<u64>,
    /// GUARD: see `--expected-session-secs`
    pub expected_session_secs: Option<u64>,
    /// GUARD session label: "notary" (v1.2/v1.3: the notary admits, default)
    /// or "client" (v1.4: the host collects the witness acks itself and
    /// binds them into the TLS client random; the notary is plain TLSNotary)
    pub ack_mode: Option<String>,
    /// GUARD v1.4: the witnesses, "0xADDRESS=URL"
    pub witnesses: Option<Vec<String>>,
    /// GUARD v1.4: the drand HTTP API the host takes its round from
    pub drand_url: Option<String>,
    /// GUARD v1.4: how long to wait for the targets' acks (ms, default 3000)
    pub witness_timeout_ms: Option<u64>,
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
    /// AID JSON document (`guard-aid/1.1`)
    pub aid: Option<PathBuf>,
    /// File with the exact system prompt bytes (sha256 must match the AID)
    pub system_prompt: Option<PathBuf>,
    pub chain_id: Option<u64>,
    pub account: Option<String>,
    pub identity_registry: Option<String>,
    /// uint256 as a decimal string
    pub agent_id: Option<String>,
    /// Action target (the DEX); the venue's swap function on it must be in `aid.actions.calls`
    pub target: Option<String>,
    /// mock (default) | uniswap-v3 (SwapRouter02 `exactInputSingle`)
    pub venue: Option<String>,
    /// uniswap-v3: fee tier of the pool to trade (500 = 0.05%)
    pub pool_fee: Option<u32>,
    /// First slot, for offline runs; default: the account's `nextSlot()` via `rpc_url`
    pub slot: Option<u64>,
    /// deadline = now + min(validity_secs, aid.freshness.maxDecisionAgeSecs)
    pub validity_secs: Option<u64>,
    /// Slot proof (SP1) mode: the time one proof takes on the proving machine.
    /// When set, the agent refuses a decision window shorter than
    /// [`crate::guard::context::SESSION_BUDGET_SECS`] + 2 x this, so the proof can
    /// land before the deadline even after one retry (audit A1). Required, and at
    /// least [`crate::guard::context::MIN_ZK_PROVING_SECS`], when the account's
    /// verifier is a `ZkSlotVerifier`, traced or not; a smaller value is refused.
    pub zk_proving_secs: Option<u64>,
    pub gas_limit: Option<u64>,
    /// Trade sizes offered to the model, in basis points of the input balance
    pub fractions_bps: Option<Vec<u32>>,
    pub slippage_bps: Option<u32>,
    /// JSON-RPC endpoint for the freshness block (`eth_getBlockByNumber latest`)
    pub rpc_url: Option<String>,
    /// Offline freshness block (used instead of RPC when all three are set)
    pub block_number: Option<u64>,
    pub block_hash: Option<String>,
    pub block_timestamp: Option<u64>,
    /// Output directory for presentations and per-slot manifests
    pub out_dir: Option<PathBuf>,
    /// Session label v1.1: name of the environment variable holding the
    /// account's sessionHost secret key (hex) that signs each SessionRequest
    /// (default `GUARD_HOST_KEY`). The key itself never goes in this file.
    pub host_key_env: Option<String>,
    /// The address the host delivers its slots' evidence from, when it is
    /// not the sessionHost key's (audit V7-6: checked at start, with
    /// `rpc_url`, to be a plain key: a smart wallet or an EIP-7702 delegated
    /// key gets no excuse for a failed delivery, `DeliveryNotDirect`)
    pub delivery_address: Option<String>,
    /// Trace v1: the TraceVerifier contract (required when the AID has a
    /// `trace` section)
    pub trace_verifier: Option<String>,
    /// Trace v1: base URLs of the oracle witnesses (`POST <url>/observe`)
    pub observe_witnesses: Option<Vec<String>>,
    /// Trace v1: first block searched for `MemoryWritten` logs when the
    /// local memory store lacks the account's current memory (default 0)
    pub trace_logs_from_block: Option<u64>,
    /// Trace v2: the `zk` tool prover command (see `--zk-prover`)
    pub zk_prover: Option<String>,
    /// Trace v2: `HOST[:PORT]=ADDR:PORT` fetch address overrides (see `--fetch-resolve`)
    pub fetch_resolve: Option<Vec<String>>,
    /// Commit-first sessions (guard docs/SESSIONS.md). Unset: sessions as the
    /// notary admits them
    pub sessions: Option<Sessions>,
    /// Committed sessions: the ProviderPool contract, which names the duty
    pub pool: Option<String>,
    /// Committed sessions: the SessionLog contract, which takes a commitment
    /// per notarised step
    pub session_log: Option<String>,
    /// Committed sessions whose AID takes the random value from drand: a
    /// drand HTTP API; rounds are read from
    /// `<drand_url>/<drand_chain_hash>/public/<round>`
    pub drand_url: Option<String>,
    /// Likewise: the drand chain of the SessionLog's rounds
    pub drand_chain_hash: Option<String>,
    /// Committed sessions whose AID takes it from the beacon chain: the HTTP
    /// API of a beacon node. Default: the SessionLog, one block later
    pub beacon_url: Option<String>,
    /// Committed sessions: when the beacon chain's slot 0 started
    pub slot_genesis: Option<u64>,
    /// Committed sessions: seconds per slot (default 12)
    pub slot_secs: Option<u64>,
    /// Committed sessions: how long before its slot a connection is opened
    /// (default 3)
    pub connect_lead_secs: Option<u64>,
    /// Committed sessions with a random value from the next block: how long
    /// after that block's slot starts the request may leave (default 4)
    pub settle_secs: Option<u64>,
    /// Committed sessions: least priority fee of a commitment (default 2)
    pub min_priority_fee_gwei: Option<u64>,
    /// Committed sessions: put the system prompt and the note that the agent
    /// keeps between runs into the run file (default false)
    pub run_file_private: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sessions {
    Committed,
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
        assert!(cfg.guard.target.is_some());
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(AgentConfig::parse("[model]\nfoo = 1\n").is_err());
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
