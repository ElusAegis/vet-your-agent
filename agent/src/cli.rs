//! CLI argument parsing for the VeriTrade agent.
//!
//! Every option can also come from its environment variable or from the
//! config file (`--config`, default `./agent.toml`); see [`crate::config`].
//! Flags and environment variables win over the file.

use ai_passport::ProverKind;
use clap::{Parser, ValueHint};
use std::path::PathBuf;

/// Tool attestation kind (simpler than ProverKind - only direct or proxy)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ToolAttestationKind {
    /// Direct API calls, no attestation
    #[default]
    Direct,
    /// Route through TEE proxy for attestation
    Proxy,
}

/// VeriTrade - Autonomous AI Trading Agent
///
/// An AI-powered portfolio manager that analyzes market data and makes
/// trading decisions, with verifiable model calls (TLSNotary or proxy) and
/// optionally GUARD action envelopes for on-chain execution.
#[derive(Parser, Debug, Default)]
#[command(author, version, about, long_about = None)]
pub struct AgentArgs {
    /// Config file (TOML). Default: ./agent.toml if it exists
    #[arg(long, env = "AGENT_CONFIG", value_hint = ValueHint::FilePath)]
    pub config: Option<PathBuf>,

    /// Mode: `trade` (free-form trading loop) or `guard` (GUARD action envelopes)
    #[arg(long, env = "AGENT_MODE")]
    pub mode: Option<String>,

    /// API domain for the LLM provider (e.g., api.anthropic.com)
    #[arg(long = "api-domain", env = "MODEL_API_DOMAIN", value_hint = ValueHint::Hostname)]
    pub api_domain: Option<String>,

    /// API port (default: 443)
    #[arg(long = "api-port", env = "MODEL_API_PORT")]
    pub api_port: Option<u16>,

    /// API flavour: auto, anthropic, openai, custom, fireworks, mistral, redpill
    #[arg(long = "model-provider", env = "MODEL_API_PROVIDER")]
    pub model_provider: Option<String>,

    /// Number of trading rounds (trade) or consecutive slots (guard)
    #[arg(short = 'r', long = "rounds", env = "AGENT_ROUNDS")]
    pub rounds: Option<usize>,

    /// Delay between rounds in seconds (0 = no delay)
    #[arg(short = 'd', long = "round-delay", env = "AGENT_ROUND_DELAY")]
    pub round_delay: Option<u64>,

    /// Number of Polymarket markets to fetch
    #[arg(short = 'p', long = "polymarket-limit", env = "POLYMARKET_LIMIT")]
    pub polymarket_limit: Option<usize>,

    /// Use random pagination for Polymarket (offset 0-4)
    #[arg(long = "polymarket-random-page")]
    pub polymarket_random_page: bool,

    /// Tools to run (comma separated): portfolio, coingecko, polymarket
    #[arg(long, env = "AGENT_TOOLS", value_delimiter = ',')]
    pub tools: Option<Vec<String>>,

    /// Specify the model to use
    #[arg(long = "model", env = "MODEL_ID")]
    pub model_id: Option<String>,

    /// Prover type to use for LLM interactions.
    /// - direct: passthrough without proving (for testing)
    /// - proxy: connect through attestation proxy server
    /// - tls-single: single TLS session, one proof at end
    /// - tls-per-message: fresh TLS per message, proof per message
    #[arg(long = "prover", env = "PROVER", value_parser = parse_prover_kind)]
    pub prover: Option<ProverKind>,

    /// Attestation mode for tool data fetching (Polymarket, CoinGecko).
    /// - direct: fetch directly without attestation
    /// - proxy: route through TEE proxy for attestation
    #[arg(long = "tool-attestation", env = "TOOL_ATTESTATION", value_parser = parse_tool_attestation_kind)]
    pub tool_attestation: Option<ToolAttestationKind>,

    /// Attestation (TEE) proxy host, for --tool-attestation proxy and --prover proxy
    #[arg(long, env = "PROXY_HOST")]
    pub proxy_host: Option<String>,

    /// Attestation (TEE) proxy port
    #[arg(long, env = "PROXY_PORT")]
    pub proxy_port: Option<u16>,

    /// Notary mode: ephemeral (in-process, test key), remote_non_tls, remote
    #[arg(long, env = "NOTARY_TYPE")]
    pub notary_type: Option<String>,

    /// Notary host
    #[arg(long, env = "NOTARY_DOMAIN")]
    pub notary_domain: Option<String>,

    /// Notary port
    #[arg(long, env = "NOTARY_PORT")]
    pub notary_port: Option<u16>,

    /// Attestation signature: secp256k1 or secp256k1eth (ecrecover-compatible)
    #[arg(long = "notary-sig-alg", env = "NOTARY_SIG_ALG")]
    pub notary_sig_alg: Option<String>,

    /// GUARD: Agent Identity Document (JSON)
    #[arg(long, env = "GUARD_AID", value_hint = ValueHint::FilePath)]
    pub aid: Option<PathBuf>,

    /// GUARD: file with the exact system prompt (sha256 must match the AID)
    #[arg(long = "system-prompt", env = "GUARD_SYSTEM_PROMPT", value_hint = ValueHint::FilePath)]
    pub system_prompt: Option<PathBuf>,

    /// GUARD: first slot, for offline runs (default: the account's
    /// `nextSlot()` via --rpc-url)
    #[arg(long, env = "GUARD_SLOT")]
    pub slot: Option<u64>,

    /// GUARD: JSON-RPC endpoint for the freshness block
    #[arg(long = "rpc-url", env = "GUARD_RPC_URL")]
    pub rpc_url: Option<String>,

    /// GUARD: block of the current price; look-backs count from it (needs a
    /// [market] section, overrides its anchor_block; default: the freshness block)
    #[arg(long = "market-block", env = "GUARD_MARKET_BLOCK")]
    pub market_block: Option<u64>,

    /// GUARD (offline): freshness block number
    #[arg(long = "block-number", requires_all = ["block_hash", "block_timestamp"])]
    pub block_number: Option<u64>,

    /// GUARD (offline): freshness block hash
    #[arg(long = "block-hash", requires = "block_number")]
    pub block_hash: Option<String>,

    /// GUARD (offline): freshness block timestamp (unix seconds)
    #[arg(long = "block-timestamp", requires = "block_number")]
    pub block_timestamp: Option<u64>,

    /// GUARD: output directory for presentations and manifests
    #[arg(long = "out-dir", env = "GUARD_OUT_DIR", value_hint = ValueHint::DirPath)]
    pub out_dir: Option<PathBuf>,

    /// GUARD: overwrite an existing manifest for a slot (re-deciding a slot is
    /// exactly what the attester refuses; use only for testing)
    #[arg(long)]
    pub force: bool,

    /// GUARD: accept the ephemeral notary / TLSNotary's public test key
    /// (anyone can sign with it; local tests only)
    #[arg(long = "insecure-test-notary", env = "GUARD_INSECURE_TEST_NOTARY")]
    pub insecure_test_notary: bool,

    /// GUARD: ask the (remote) notary to admit each slot's session under the
    /// label (chainId, account, slot) before proving (session label v1; the
    /// notary must run with --session-log)
    #[arg(long = "notary-session-label", env = "GUARD_NOTARY_SESSION_LABEL")]
    pub notary_session_label: bool,

    /// GUARD: base URL of the notary's public session feed (e.g.
    /// http://notary.example:7050). After a run that failed without a clear
    /// refusal the agent asks it whether the slot's session was admitted and
    /// saves the SessionStart (also when the prover could not save it)
    #[arg(long = "notary-session-feed", env = "GUARD_NOTARY_SESSION_FEED")]
    pub notary_session_feed: Option<String>,

    /// GUARD: the drand chain the notary admits on (its /info JSON, e.g.
    /// written by `drand-local --write-info`): the agent verifies the drand
    /// round of each admitted session and records its round time in the
    /// manifest (session label v1.2)
    #[arg(long = "drand-chain", env = "GUARD_DRAND_CHAIN", value_hint = ValueHint::FilePath)]
    pub drand_chain: Option<PathBuf>,

    /// GUARD, TESTS AND DEMOS ONLY: accept a --drand-chain that is the public
    /// local test beacon (drand-local's default key, seed 0x44..44), whose
    /// rounds anyone can sign; refused otherwise ([notary] allow_test_beacon)
    #[arg(long = "allow-test-beacon")]
    pub allow_test_beacon: bool,

    /// GUARD v1.4, ATTACK DEMOS AND TESTS ONLY: skip the witness round and
    /// reuse this saved client ack bundle (client-acks-*.json) for the slot,
    /// i.e. run a second TLS session under the same client random (what a
    /// notary replay cache refuses; docs/session-witness-v4.md, residual)
    #[arg(long = "reuse-client-acks", value_hint = ValueHint::FilePath)]
    pub reuse_client_acks: Option<PathBuf>,

    /// GUARD v1.4: abandon the slot instead of running it (sign AbandonSlot,
    /// send abandonSlot from the host key; the calldata is saved for anyone
    /// to relay). For a slot whose saved complete bundle cannot run any more
    /// (its client random was burnt at the notary: front-run or a failed TLS
    /// connection after the notary recorded it): a report of that bundle then
    /// pauses the account (dispute), it never slashes
    #[arg(long = "abandon-slot")]
    pub abandon_slot: bool,

    /// GUARD v1.4, ATTACK DEMOS AND TESTS ONLY: after an incomplete attempt,
    /// do not abandon the slot (the honest agent abandons it by itself)
    #[arg(long = "no-abandon")]
    pub no_abandon: bool,

    /// GUARD: the longest an admitted session may run, from its drand round's
    /// time to the notary's finishedAt, in seconds (default 60, the attester's
    /// --max-session-age default; set both alike: over a slow link to the
    /// notary an MPC-TLS session can take longer)
    #[arg(long = "max-session-age", env = "GUARD_MAX_SESSION_AGE")]
    pub max_session_age: Option<u64>,

    /// GUARD: estimate of one session, admission to the notary's finishedAt,
    /// in seconds (default 20). The agent does not request a slot unless the
    /// drand round age (up to 2 periods) plus this fits in --max-session-age:
    /// an admitted session burns the slot, and one refused for its age is
    /// slashable. The notary must be co-located with the agent (same region)
    #[arg(long = "expected-session-secs", env = "GUARD_EXPECTED_SESSION_SECS")]
    pub expected_session_secs: Option<u64>,

    /// GUARD, LOCAL TESTS ONLY: send the session label over a PLAINTEXT
    /// notary connection ([notary] mode = "remote_non_tls"). On-path, anyone
    /// can replay the host-signed SessionRequest first, burn the slot and get
    /// the host slashed. Deliberately no environment variable and no config
    /// key; independent of --insecure-test-notary.
    #[arg(long = "allow-plaintext-notary")]
    pub allow_plaintext_notary: bool,

    /// GUARD trace v1: the TraceVerifier contract (needed when the AID has a
    /// `trace` section)
    #[arg(long = "trace-verifier", env = "GUARD_TRACE_VERIFIER")]
    pub trace_verifier: Option<String>,

    /// GUARD trace v1: base URL of an oracle witness (`POST <url>/observe`);
    /// repeatable (or comma separated in the environment variable)
    #[arg(
        long = "observe-witness",
        env = "GUARD_OBSERVE_WITNESSES",
        value_delimiter = ','
    )]
    pub observe_witness: Vec<String>,

    /// GUARD trace v2: command that proves a `zk` tool call: run with `sh -c`,
    /// it gets {"tool","circuit","args"} JSON on stdin and prints
    /// {"proof","publicInputs","publicOutputs"[,"text"]} JSON
    #[arg(long = "zk-prover", env = "GUARD_ZK_PROVER")]
    pub zk_prover: Option<String>,

    /// GUARD trace v2: connect fetches of HOST[:PORT] to ADDR:PORT instead
    /// (TLS still checks HOST), like curl --resolve; repeatable. Local
    /// stand-ins and tests only
    #[arg(long = "fetch-resolve", value_delimiter = ',')]
    pub fetch_resolve: Vec<String>,

    /// GUARD trace v1: print the AID's trace plan for [guard] account (plan
    /// hash for TraceVerifier.configure, toolIds) as JSON and exit
    #[arg(long = "print-plan")]
    pub print_plan: bool,

    /// Committed sessions: set up three connections with the notary for the
    /// largest request that the AID allows, and exit with an error if the
    /// slowest takes too long for the AID's limit per step. Run it before joining
    #[arg(long = "check-link")]
    pub check_link: bool,
}

/// Parse prover kind from string (mirrors CLI crate's parser).
pub fn parse_prover_kind(s: &str) -> Result<ProverKind, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "direct" | "passthrough" | "none" => Ok(ProverKind::Direct),
        "proxy" => Ok(ProverKind::Proxy),
        "tls-single" | "tls-single-shot" => Ok(ProverKind::TlsSingleShot),
        "tls-per-message" | "tls-multi" => Ok(ProverKind::TlsPerMessage),
        "single" => Ok(ProverKind::TlsSingleShot),
        "multi" => Ok(ProverKind::TlsPerMessage),
        other => Err(format!(
            "invalid PROVER '{}'; expected one of: direct, proxy, tls-single, tls-per-message",
            other
        )),
    }
}

/// Parse tool attestation kind from string.
pub fn parse_tool_attestation_kind(s: &str) -> Result<ToolAttestationKind, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "direct" | "none" => Ok(ToolAttestationKind::Direct),
        "proxy" | "proxy-tee" | "tee" => Ok(ToolAttestationKind::Proxy),
        other => Err(format!(
            "invalid TOOL_ATTESTATION '{}'; expected one of: direct, proxy",
            other
        )),
    }
}
