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

    /// GUARD: first slot (default: the account's `nextSlot()`)
    #[arg(long, env = "GUARD_SLOT")]
    pub slot: Option<u64>,

    /// GUARD: JSON-RPC endpoint of the chain
    #[arg(long = "rpc-url", env = "GUARD_RPC_URL")]
    pub rpc_url: Option<String>,

    /// GUARD: output directory for presentations and manifests
    #[arg(long = "out-dir", env = "GUARD_OUT_DIR", value_hint = ValueHint::DirPath)]
    pub out_dir: Option<PathBuf>,

    /// GUARD: accept the ephemeral notary / TLSNotary's public test key
    /// (anyone can sign with it; local tests only)
    #[arg(long = "insecure-test-notary", env = "GUARD_INSECURE_TEST_NOTARY")]
    pub insecure_test_notary: bool,

    /// GUARD, TESTS AND DEMOS ONLY: accept the public local test beacon as the
    /// drand chain (drand-local's default key, seed 0x44..44), whose rounds
    /// anyone can sign; refused otherwise ([notary] allow_test_beacon)
    #[arg(long = "allow-test-beacon")]
    pub allow_test_beacon: bool,

    /// GUARD: the TraceVerifier contract
    #[arg(long = "trace-verifier", env = "GUARD_TRACE_VERIFIER")]
    pub trace_verifier: Option<String>,

    /// GUARD: command that proves a `zk` tool call: run with `sh -c`,
    /// it gets {"tool","circuit","args"} JSON on stdin and prints
    /// {"proof","publicInputs","publicOutputs"[,"text"]} JSON
    #[arg(long = "zk-prover", env = "GUARD_ZK_PROVER")]
    pub zk_prover: Option<String>,

    /// GUARD: connect fetches of HOST[:PORT] to ADDR:PORT instead
    /// (TLS still checks HOST), like curl --resolve; repeatable. Local
    /// stand-ins and tests only
    #[arg(long = "fetch-resolve", value_delimiter = ',')]
    pub fetch_resolve: Vec<String>,

    /// GUARD: print the plan of the AID's reads for [guard] account (plan hash
    /// for TraceVerifier.configure, toolIds) as JSON and exit
    #[arg(long = "print-plan")]
    pub print_plan: bool,

    /// Committed sessions: set up one connection with the notary for the
    /// largest request that the AID allows, and exit with an error if that
    /// takes too long for the AID's limit per step. Run it before joining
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
