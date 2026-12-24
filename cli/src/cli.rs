use crate::config::notary::NotaryMode;
use crate::prover::{ProverKind, ProxyConfig};
use crate::tlsn::notary::NotarySignature;
use crate::NotaryConfig;
use ::tlsn::config::tls_commit::mpc::NetworkSetting;
use clap::ValueHint;
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

pub const DEFAULT_PROVER: &str = "tls-single";

// Byte budget defaults for TLS notarization
pub const DEFAULT_MAX_SENT_BYTES: usize = 4 * 1024; // 4 KiB total budget
pub const DEFAULT_MAX_RECV_BYTES: usize = 16 * 1024; // 16 KiB total budget

// Notary defaults
// There is no public notary for tlsn >= alpha.13 that speaks this CLI's
// protocol, so default to the in-process (test-only) notary. Run the `notary`
// binary and use `--notary-type remote_non_tls|remote` for a real deployment.
pub const DEFAULT_NOTARY_TYPE: &str = "ephemeral";
pub const DEFAULT_NOTARY_DOMAIN: &str = "localhost";
pub const DEFAULT_NOTARY_PORT: u16 = 7047;
pub const DEFAULT_NETWORK_OPTIMIZATION: &str = "latency";

// Proxy defaults
pub const DEFAULT_PROXY_HOST: &str = "localhost";
pub const DEFAULT_PROXY_PORT: u16 = 8443;

#[derive(Parser)]
#[command(author, version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub(crate) cmd: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Prove model interaction
    Prove(Box<ProveArgs>),

    /// Verify model interaction
    Verify(VerifyArgs),

    /// Encode a GUARD presentation as calldata for guard's on-chain TlsnVerifier (no attester)
    EncodeOnchain(EncodeOnchainArgs),

    /// Print a drand chain's public key and timing as `DrandBeacon` constructor arguments (EIP-2537 G2)
    BeaconArgs(BeaconArgs),
}

#[derive(Args, Clone, Debug)]
pub struct EncodeOnchainArgs {
    /// Presentation JSON written by `prove` (full disclosure, keccak256 attestation)
    #[arg(long)]
    pub presentation: PathBuf,
    /// The prover's session start bundle (`session-start-*.json`), required when the account has a witness policy
    #[arg(long)]
    pub session_start: Option<PathBuf>,
    /// RLP block header (hex) of the block named in GUARD-CONTEXT (`cast block <n> --raw`)
    #[arg(long, default_value = "")]
    pub block_header: String,
    /// Write the JSON result here instead of stdout
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Args, Clone, Debug)]
pub struct BeaconArgs {
    /// drand chain info JSON (`public_key`, `genesis_time`, `period`)
    #[arg(long)]
    pub drand_info: PathBuf,
}

/// Notary server configuration (only used with tls-single and tls-per-message provers)
#[derive(Args, Clone, Debug)]
pub struct NotaryArgs {
    /// Notary type (ephemeral | remote_non_tls | remote)
    /// ephemeral: in-process notary with a fixed test key (testing only).
    /// remote_non_tls: the `notary` binary of this repo over plain TCP.
    /// remote (remote_tls): the same, behind TLS.
    #[arg(
        long = "notary-type",
        env = "NOTARY_TYPE",
        value_parser = parse_notary_type,
        default_value = DEFAULT_NOTARY_TYPE,
    )]
    pub mode: NotaryMode,

    /// Notary server domain
    #[arg(
        id = "notary_domain",
        long = "notary-domain",
        env = "NOTARY_DOMAIN",
        value_hint = ValueHint::Hostname,
        default_value = DEFAULT_NOTARY_DOMAIN,
    )]
    pub domain: String,

    /// Notary server port
    #[arg(
        id = "notary_port",
        long = "notary-port",
        env = "NOTARY_PORT",
        value_hint = ValueHint::Other,
        default_value_t = DEFAULT_NOTARY_PORT
    )]
    pub port: u16,

    /// Network optimization strategy (latency | bandwidth)
    #[arg(
        long = "notary-network-optimization",
        env = "NOTARY_NETWORK_OPTIMIZATION",
        value_parser = parse_network_setting,
        default_value = DEFAULT_NETWORK_OPTIMIZATION
    )]
    pub network_optimization: NetworkSetting,

    /// Attestation signature algorithm to request (secp256k1 | secp256k1eth).
    /// secp256k1eth is keccak256 + r||s||v, verifiable with Solidity ecrecover.
    #[arg(
        long = "notary-sig-alg",
        env = "NOTARY_SIG_ALG",
        value_parser = parse_sig_alg,
        default_value = "secp256k1"
    )]
    pub signature: NotarySignature,

    /// Maximum bytes to send over the TLS session
    #[arg(
        long = "notary-max-sent-bytes",
        env = "NOTARY_MAX_SENT_BYTES",
        default_value_t = DEFAULT_MAX_SENT_BYTES
    )]
    pub max_sent_bytes: usize,

    /// Maximum bytes to receive over the TLS session
    #[arg(
        long = "notary-max-recv-bytes",
        env = "NOTARY_MAX_RECV_BYTES",
        default_value_t = DEFAULT_MAX_RECV_BYTES
    )]
    pub max_recv_bytes: usize,

    /// GUARD session label <chainId>:<account>:<slot>: ask a notary run with
    /// --session-log to admit this session (first started session counts).
    /// Needs the account's host key (see --guard-host-key-env) and a remote
    /// notary over TLS (`--notary-type remote`).
    #[arg(long = "guard-session")]
    pub guard_session: Option<crate::tlsn::session_label::SessionLabel>,

    /// LOCAL TESTS ONLY: allow --guard-session over a plaintext notary
    /// connection (`--notary-type remote_non_tls`). On-path, anyone can replay
    /// the signed SessionRequest first and burn the slot under the host's name.
    /// Deliberately no environment variable (as the agent's flag of the same
    /// name).
    #[arg(long = "allow-plaintext-notary")]
    pub allow_plaintext_notary: bool,

    /// Environment variable holding the host's secp256k1 secret key (hex) that
    /// signs the GUARD SessionRequest (the account's sessionHost)
    #[arg(long = "guard-host-key-env", default_value = "GUARD_HOST_KEY")]
    pub guard_host_key_env: String,

    /// drand chain info JSON (as served at <drand>/info) the notary admits
    /// on: with --guard-session the notary's drand round is verified against
    /// it and must be fresh (session label v1.2)
    #[arg(long = "guard-drand-chain", requires = "guard_session")]
    pub guard_drand_chain: Option<std::path::PathBuf>,

    /// TESTS AND DEMOS ONLY: accept a --guard-drand-chain that is the public
    /// local test beacon (drand-local's default key, seed 0x44..44), whose
    /// rounds anyone can sign; refused otherwise
    #[arg(long = "guard-allow-test-beacon", requires = "guard_drand_chain")]
    pub guard_allow_test_beacon: bool,

    /// The attesters' --max-session-age (s): with --guard-session the slot is
    /// not requested unless drand round age (<= 2 periods) + the expected
    /// session time fits in it
    #[arg(
        long = "guard-max-session-age",
        default_value_t = crate::tlsn::session_label::DEFAULT_MAX_SESSION_AGE,
        requires = "guard_session"
    )]
    pub guard_max_session_age: u64,

    /// Estimate of one session, admission to the notary's finishedAt (s), for
    /// the --guard-max-session-age budget
    #[arg(
        long = "guard-expected-session-secs",
        default_value_t = crate::tlsn::session_label::DEFAULT_EXPECTED_SESSION_SECS,
        requires = "guard_session"
    )]
    pub guard_expected_session_secs: u64,
}

impl TryFrom<NotaryArgs> for NotaryConfig {
    type Error = anyhow::Error;

    fn try_from(args: NotaryArgs) -> anyhow::Result<Self> {
        let guard_session = match args.guard_session {
            None => None,
            Some(label) => {
                if matches!(args.mode, NotaryMode::Ephemeral) {
                    anyhow::bail!(
                        "--guard-session needs a remote notary run with --session-log, not the ephemeral one"
                    );
                }
                if matches!(args.mode, NotaryMode::RemoteNonTLS) && !args.allow_plaintext_notary {
                    anyhow::bail!(
                        "--guard-session needs TLS to the notary (--notary-type remote): over plaintext \
                         an on-path attacker can replay the signed SessionRequest and burn the slot \
                         (--allow-plaintext-notary allows it for local tests)"
                    );
                }
                let host_key =
                    crate::tlsn::session_label::SessionSigner::from_env(&args.guard_host_key_env)?;
                Some(crate::config::notary::GuardSession {
                    label,
                    host_key: std::sync::Arc::new(host_key),
                    start_dir: None,
                    allow_plaintext: args.allow_plaintext_notary,
                    drand_chain: args
                        .guard_drand_chain
                        .as_deref()
                        .map(crate::tlsn::session_label::ChainInfo::from_file)
                        .transpose()?,
                    allow_test_beacon: args.guard_allow_test_beacon,
                    budget: crate::tlsn::session_label::SessionBudget {
                        max_session_age: args.guard_max_session_age,
                        expected_session_secs: args.guard_expected_session_secs,
                    },
                    client_acks: None,
                    step: None,
                })
            }
        };
        NotaryConfig::builder()
            .domain(args.domain)
            .mode(args.mode)
            .port(args.port)
            .network_optimization(args.network_optimization)
            .signature(args.signature)
            .defer_decryption(false)
            .max_decrypted_online(args.max_recv_bytes)
            .max_total_recv(args.max_recv_bytes)
            .max_total_sent(args.max_sent_bytes)
            .guard_session(guard_session)
            .build()
            .map_err(Into::into)
    }
}

/// Proxy server configuration (only used with proxy prover)
#[derive(Args, Clone, Debug)]
pub struct ProxyArgs {
    /// Proxy server host
    #[arg(
        id = "proxy_host",
        long = "proxy-host",
        env = "PROXY_HOST",
        value_hint = ValueHint::Hostname,
        default_value = DEFAULT_PROXY_HOST
    )]
    pub host: String,

    /// Proxy server port
    #[arg(
        id = "proxy_port",
        long = "proxy-port",
        env = "PROXY_PORT",
        value_hint = ValueHint::Other,
        default_value_t = DEFAULT_PROXY_PORT
    )]
    pub port: u16,
}

impl From<ProxyArgs> for ProxyConfig {
    fn from(args: ProxyArgs) -> Self {
        ProxyConfig {
            host: args.host,
            port: args.port,
        }
    }
}

#[derive(Args)]
pub(crate) struct ProveArgs {
    /// Specify the model to use (optional for proving)
    #[arg(long)]
    pub(crate) model_id: Option<String>,

    /// Path to environment file (default: ./.env). Can also use APP_ENV_FILE.
    #[arg(
        long,
        value_hint = ValueHint::FilePath,
        default_value = ".env",
        env = "APP_ENV_FILE",
        global = true
    )]
    pub(crate) env_file: PathBuf,

    /// Model API flavour: auto (detect from the domain), anthropic, openai,
    /// custom, fireworks, mistral, redpill
    #[arg(long, env = "MODEL_API_PROVIDER", default_value = "auto")]
    pub(crate) model_provider: String,

    /// Model API route to get a model list (optional - defaults to provider-specific endpoint)
    #[arg(long, env = "MODEL_LIST_ROUTE")]
    pub(crate) model_list_route: Option<String>,

    /// Model API route for chat/inference requests (optional - defaults to provider-specific endpoint)
    #[arg(long, env = "MODEL_CHAT_ROUTE")]
    pub(crate) model_chat_route: Option<String>,

    /// Prover type to use for generating proofs.
    /// - direct: passthrough without proving (for testing)
    /// - proxy: connect through attestation proxy server
    /// - tls-single: single TLS session, one proof at end
    /// - tls-per-message: fresh TLS per message, proof per message
    #[arg(
        long,
        env = "PROVER",
        value_parser = parse_prover_kind,
        default_value = DEFAULT_PROVER
    )]
    pub(crate) prover: ProverKind,

    /// Proxy configuration (only used with proxy prover)
    #[command(flatten)]
    pub(crate) proxy: ProxyArgs,

    /// Notary configuration (only used with TLS provers)
    #[command(flatten)]
    pub(crate) notary: NotaryArgs,
}

fn parse_network_setting(s: &str) -> Result<NetworkSetting, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        // primary names
        "latency" => Ok(NetworkSetting::Latency),
        "bandwidth" => Ok(NetworkSetting::Bandwidth),
        // handy aliases
        "throughput" | "tp" => Ok(NetworkSetting::Bandwidth),
        "bw" => Ok(NetworkSetting::Bandwidth),
        "lt" | "low-latency" => Ok(NetworkSetting::Latency),
        other => Err(format!(
            "invalid NETWORK_OPTIMIZATION '{}'; expected one of: latency, bandwidth (aliases: throughput,tp,bw,lt,low-latency)",
            other
        )),
    }
}

fn parse_prover_kind(s: &str) -> Result<ProverKind, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        // New names
        "direct" | "passthrough" | "none" => Ok(ProverKind::Direct),
        "proxy" => Ok(ProverKind::Proxy),
        "tls-single" | "tls-single-shot" => Ok(ProverKind::TlsSingleShot),
        "tls-per-message" | "tls-multi" => Ok(ProverKind::TlsPerMessage),
        // Backwards-compatible aliases for old --session-mode values
        "single" => Ok(ProverKind::TlsSingleShot),
        "multi" => Ok(ProverKind::TlsPerMessage),
        other => Err(format!(
            "invalid PROVER '{}'; expected one of: direct, proxy, tls-single, tls-per-message (aliases: single, multi)",
            other
        )),
    }
}

fn parse_sig_alg(s: &str) -> Result<NotarySignature, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "secp256k1" | "k256" => Ok(NotarySignature::Secp256k1),
        "secp256k1eth" | "eth" => Ok(NotarySignature::Secp256k1Eth),
        other => Err(format!(
            "invalid NOTARY_SIG_ALG '{other}'; expected secp256k1 or secp256k1eth"
        )),
    }
}

fn parse_notary_type(s: &str) -> Result<NotaryMode, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "remote" | "remote_tls" => Ok(NotaryMode::RemoteTLS),
        "remote_non_tls" => Ok(NotaryMode::RemoteNonTLS),
        "ephemeral" => Ok(NotaryMode::Ephemeral),
        other => Err(format!(
            "invalid NOTARY_TYPE '{}'; expected one of: remote, remote_non_tls, ephemeral",
            other
        )),
    }
}

#[derive(Args)]
pub(crate) struct VerifyArgs {
    /// Path to the generated proof to verify (optional)
    #[arg(
        value_hint = ValueHint::FilePath,
    )]
    pub(crate) proof_path: Option<PathBuf>,
    /// Flag to by default accepts the key used in the proof
    /// WARNING: this is insecure and should only be used for testing purposes.
    #[arg(
        long,
        env = "ACCEPT_KEY",
        default_value_t = false,
        hide = true // Hide this option from the help output
    )]
    pub(crate) accept_key: bool,
    /// Trusted notary key(s), compressed secp256k1 hex (repeatable). The proof
    /// must be signed by one of them; no interactive confirmation is asked.
    #[arg(long = "expect-key", env = "EXPECT_NOTARY_KEYS", value_delimiter = ',')]
    pub(crate) expect_keys: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Parser)]
    struct N {
        #[command(flatten)]
        n: NotaryArgs,
    }

    fn parse(args: &[&str]) -> Result<NotaryArgs, clap::Error> {
        N::try_parse_from(std::iter::once("x").chain(args.iter().copied())).map(|n| n.n)
    }

    /// Plaintext to the notary is its own flag; --insecure-test-notary (the
    /// agent's test-key flag) is not one of the CLI's and never implies it.
    #[test]
    fn plaintext_notary_needs_its_own_flag() {
        let base = [
            "--notary-type",
            "remote_non_tls",
            "--guard-session",
            "31337:0x00000000000000000000000000000000000a11ce:7",
            "--guard-host-key-env",
            "GUARD_TEST_UNSET_HOST_KEY_ENV",
        ];
        let e = NotaryConfig::try_from(parse(&base).unwrap()).unwrap_err();
        assert!(
            format!("{e:#}").contains("--allow-plaintext-notary allows it"),
            "{e:#}"
        );

        let mut with_insecure = base.to_vec();
        with_insecure.push("--insecure-test-notary");
        assert!(parse(&with_insecure).is_err());

        // With the flag the TLS refusal is gone (it then needs the host key).
        let mut with_flag = base.to_vec();
        with_flag.push("--allow-plaintext-notary");
        let e = NotaryConfig::try_from(parse(&with_flag).unwrap()).unwrap_err();
        assert!(!format!("{e:#}").contains("needs TLS"), "{e:#}");
    }
}
