//! The command line.

use ai_passport::notary::{
    NotarySignature, DEFAULT_MAX_STREAMS, DEFAULT_SETUP_TIMEOUT, MAX_STREAMS_LIMIT,
};
use clap::{value_parser, Parser, ValueEnum};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum SigAlg {
    /// ECDSA secp256k1 over SHA-256 (tlsn default)
    Secp256k1,
    /// ECDSA secp256k1 over Keccak-256, r||s||v; verifiable with Solidity ecrecover
    Secp256k1eth,
}

impl From<SigAlg> for NotarySignature {
    fn from(alg: SigAlg) -> Self {
        match alg {
            SigAlg::Secp256k1 => Self::Secp256k1,
            SigAlg::Secp256k1eth => Self::Secp256k1Eth,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "notary",
    about = "TLSNotary notary (verifier + attestation signer)"
)]
pub struct Args {
    /// Address to listen on; 0.0.0.0 for provers on other machines
    #[arg(long, env = "NOTARY_LISTEN", default_value = "127.0.0.1")]
    pub listen: String,

    /// TCP port to listen on
    #[arg(long, env = "NOTARY_PORT", default_value_t = 7047)]
    pub port: u16,

    /// PKCS#8 PEM secp256k1 signing key (required unless --insecure-test-key)
    #[arg(
        long,
        env = "NOTARY_SIGNING_KEY",
        required_unless_present = "insecure_test_key"
    )]
    pub signing_key: Option<PathBuf>,

    /// Sign with TLSNotary's PUBLIC test fixture key (notary/notary/notary.key).
    /// Anyone can forge attestations under it: tests and local demos only.
    #[arg(long, conflicts_with = "signing_key")]
    pub insecure_test_key: bool,

    /// Attestation signature algorithms to accept (the prover chooses one)
    #[arg(long, env = "NOTARY_SIG_ALGS", value_enum, value_delimiter = ',', default_values_t = [SigAlg::Secp256k1, SigAlg::Secp256k1eth])]
    pub sig_alg: Vec<SigAlg>,

    /// Maximum bytes the prover may send per session
    #[arg(long, env = "NOTARY_MAX_SENT", default_value_t = 64 * 1024)]
    pub max_sent: usize,

    /// Maximum bytes the prover may receive per session
    #[arg(long, env = "NOTARY_MAX_RECV", default_value_t = 64 * 1024)]
    pub max_recv: usize,

    /// Live streams accepted per session (512 to 4096); one more ends the
    /// session. A slow notary holds up to about 2350 at once; each can buffer
    /// 256 KiB
    #[arg(long, env = "NOTARY_MAX_STREAMS", default_value_t = DEFAULT_MAX_STREAMS, value_parser = parse_max_streams)]
    pub max_streams: usize,

    /// How long a prover may take from its connection to the end of the MPC
    /// set-up, in seconds; the larger step limit of an AID (time.firstCommitSecs,
    /// time.nextCommitSecs) is always enough
    #[arg(long, env = "NOTARY_SETUP_TIMEOUT_SECS", default_value_t = DEFAULT_SETUP_TIMEOUT.as_secs(), value_parser = value_parser!(u64).range(1..))]
    pub setup_timeout_secs: u64,

    /// How long a session may take, in seconds, including the set-up and the
    /// server's replies; a session past it fails
    #[arg(long, env = "NOTARY_SESSION_TIMEOUT_SECS", default_value_t = 300, value_parser = value_parser!(u64).range(1..))]
    pub session_timeout_secs: u64,

    /// TLS certificate chain (PEM). Enables TLS together with --tls-key.
    #[arg(long, env = "NOTARY_TLS_CERT", requires = "tls_key")]
    pub tls_cert: Option<PathBuf>,

    /// TLS private key (PEM)
    #[arg(long, env = "NOTARY_TLS_KEY", requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,

    /// Connections served at once; one more is closed at once. The memory of
    /// one session, times this number, must fit in RAM: docs/CLI.md
    #[arg(long, env = "NOTARY_MAX_CONNECTIONS", default_value_t = 8, value_parser = value_parser!(u32).range(1..))]
    pub max_connections: u32,

    /// Connections one peer may hold at once: an IPv4 address, or an IPv6 /64
    #[arg(long, env = "NOTARY_MAX_CONNECTIONS_PER_IP", default_value_t = 4, value_parser = value_parser!(u32).range(1..))]
    pub max_connections_per_ip: u32,

    /// How long a new connection may take to finish the TLS handshake, in ms
    #[arg(long, env = "NOTARY_HANDSHAKE_TIMEOUT_MS", default_value_t = 10_000)]
    pub handshake_timeout_ms: u64,
}

/// Smallest --max-streams.
const MIN_MAX_STREAMS: usize = 512;

fn parse_max_streams(value: &str) -> Result<usize, String> {
    let streams: usize = value.parse().map_err(|e| format!("{e}"))?;
    if !(MIN_MAX_STREAMS..=MAX_STREAMS_LIMIT).contains(&streams) {
        return Err(format!(
            "{streams} is not in {MIN_MAX_STREAMS}..={MAX_STREAMS_LIMIT}"
        ));
    }
    Ok(streams)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_must_be_named_and_streams_are_bounded() {
        let parse = |args: &[&str]| Args::try_parse_from([&["notary"], args].concat());
        // The environment may name a key: only the exclusive pair is checked here.
        assert!(parse(&["--insecure-test-key", "--signing-key", "k.pem"]).is_err());
        let args = parse(&["--signing-key", "k.pem", "--max-streams", "512"]).unwrap();
        assert_eq!(args.max_streams, 512);
        assert!(parse(&["--signing-key", "k.pem", "--max-streams", "511"]).is_err());
        assert!(parse(&["--signing-key", "k.pem", "--tls-cert", "c.pem"]).is_err());
    }
}
