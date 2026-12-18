//! Standalone TLSNotary notary for the `ai-passport` CLI.
//!
//! tlsn >= v0.1.0-alpha.13 no longer ships `notary-server`; this binary runs the
//! verifier-as-notary from `ai_passport::notary` behind a TCP (optionally TLS)
//! listener. Use it with `ai-passport prove --notary-type remote_non_tls`
//! (or `remote` when `--tls-cert/--tls-key` are given).

use ai_passport::notary::{notarize, root_store, NotaryPolicy, NotarySignature};
use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use k256::{pkcs8::DecodePrivateKey, SecretKey};
use std::{path::PathBuf, sync::Arc};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::{error, info, warn};

/// TLSNotary's public test fixture key, only with `--insecure-test-key`.
const TEST_KEY_PEM: &str = include_str!("../notary/notary.key");

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SigAlg {
    /// ECDSA secp256k1 over SHA-256 (tlsn default)
    Secp256k1,
    /// ECDSA secp256k1 over Keccak-256, r||s||v; verifiable with Solidity ecrecover
    Secp256k1eth,
}

#[derive(Parser, Debug)]
#[command(
    name = "notary",
    about = "TLSNotary notary (verifier + attestation signer)"
)]
struct Args {
    /// Address to listen on
    #[arg(long, env = "NOTARY_LISTEN", default_value = "0.0.0.0")]
    listen: String,

    /// TCP port to listen on
    #[arg(long, env = "NOTARY_PORT", default_value_t = 7047)]
    port: u16,

    /// PKCS#8 PEM secp256k1 signing key (required unless --insecure-test-key)
    #[arg(
        long,
        env = "NOTARY_SIGNING_KEY",
        required_unless_present = "insecure_test_key"
    )]
    signing_key: Option<PathBuf>,

    /// Sign with TLSNotary's PUBLIC test fixture key (notary/notary/notary.key).
    /// Anyone can forge attestations under it: tests and local demos only.
    #[arg(long, conflicts_with = "signing_key")]
    insecure_test_key: bool,

    /// Attestation signature algorithms to accept (the prover chooses one)
    #[arg(long, env = "NOTARY_SIG_ALGS", value_enum, value_delimiter = ',', default_values_t = [SigAlg::Secp256k1, SigAlg::Secp256k1eth])]
    sig_alg: Vec<SigAlg>,

    /// Maximum bytes the prover may send per session
    #[arg(long, env = "NOTARY_MAX_SENT", default_value_t = 64 * 1024)]
    max_sent: usize,

    /// Maximum bytes the prover may receive per session
    #[arg(long, env = "NOTARY_MAX_RECV", default_value_t = 64 * 1024)]
    max_recv: usize,

    /// TLS certificate chain (PEM). Enables TLS together with --tls-key.
    #[arg(long, env = "NOTARY_TLS_CERT", requires = "tls_key")]
    tls_cert: Option<PathBuf>,

    /// TLS private key (PEM)
    #[arg(long, env = "NOTARY_TLS_KEY", requires = "tls_cert")]
    tls_key: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();

    let pem = match &args.signing_key {
        Some(path) => {
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?
        }
        None => {
            warn!("using the PUBLIC TLSNotary test key (--insecure-test-key): attestations are forgeable");
            TEST_KEY_PEM.to_string()
        }
    };
    let key = SecretKey::from_pkcs8_pem(&pem).context("parsing signing key")?;
    let pubkey = key.public_key().to_sec1_bytes();

    let policy = Arc::new(NotaryPolicy {
        max_sent_data: args.max_sent,
        max_recv_data: args.max_recv,
        signing_key: key.to_bytes().into(),
        signatures: args
            .sig_alg
            .iter()
            .map(|a| match a {
                SigAlg::Secp256k1 => NotarySignature::Secp256k1,
                SigAlg::Secp256k1eth => NotarySignature::Secp256k1Eth,
            })
            .collect(),
        root_store: root_store()?,
    });

    let acceptor = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Some(tls_acceptor(cert, key)?),
        _ => None,
    };

    let listener = TcpListener::bind((args.listen.as_str(), args.port)).await?;
    info!(
        "notary listening on {}:{} (tls: {}, sig: {:?}, pubkey: 0x{})",
        args.listen,
        args.port,
        acceptor.is_some(),
        args.sig_alg,
        to_hex(&pubkey)
    );

    loop {
        let (tcp, peer) = listener.accept().await?;
        tcp.set_nodelay(true)?;
        let policy = policy.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            info!("notarization started for {peer}");
            let res = match acceptor {
                Some(acceptor) => match acceptor.accept(tcp).await {
                    Ok(tls) => notarize(tls.compat(), &policy).await,
                    Err(e) => Err(e.into()),
                },
                None => notarize(tcp.compat(), &policy).await,
            };
            match res {
                Ok(()) => info!("notarization finished for {peer}"),
                Err(e) => error!("notarization failed for {peer}: {e:#}"),
            }
        });
    }
}

fn tls_acceptor(cert: &PathBuf, key: &PathBuf) -> Result<TlsAcceptor> {
    let certs = rustls_pemfile::certs(&mut std::fs::read(cert)?.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .context("parsing TLS certificate")?;
    let key = rustls_pemfile::private_key(&mut std::fs::read(key)?.as_slice())?
        .context("no private key in TLS key file")?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("aws-lc-rs supports the default TLS versions")
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
