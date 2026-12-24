//! Standalone TLSNotary notary for the `ai-passport` CLI and the agent.
//!
//! tlsn >= v0.1.0-alpha.13 no longer ships `notary-server`; this binary runs the
//! verifier-as-notary from `ai_passport::notary` behind a TCP (optionally TLS)
//! listener. Use it with `ai-passport prove --notary-type remote_non_tls`
//! (or `remote` when `--tls-cert/--tls-key` are given). It is a notary of the
//! unmodified TLSNotary release: it knows nothing of what its provers run.

mod args;
mod limits;

use ai_passport::notary::{notarize, root_store, NotaryPolicy};
use anyhow::{Context, Result};
use args::Args;
use clap::Parser;
use k256::{pkcs8::DecodePrivateKey, SecretKey};
use limits::Places;
use std::{path::Path, sync::Arc, time::Duration};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::{error, info, warn};

/// TLSNotary's public test fixture key, only with `--insecure-test-key`.
const TEST_KEY_PEM: &str = include_str!("../notary/notary.key");

/// Pause after a failed accept (e.g. EMFILE: out of file descriptors) before
/// accepting again, so the loop neither dies nor spins.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();
    let key = signing_key(args.signing_key.as_deref())?;
    let notary = Arc::new(Notary::new(&args, &key)?);
    let places = Places::new(
        args.max_connections as usize,
        args.max_connections_per_ip as usize,
    );
    let listener = TcpListener::bind((args.listen.as_str(), args.port))
        .await
        .with_context(|| format!("listening on {}:{}", args.listen, args.port))?;
    info!(
        "notary listening on {} (tls: {}, sig: {:?}, pubkey: 0x{})",
        listener.local_addr()?,
        notary.tls.is_some(),
        args.sig_alg,
        hex::encode(key.public_key().to_sec1_bytes())
    );

    // Nothing a client does may end this loop.
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(connection) => connection,
            Err(e) => {
                error!("accept failed: {e}; retrying in {ACCEPT_BACKOFF:?}");
                sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        let place = match places.take(peer.ip()) {
            Ok(place) => place,
            Err(why) => {
                warn!("no place left ({why:?}): closing {peer}");
                continue;
            }
        };
        let notary = notary.clone();
        tokio::spawn(async move {
            info!("{peer}: notarization started");
            match notary.serve(tcp).await {
                Ok(()) => info!("{peer}: attestation issued"),
                Err(e) => error!("{peer}: notarization failed: {e:#}"),
            }
            drop(place);
        });
    }
}

struct Notary {
    policy: NotaryPolicy,
    tls: Option<TlsAcceptor>,
    handshake_timeout: Duration,
}

impl Notary {
    fn new(args: &Args, key: &SecretKey) -> Result<Self> {
        Ok(Self {
            policy: NotaryPolicy {
                max_sent_data: args.max_sent,
                max_recv_data: args.max_recv,
                signing_key: key.to_bytes().into(),
                signatures: args.sig_alg.iter().map(|a| (*a).into()).collect(),
                root_store: root_store()?,
                max_streams: args.max_streams,
                setup_timeout: Duration::from_secs(args.setup_timeout_secs),
                session_timeout: Duration::from_secs(args.session_timeout_secs),
            },
            tls: match (&args.tls_cert, &args.tls_key) {
                (Some(cert), Some(key)) => Some(tls_acceptor(cert, key)?),
                _ => None,
            },
            handshake_timeout: Duration::from_millis(args.handshake_timeout_ms),
        })
    }

    /// One connection: the TLS handshake, if there is one, then one notarization.
    async fn serve(&self, tcp: TcpStream) -> Result<()> {
        tcp.set_nodelay(true).context("set_nodelay")?;
        let Some(tls) = &self.tls else {
            return notarize(tcp.compat(), &self.policy).await;
        };
        let stream = timeout(self.handshake_timeout, tls.accept(tcp))
            .await
            .with_context(|| format!("no TLS handshake within {:?}", self.handshake_timeout))?
            .context("TLS handshake")?;
        notarize(stream.compat(), &self.policy).await
    }
}

/// The key in this PKCS#8 PEM file, or without one the public test key.
fn signing_key(path: Option<&Path>) -> Result<SecretKey> {
    let pem = match path {
        Some(path) => {
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?
        }
        None => {
            warn!("using the PUBLIC TLSNotary test key (--insecure-test-key): attestations are forgeable");
            TEST_KEY_PEM.to_string()
        }
    };
    SecretKey::from_pkcs8_pem(&pem).context("the signing key is not a PKCS#8 PEM secp256k1 key")
}

fn tls_acceptor(cert: &Path, key: &Path) -> Result<TlsAcceptor> {
    let read =
        |path: &Path| std::fs::read(path).with_context(|| format!("reading {}", path.display()));
    let certs = rustls_pemfile::certs(&mut read(cert)?.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing {}", cert.display()))?;
    let key = rustls_pemfile::private_key(&mut read(key)?.as_slice())
        .with_context(|| format!("parsing {}", key.display()))?
        .with_context(|| format!("no private key in {}", key.display()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}
