//! Standalone TLSNotary notary for the `ai-passport` CLI.
//!
//! tlsn >= v0.1.0-alpha.13 no longer ships `notary-server`; this binary runs the
//! verifier-as-notary from `ai_passport::notary` behind a TCP (optionally TLS)
//! listener. Use it with `ai-passport prove --notary-type remote_non_tls`
//! (or `remote` when `--tls-cert/--tls-key` are given).

use ai_passport::notary::{notarize, root_store, NotaryPolicy, NotarySignature};
use ai_passport::session_label::{
    parse_address, Admission, ChainView, RpcChainView, SessionLabel, SessionLog, SessionSigner,
};
use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use k256::{pkcs8::DecodePrivateKey, SecretKey};
use std::{path::PathBuf, sync::Arc, time::Duration};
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

    /// GUARD session label v1.1: admit at most one session per
    /// (chainId, account, slot), only for the account's host and only for its
    /// current slot. Every stream must start with a host-signed GRD1 preamble.
    /// Admissions are appended to this JSON-lines log, fsync'ed before
    /// replying, and reloaded on start. SAFETY-CRITICAL STATE: one notary
    /// process per log (exclusively locked), never roll it back.
    #[arg(long, env = "NOTARY_SESSION_LOG", requires = "session_rpc")]
    session_log: Option<PathBuf>,

    /// JSON-RPC endpoint of the chain the GUARD accounts live on (required
    /// with --session-log): sessionPolicy(), paused() and nextSlot() are read
    /// with eth_call before each admission
    #[arg(long, env = "NOTARY_SESSION_RPC", requires = "session_log")]
    session_rpc: Option<String>,

    /// Serve the public feed of session starts over HTTP on this address
    /// (e.g. 127.0.0.1:7050): GET /sessions?chainId=..&account=0x..,
    /// GET /sessions/<chainId>/<account>/<slot>, GET /stats. Watchers need it
    /// to report a withheld start.
    #[arg(long, env = "NOTARY_SESSION_FEED", requires = "session_log")]
    session_feed: Option<String>,
}

/// How long a feed request may take.
const FEED_TIMEOUT: Duration = Duration::from_secs(10);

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

    let guard = match (&args.session_log, &args.session_rpc) {
        (Some(path), Some(rpc)) => {
            let signer = SessionSigner::new(&policy.signing_key)?;
            let chain = RpcChainView::new(rpc)?;
            let chain_id = chain
                .chain_id()
                .await
                .with_context(|| format!("--session-rpc {rpc}"))?;
            let log = SessionLog::open(path, signer.address)?;
            info!(
                "session log {} ({} started label(s)), chain {chain_id} via {rpc}, SessionStart signer 0x{}",
                path.display(),
                log.len(),
                to_hex(&signer.address)
            );
            Some(Arc::new(Admission::new(
                Arc::new(log),
                Arc::new(signer),
                Arc::new(chain),
                chain_id,
            )))
        }
        _ => None,
    };

    if let (Some(addr), Some(adm)) = (&args.session_feed, &guard) {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("--session-feed {addr}"))?;
        info!("session feed on http://{}", listener.local_addr()?);
        let app = feed::router(adm.clone());
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                error!("session feed stopped: {e}");
            }
        });
    }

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
        let guard = guard.clone();
        tokio::spawn(async move {
            info!("notarization started for {peer}");
            let peer = peer.to_string();
            let res = match acceptor {
                Some(acceptor) => match acceptor.accept(tcp).await {
                    Ok(tls) => serve(tls.compat(), &policy, guard.as_ref(), &peer).await,
                    Err(e) => Err(e.into()),
                },
                None => serve(tcp.compat(), &policy, guard.as_ref(), &peer).await,
            };
            match res {
                Ok(()) => info!("notarization finished for {peer}"),
                Err(e) => error!("notarization failed for {peer}: {e:#}"),
            }
        });
    }
}

/// With `--session-log`, admit the GRD1 label first and attest it.
async fn serve<S: ai_passport::notary::NotaryIo>(
    mut io: S,
    policy: &NotaryPolicy,
    guard: Option<&Arc<Admission>>,
    peer: &str,
) -> Result<()> {
    let extension = match guard {
        None => None,
        Some(adm) => {
            // Only reading the preamble is under a timeout (inside serve).
            let start = adm.serve(&mut io, peer).await?;
            info!("session admitted for {peer}: {}", start.started);
            Some(start.started.extension())
        }
    };
    notarize(io, policy, extension).await
}

/// The public feed of session starts (spec v1.1 D).
mod feed {
    use super::*;
    use axum::extract::{Path, Query, State};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    use axum::{Json, Router};
    use std::collections::HashMap;

    type St = State<Arc<Admission>>;

    pub fn router(adm: Arc<Admission>) -> Router {
        Router::new()
            .route("/sessions", get(list))
            .route("/sessions/{chain_id}/{account}/{slot}", get(one))
            .route("/stats", get(stats))
            .layer(tower_http::timeout::TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                FEED_TIMEOUT,
            ))
            .with_state(adm)
    }

    fn bad(msg: String) -> Response {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": msg})),
        )
            .into_response()
    }

    /// GET /sessions?chainId=..&account=0x.. -> every start, newest last.
    async fn list(State(adm): St, Query(q): Query<HashMap<String, String>>) -> Response {
        let chain_id = match q.get("chainId").map(|c| c.parse::<u64>()) {
            Some(Ok(c)) => c,
            _ => return bad("chainId (u64) is required".into()),
        };
        let account = match q.get("account").map(|a| parse_address(a)) {
            Some(Ok(a)) => a,
            Some(Err(e)) => return bad(format!("{e:#}")),
            None => return bad("account is required".into()),
        };
        Json(adm.log.starts_for(chain_id, &account)).into_response()
    }

    /// GET /sessions/<chainId>/<account>/<slot> -> the start, or 404.
    async fn one(State(adm): St, Path((c, a, n)): Path<(String, String, String)>) -> Response {
        let label: SessionLabel = match format!("{c}:{a}:{n}").parse() {
            Ok(l) => l,
            Err(e) => return bad(format!("{e:#}")),
        };
        match adm.log.get(&label) {
            Some(s) => Json(s).into_response(),
            None => (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "not started"})),
            )
                .into_response(),
        }
    }

    /// GET /stats -> {"chainId", "notary", "starts", "refused"}.
    async fn stats(State(adm): St) -> Response {
        Json(serde_json::json!({
            "chainId": adm.chain_id,
            "notary": format!("0x{}", to_hex(&adm.signer.address)),
            "starts": adm.log.len(),
            "refused": adm.refused(),
        }))
        .into_response()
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
