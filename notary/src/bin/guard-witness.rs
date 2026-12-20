//! `guard-witness`: one witness of a GUARD session-label v1.3 witness
//! coalition (guard `docs/session-witness-spec.md`).
//!
//! The account's notary sends it each admission attempt before it admits a
//! session (`POST /v1/witness` with the host-signed SessionRequest and the
//! notary's startedAt, drand round and nonce). The witness checks the request
//! like the notary does (host signature and expiry; over RPC: the account's
//! sessionPolicy() names this notary and host, witnessPolicy() lists this
//! witness, not paused, slot == nextSlot; the drand round verifies under the
//! pinned chain and is fresh at startedAt; startedAt within 15 s of its
//! clock), then COUNTS it: its per-label counter goes up by one, the count is
//! appended to its log and fsync'ed, and it answers with an EIP-712
//! `SessionWitness` ack carrying the count and its share. It never refuses to
//! count a valid request; the public feed of counts is the evidence:
//!
//!   GET /v1/witness/<chainId>/<account>/<slot>   every ack for the label, newest first
//!   GET /v1/witness?chainId=..&account=0x..[&limit=..]   newest first (max 1000)
//!   GET /v1/stats
//!
//! Production witnesses belong behind TLS: whoever sees a host's signed
//! request can ask the witnesses first and make the notary's attempt count 2
//! (a liveness attack on that slot, nothing more).

use ai_passport::session_label::witness::{
    share_secret, WitnessReply, MAX_REQUEST_BYTES, WITNESS_FEED_MAX,
};
use ai_passport::session_label::{
    hex0x, parse_address, ChainInfo, ChainView, RpcChainView, SessionLabel, SessionSigner, Witness,
    WitnessLog, WitnessRequest,
};
use anyhow::{Context, Result};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(
    name = "guard-witness",
    about = "GUARD session-label witness: public per-label request counters"
)]
struct Args {
    /// Address to listen on (HTTP)
    #[arg(long, env = "GUARD_WITNESS_LISTEN", default_value = "127.0.0.1:7060")]
    listen: String,
    /// The witness's secp256k1 key: 0x-hex, or @path to a file holding it
    /// (its Ethereum address is the one the accounts list). The share secret
    /// is derived from it.
    #[arg(long, env = "GUARD_WITNESS_KEY")]
    key: String,
    /// Append-only log of counted requests (fsync'ed; SAFETY-CRITICAL: never
    /// roll it back or share it between processes)
    #[arg(long, env = "GUARD_WITNESS_LOG")]
    log: PathBuf,
    /// JSON-RPC endpoint of the accounts' chain
    #[arg(long, env = "GUARD_WITNESS_RPC")]
    rpc: String,
    /// drand chain info JSON (drand's /info) the notaries admit on
    #[arg(long, env = "GUARD_WITNESS_DRAND_CHAIN")]
    drand_chain: PathBuf,
    /// TESTS AND DEMOS ONLY: accept the public local test beacon
    #[arg(long)]
    allow_test_beacon: bool,
    /// Refuse a round older than this at startedAt (default: 2 drand periods)
    #[arg(long)]
    max_round_age_secs: Option<u64>,
}

#[derive(Clone)]
struct St {
    w: Arc<Witness>,
    slots: Arc<Semaphore>,
    refused: Arc<AtomicU64>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let a = Args::parse();
    let key_hex = match a.key.strip_prefix('@') {
        Some(p) => std::fs::read_to_string(p).with_context(|| format!("reading {p}"))?,
        None => a.key.clone(),
    };
    let mut sk = [0u8; 32];
    hex::decode_to_slice(key_hex.trim().trim_start_matches("0x"), &mut sk)
        .context("--key must be 32 bytes of hex")?;
    let signer = Arc::new(SessionSigner::new(&sk)?);
    let secret = share_secret(&sk);
    let info = ChainInfo::from_file(&a.drand_chain)?;
    info.check_test_beacon(a.allow_test_beacon, "--allow-test-beacon")?;
    let chain = RpcChainView::new(&a.rpc)?;
    let chain_id = chain
        .chain_id()
        .await
        .with_context(|| format!("--rpc {}", a.rpc))?;
    let log = Arc::new(WitnessLog::open(&a.log, signer.address)?);
    let mut w = Witness::new(
        log.clone(),
        signer.clone(),
        secret,
        Arc::new(chain),
        chain_id,
        info,
    );
    if let Some(s) = a.max_round_age_secs {
        w = w.with_max_round_age(s);
    }
    let st = St {
        w: Arc::new(w),
        slots: Arc::new(Semaphore::new(64)),
        refused: Arc::new(AtomicU64::new(0)),
    };
    let app = Router::new()
        .route("/v1/witness", post(witness).get(list))
        .route("/v1/witness/{chain_id}/{account}/{slot}", get(one))
        .route("/v1/stats", get(stats))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(10),
        ))
        .with_state(st);
    let listener = tokio::net::TcpListener::bind(&a.listen)
        .await
        .with_context(|| format!("--listen {}", a.listen))?;
    info!(
        "witness {} listening on http://{} (chain {chain_id} via {}, log {} with {} ack(s))",
        hex0x(&signer.address),
        listener.local_addr()?,
        a.rpc,
        a.log.display(),
        log.len()
    );
    axum::serve(listener, app).await?;
    Ok(())
}

fn bad(code: StatusCode, msg: String) -> Response {
    (code, Json(serde_json::json!({"error": msg}))).into_response()
}

/// POST /v1/witness: count the request and return the signed ack.
async fn witness(State(st): State<St>, Json(req): Json<WitnessRequest>) -> Response {
    let Ok(_p) = st.slots.try_acquire() else {
        return bad(
            StatusCode::SERVICE_UNAVAILABLE,
            "witness busy, retry".into(),
        );
    };
    let label = req.request.label();
    match st.w.handle(&req).await {
        Ok(ack) => {
            info!(
                "counted {label} for notary {} (startedAt {}, round {}): count {}",
                hex0x(&req.notary),
                req.started_at,
                req.drand_round,
                ack.count
            );
            Json(WitnessReply {
                ok: true,
                ack: Some(ack),
                error: None,
            })
            .into_response()
        }
        Err(e) => {
            st.refused.fetch_add(1, Ordering::Relaxed);
            warn!("refused {label}: {e:#}");
            Json(WitnessReply {
                ok: false,
                ack: None,
                error: Some(format!("{e:#}")),
            })
            .into_response()
        }
    }
}

/// GET /v1/witness?chainId=..&account=0x..[&limit=..]
async fn list(State(st): State<St>, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(Ok(chain_id)) = q.get("chainId").map(|c| c.parse::<u64>()) else {
        return bad(StatusCode::BAD_REQUEST, "chainId (u64) is required".into());
    };
    let account = match q.get("account").map(|a| parse_address(a)) {
        Some(Ok(a)) => a,
        _ => return bad(StatusCode::BAD_REQUEST, "account is required".into()),
    };
    let limit = match q.get("limit").map(|v| v.parse::<usize>()) {
        None => WITNESS_FEED_MAX,
        Some(Ok(v)) if (1..=WITNESS_FEED_MAX).contains(&v) => v,
        _ => {
            return bad(
                StatusCode::BAD_REQUEST,
                format!("limit must be 1..={WITNESS_FEED_MAX}"),
            )
        }
    };
    Json(st.w.log.recent(chain_id, &account, limit)).into_response()
}

/// GET /v1/witness/<chainId>/<account>/<slot>: every ack for the label, newest first.
async fn one(State(st): State<St>, Path((c, a, n)): Path<(String, String, String)>) -> Response {
    match format!("{c}:{a}:{n}").parse::<SessionLabel>() {
        Ok(l) => Json(st.w.log.acks_for(&l)).into_response(),
        Err(e) => bad(StatusCode::BAD_REQUEST, format!("{e:#}")),
    }
}

async fn stats(State(st): State<St>) -> Response {
    Json(serde_json::json!({
        "witness": hex0x(&st.w.signer.address),
        "chainId": st.w.chain_id,
        "acks": st.w.log.len(),
        "refused": st.refused.load(Ordering::Relaxed),
        "maxSkewSecs": ai_passport::session_label::witness::WITNESS_MAX_SKEW,
    }))
    .into_response()
}
