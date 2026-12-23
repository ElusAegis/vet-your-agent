//! A local drand beacon for demos and tests (session label v1.2, spec H):
//! drand's quicknet scheme (`bls-unchained-g1-rfc9380`) with a TEST secret
//! key, serving drand's HTTP API:
//!
//!   GET /info            chain info {public_key, period, genesis_time, hash, schemeID, metadata}
//!   GET /public/latest   the latest round {round, randomness, signature}
//!   GET /public/<round>  that round (404 before it is due)
//!
//! and all of it under /<chain hash> too, as drand's relays do.
//!
//! Anyone who knows the secret can sign any round: never use it where the
//! real quicknet (https://api.drand.sh/52db9ba7...) is reachable.

use ai_passport::session_label::drand::{LocalBeacon, LOCAL_TEST_SECRET};
use ai_passport::session_label::unix_now;
use anyhow::{Context, Result};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(
    name = "drand-local",
    about = "Local drand beacon (quicknet scheme, TEST key)"
)]
struct Args {
    /// Address to serve the drand HTTP API on
    #[arg(long, default_value = "127.0.0.1:8081")]
    listen: String,

    /// 32-byte hex seed of the BLS test secret key (default 0x44..44)
    #[arg(long)]
    secret_hex: Option<String>,

    /// Seconds between rounds
    #[arg(long, default_value_t = 3)]
    period: u64,

    /// Unix time of round 1 (default: now - 10 periods)
    #[arg(long)]
    genesis: Option<u64>,

    /// Also write the chain info JSON here (for `--drand-chain`)
    #[arg(long)]
    write_info: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();
    let secret = match &args.secret_hex {
        Some(h) => {
            let mut k = [0u8; 32];
            hex::decode_to_slice(h.trim().trim_start_matches("0x"), &mut k)
                .context("--secret-hex must be 32 bytes of hex")?;
            k
        }
        None => LOCAL_TEST_SECRET,
    };
    let genesis = args
        .genesis
        .unwrap_or_else(|| unix_now() - 10 * args.period);
    let beacon = Arc::new(LocalBeacon::new(&secret, genesis, args.period)?);
    if let Some(p) = &args.write_info {
        std::fs::write(p, serde_json::to_string_pretty(&beacon.info)?)
            .with_context(|| format!("writing {}", p.display()))?;
    }
    let listener = tokio::net::TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("--listen {}", args.listen))?;
    warn!("drand-local signs with a TEST key: anyone who knows it can forge rounds (local demos only)");
    info!(
        "drand-local on http://{} chain {} (period {} s, genesis {}, public key {})",
        listener.local_addr()?,
        beacon.info.hash,
        beacon.info.period,
        beacon.info.genesis_time,
        beacon.info.public_key
    );
    let api = Router::new()
        .route("/info", get(info_h))
        .route("/public/latest", get(latest))
        .route("/public/{round}", get(round));
    let app = api
        .clone()
        .nest(&format!("/{}", beacon.info.hash), api)
        .with_state(beacon);
    axum::serve(listener, app).await?;
    Ok(())
}

type St = State<Arc<LocalBeacon>>;

fn not_found(msg: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({"error": msg})),
    )
        .into_response()
}

async fn info_h(State(b): St) -> Response {
    Json(b.info.clone()).into_response()
}

async fn latest(State(b): St) -> Response {
    match b.latest_at(unix_now()) {
        Some(r) => Json(r).into_response(),
        None => not_found("before genesis"),
    }
}

async fn round(State(b): St, Path(r): Path<String>) -> Response {
    let Ok(r) = r.parse::<u64>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "round must be a u64"})),
        )
            .into_response();
    };
    if r == 0 || r > b.info.round_at(unix_now()) {
        return not_found("round not yet available");
    }
    Json(b.beacon(r)).into_response()
}
