//! `guard-witness`: one witness of a GUARD session-label v1.3 witness
//! coalition (guard `docs/session-witness-spec.md`).
//!
//! The account's notary sends it each admission attempt before it admits a
//! session (`POST /v1/witness` with the host-signed SessionRequest, the
//! notary's startedAt, drand round and nonce, and the notary's EIP-712
//! `WitnessRequest` signature over them). The witness checks the request
//! (host signature and expiry; the notary's signature; over RPC: the
//! account's sessionPolicy() names this notary and host, witnessPolicy()
//! lists this witness, not paused, slot == nextSlot; the drand round verifies
//! under the pinned chain and is fresh at startedAt; startedAt within 15 s of
//! its clock), then COUNTS it: its per-label counter goes up by one, the
//! count is appended to its log and fsync'ed, and it answers with an EIP-712
//! `SessionWitness` ack carrying the count and its share. An identical
//! notary-signed request gets the same ack again and is not counted. It never
//! refuses to count a valid request (up to 16 per label); the public feed of
//! counts, each with the notary's request signature, is the evidence:
//!
//!   GET /v1/witness/<chainId>/<account>/<slot>   every ack for the label, newest first
//!   GET /v1/witness?chainId=..&account=0x..[&limit=..]   newest first (max 1000)
//!   GET /v1/stats
//!
//! What a third party can do without the notary's key: nothing that counts.
//! A host's request re-sent by anyone (the host included) lacks the notary's
//! signature and is refused; the notary's own signed request replayed (before
//! or after the start) gets its original ack back. Only the notary can make
//! a witness count, so every count >= 2 is the notary's doing. An on-path
//! attacker can still drop or delay the notary's requests (liveness), so
//! production witnesses belong behind TLS. Each peer IP is rate-limited
//! (`--peer-rate`; the peer table forgets the least recently seen IP when
//! full, in O(log n), it never refuses a new one), and signatures are
//! checked as ECDSA only (EOA notaries).
//!
//! Notaries served. `--notary <addr>` (repeatable) lists the notaries this
//! witness serves; a request signed by any other key is refused right after
//! the ECDSA recovery, before any RPC. One of `--notary` or an explicit
//! `--any-notary` (any account's notary: every junk key then costs a policy
//! read per account per 3 s) is required. `--any-notary` is for testing or
//! an open witness service: anyone can then make accounts this witness
//! serves, so the served-account policy cache can churn.
//!
//! Cost of junk. A request from an allowed notary whose notary or host is
//! not the account's (per a policy cached for 3 s), or whose witness set
//! lacks this witness, is refused after the ECDSA checks and that cached
//! read: no drand (BLS) check, no slot reads, and no request slot. Accounts
//! that list this witness (or that it has counted for) are cached apart
//! from the rest, so a flood of other accounts never evicts them. Policy
//! reads (16 at once) and the 64 request slots that pay for the drand check
//! and the live reads are waited for up to 500 ms when busy, then refused
//! ("busy"); a replay of a counted request is answered from the log.
//!
//! Trace v1 oracle observations (guard `docs/TRACE.md` section 8):
//!
//!   POST /observe {"chainId", "account", "slot", "step", "name", "source", "hostSignature"}
//!        -> {"witness", "value", "observedAt", "signature"}
//!
//! `hostSignature` is the account's sessionHost signing the EIP-712
//! `ObserveRequest(address account,uint64 slot,uint32 step,bytes32 toolId,
//! bytes32 inputHash)` (domain "GUARD Trace", version "1", chainId); the
//! witness computes `toolId = keccak256(name)` and `inputHash =
//! keccak256(source)` itself and, over --rpc at one block, checks the signer
//! is `sessionPolicy().sessionHost` (unless the test-only
//! `--observe-any-host`) and `slot == nextSlot()` (unless
//! `--observe-any-slot`). `source` is `GET <url>#<json-pointer>*<scale>`;
//! the witness fetches it only if the URL starts with a prefix given with
//! `--observe-allow` (repeatable; nothing is allowed by default), takes the
//! JSON number at the pointer, scales its literal decimal text exactly by the
//! power of ten, truncates to int256 and signs the EIP-712 `ToolObservation`
//! with its key. It signs at most one observation per `(chainId, account,
//! slot, step, toolId, inputHash)`: each is appended to `--observe-log`
//! (fsync'ed, default `<log>.observations`) before it is returned, and a
//! repeat request gets the stored one back unchanged.
//!
//! Feeds withhold an ack's `requestSignature` (the notary's) until
//! `max(startedAt, witnessedAt) + 30 s` (twice the skew: a witness whose
//! clock lags by up to 15 s still accepts the request until then): a failed
//! attempt's request read off a feed cannot be replayed to the witnesses the
//! notary missed (which would burn their count 1).

use ai_passport::session_label::client_acks::{
    ClientAckFeed, ClientAckLog, ClientAckReply, ClientAckRequest,
};
use ai_passport::session_label::observe::{ObservationLog, ObserveRequest, Observer};
use ai_passport::session_label::witness::{
    share_secret, Precheck, WitnessReply, MAX_REQUEST_BYTES, WITNESS_FEED_MAX, WITNESS_SLOT_WAIT,
};
use ai_passport::session_label::{
    hex0x, parse_address, unix_now, ChainInfo, ChainView, RpcChainView, SessionLabel,
    SessionSigner, Witness, WitnessLog, WitnessRequest,
};
use anyhow::{bail, Context, Result};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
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
    /// Session label v1.4 (client-bound acks): serve host-signed requests
    /// (`POST /v1/witness/v4`) and count them in this separate fsync'ed log
    /// (feed: `GET /v1/witness/v4/<chainId>/<account>/<slot>`). Without it
    /// v4 requests are refused.
    #[arg(long, env = "GUARD_WITNESS_LOG_V4")]
    log_v4: Option<PathBuf>,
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
    /// Requests per second one peer IP may send to POST /v1/witness (burst:
    /// twice that); beyond it the witness answers 429 without checking.
    #[arg(long, default_value_t = 20)]
    peer_rate: u32,
    /// A notary this witness serves (0x address; repeatable). Requests
    /// signed by any other key are refused before any RPC. Required unless
    /// --any-notary.
    #[arg(long = "notary", value_name = "ADDR")]
    notaries: Vec<String>,
    /// Serve any account's notary (no allowlist; testing or an open
    /// service): junk keys then cost a policy read per account per 3 s, and
    /// served accounts can churn the policy cache.
    #[arg(long, conflicts_with = "notaries")]
    any_notary: bool,
    /// Trace v1 `/observe`: a URL prefix the witness may fetch oracle sources
    /// from (repeatable). Nothing is allowed by default. A prefix that does
    /// not end in `/` must be followed by `/`, `?`, `#` or the end of the URL.
    #[arg(long = "observe-allow", value_name = "URL_PREFIX")]
    observe_allow: Vec<String>,
    /// Trace v1: append-only log of signed observations (fsync'ed;
    /// SAFETY-CRITICAL like --log). Default: `<log>.observations`
    #[arg(long, env = "GUARD_WITNESS_OBSERVE_LOG")]
    observe_log: Option<PathBuf>,
    /// Trace v1: sign observations for any slot (default: only the account's
    /// nextSlot(), read over --rpc)
    #[arg(long)]
    observe_any_slot: bool,
    /// Trace v1, TEST ONLY: accept an /observe hostSignature from any key
    /// instead of only the account's sessionPolicy().sessionHost (anyone can
    /// then spend a step's observation first and stall the slot)
    #[arg(long)]
    observe_any_host: bool,
}

/// Per-IP token buckets for POST /v1/witness, least recently seen first.
struct RateLimit {
    rate: f64,
    max_peers: usize,
    peers: Mutex<Peers>,
}

/// The peer table: ip -> (tokens, last seen, recency stamp), and stamp ->
/// ip (LRU order). Every operation is O(log n).
#[derive(Default)]
struct Peers {
    buckets: HashMap<IpAddr, (f64, Instant, u64)>,
    order: BTreeMap<u64, IpAddr>,
    next: u64,
}

impl RateLimit {
    const MAX_PEERS: usize = 10_000;

    fn new(rate: f64, max_peers: usize) -> Self {
        Self {
            rate,
            max_peers: max_peers.max(1),
            peers: Mutex::new(Peers::default()),
        }
    }

    /// Take a token for `ip`. A full table forgets the least recently seen
    /// peer (O(log n)): a new IP (the notary's) is never refused because
    /// many others came first. (A peer forgotten this way starts again with
    /// a full burst: with more than [`Self::MAX_PEERS`] IPs an attacker gets
    /// more than `--peer-rate`.)
    fn allow(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let burst = 2.0 * self.rate;
        let mut g = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let p = &mut *g;
        let stamp = p.next;
        p.next += 1;
        let (mut tokens, at) = match p.buckets.get(&ip) {
            Some(&(t, at, old)) => {
                p.order.remove(&old);
                (t, at)
            }
            None => {
                if p.buckets.len() >= self.max_peers {
                    if let Some((_, lru)) = p.order.pop_first() {
                        p.buckets.remove(&lru);
                    }
                }
                (burst, now)
            }
        };
        tokens = (tokens + now.duration_since(at).as_secs_f64() * self.rate).min(burst);
        let ok = tokens >= 1.0;
        if ok {
            tokens -= 1.0;
        }
        p.buckets.insert(ip, (tokens, now, stamp));
        p.order.insert(stamp, ip);
        ok
    }
}

#[derive(Clone)]
struct St {
    w: Arc<Witness>,
    obs: Arc<Observer>,
    slots: Arc<Semaphore>,
    refused: Arc<AtomicU64>,
    limit: Arc<RateLimit>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let a = Args::parse();
    if a.notaries.is_empty() && !a.any_notary {
        bail!(
            "give the notaries this witness serves (--notary <addr>, repeatable), or --any-notary"
        );
    }
    let notaries = a
        .notaries
        .iter()
        .map(|n| parse_address(n).with_context(|| format!("--notary {n}")))
        .collect::<Result<Vec<_>>>()?;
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
    if !a.any_notary {
        w = w.with_notaries(notaries.iter().copied());
    }
    if let Some(p) = &a.log_v4 {
        let l = ClientAckLog::open(p, signer.address)?;
        info!(
            "session label v1.4: v4 log {} with {} ack(s)",
            p.display(),
            l.len()
        );
        w = w.with_log_v4(Arc::new(l));
    }
    let observe_log_path = a.observe_log.clone().unwrap_or_else(|| {
        let mut p = a.log.clone().into_os_string();
        p.push(".observations");
        PathBuf::from(p)
    });
    let obs_log = Arc::new(ObservationLog::open(&observe_log_path, signer.address)?);
    let mut obs = Observer::new(
        obs_log.clone(),
        signer.clone(),
        chain_id,
        a.observe_allow.clone(),
    )?;
    obs = obs.with_chain(Arc::new(RpcChainView::new(&a.rpc)?), !a.observe_any_slot);
    if a.observe_any_host {
        warn!("/observe: --observe-any-host: any key may request observations (TEST ONLY)");
        obs = obs.allow_any_host();
    }
    if a.observe_allow.is_empty() {
        info!("/observe: no --observe-allow prefix, every oracle source is refused");
    } else {
        info!(
            "/observe: sources under {} (log {} with {} observation(s))",
            a.observe_allow.join(", "),
            observe_log_path.display(),
            obs_log.len()
        );
    }
    let st = St {
        w: Arc::new(w),
        obs: Arc::new(obs),
        slots: Arc::new(Semaphore::new(64)),
        refused: Arc::new(AtomicU64::new(0)),
        limit: Arc::new(RateLimit::new(
            a.peer_rate.max(1) as f64,
            RateLimit::MAX_PEERS,
        )),
    };
    let app = Router::new()
        .route("/v1/witness", post(witness).get(list))
        .route("/v1/witness/{chain_id}/{account}/{slot}", get(one))
        .route("/v1/witness/v4", post(witness_v4))
        .route("/v1/witness/v4/{chain_id}/{account}/{slot}", get(one_v4))
        .route("/v1/stats", get(stats))
        .route("/observe", post(observe))
        .route("/v1/observe", post(observe))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(10),
        ))
        .with_state(st);
    let listener = tokio::net::TcpListener::bind(&a.listen)
        .await
        .with_context(|| format!("--listen {}", a.listen))?;
    let served = if a.any_notary {
        "any notary".to_string()
    } else {
        notaries
            .iter()
            .map(|n| hex0x(n))
            .collect::<Vec<_>>()
            .join(", ")
    };
    info!(
        "witness {} listening on http://{} (chain {chain_id} via {}, log {} with {} ack(s); serving {served})",
        hex0x(&signer.address),
        listener.local_addr()?,
        a.rpc,
        a.log.display(),
        log.len()
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

fn bad(code: StatusCode, msg: String) -> Response {
    (code, Json(serde_json::json!({"error": msg}))).into_response()
}

/// POST /v1/witness: count the request and return the signed ack.
async fn witness(
    State(st): State<St>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<WitnessRequest>,
) -> Response {
    if !st.limit.allow(peer.ip()) {
        return bad(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests from this peer".into(),
        );
    }
    let label = req.request.label();
    // The pre-filter (ECDSA checks, cached policy) takes no request slot:
    // only the account's notary's requests compete for the slots below.
    let res = match st.w.precheck(&req).await {
        Ok(Precheck::Counted(a)) => Ok(*a),
        Ok(Precheck::Candidate) => {
            let permit = match st.slots.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => tokio::time::timeout(WITNESS_SLOT_WAIT, st.slots.clone().acquire_owned())
                    .await
                    .ok()
                    .and_then(|r| r.ok()),
            };
            let Some(_p) = permit else {
                return bad(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "witness busy, retry".into(),
                );
            };
            st.w.count(&req).await
        }
        Err(e) => Err(e),
    };
    match res {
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

/// POST /observe (trace v1): the signed observation for the request's step
/// (the stored one on a repeat).
async fn observe(
    State(st): State<St>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<ObserveRequest>,
) -> Response {
    if !st.limit.allow(peer.ip()) {
        return bad(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests from this peer".into(),
        );
    }
    match st.obs.observe(&req).await {
        Ok(o) => {
            info!(
                "observed {}:{}:{} step {} {} = {} (at {})",
                req.chain_id,
                hex0x(&req.account),
                req.slot,
                req.step,
                req.name,
                o.value,
                o.observed_at
            );
            Json(o).into_response()
        }
        Err(e) => {
            st.refused.fetch_add(1, Ordering::Relaxed);
            warn!(
                "refused observation {}:{}:{} step {}: {e:#}",
                req.chain_id,
                hex0x(&req.account),
                req.slot,
                req.step
            );
            bad(StatusCode::BAD_REQUEST, format!("{e:#}"))
        }
    }
}

/// POST /v1/witness/v4: a host-signed `WitnessRequestV4` (session label v1.4).
async fn witness_v4(
    State(st): State<St>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<ClientAckRequest>,
) -> Response {
    if !st.limit.allow(peer.ip()) {
        return bad(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests from this peer".into(),
        );
    }
    let label = req.label();
    let permit = match st.slots.clone().try_acquire_owned() {
        Ok(p) => Some(p),
        Err(_) => tokio::time::timeout(WITNESS_SLOT_WAIT, st.slots.clone().acquire_owned())
            .await
            .ok()
            .and_then(|r| r.ok()),
    };
    let Some(_p) = permit else {
        return bad(
            StatusCode::SERVICE_UNAVAILABLE,
            "witness busy, retry".into(),
        );
    };
    match st.w.handle_v4(&req).await {
        Ok(ack) => {
            info!(
                "counted v4 {label} for host {} (attempt {}, round {}): count {}",
                hex0x(&req.host),
                hex0x(&req.attempt_nonce),
                req.drand_round,
                ack.count
            );
            Json(ClientAckReply {
                ok: true,
                ack: Some(ack),
                error: None,
            })
            .into_response()
        }
        Err(e) => {
            st.refused.fetch_add(1, Ordering::Relaxed);
            warn!("refused v4 {label}: {e:#}");
            Json(ClientAckReply {
                ok: false,
                ack: None,
                error: Some(format!("{e:#}")),
            })
            .into_response()
        }
    }
}

/// GET /v1/witness/v4/<chainId>/<account>/<slot>: every v4 ack for the label, newest first; while a request is
/// replayable only a signed notice of its count (no share, no ack or host signature: nobody can compute the client
/// random before the host has used it).
async fn one_v4(State(st): State<St>, Path((c, a, n)): Path<(String, String, String)>) -> Response {
    let Some(log) = &st.w.log_v4 else {
        return bad(StatusCode::NOT_FOUND, "no v4 log".into());
    };
    match format!("{c}:{a}:{n}").parse::<SessionLabel>() {
        Ok(l) => match log.feed_for(&l, unix_now(), &st.w.signer) {
            Ok(f) => Json::<ClientAckFeed>(f).into_response(),
            Err(e) => bad(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
        },
        Err(e) => bad(StatusCode::BAD_REQUEST, format!("{e:#}")),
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
    Json(st.w.log.recent(chain_id, &account, limit, unix_now())).into_response()
}

/// GET /v1/witness/<chainId>/<account>/<slot>: every ack for the label, newest first (the request signature of a
/// request younger than its skew window withheld).
async fn one(State(st): State<St>, Path((c, a, n)): Path<(String, String, String)>) -> Response {
    match format!("{c}:{a}:{n}").parse::<SessionLabel>() {
        Ok(l) => Json(st.w.log.feed_for(&l, unix_now())).into_response(),
        Err(e) => bad(StatusCode::BAD_REQUEST, format!("{e:#}")),
    }
}

async fn stats(State(st): State<St>) -> Response {
    Json(serde_json::json!({
        "witness": hex0x(&st.w.signer.address),
        "chainId": st.w.chain_id,
        "acks": st.w.log.len(),
        "observations": st.obs.log.len(),
        "observeAllow": st.obs.allowed(),
        "acksV4": st.w.log_v4.as_ref().map(|l| l.len()),
        "refused": st.refused.load(Ordering::Relaxed),
        "maxSkewSecs": ai_passport::session_label::witness::WITNESS_MAX_SKEW,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(i: u32) -> IpAddr {
        IpAddr::from(i.to_be_bytes())
    }

    /// N1(d): a full peer table forgets the least recently seen peer, a new
    /// IP is never refused, and a recently seen peer keeps its bucket.
    #[test]
    fn peer_table_evicts_least_recently_seen() {
        let rl = RateLimit::new(1.0, 3);
        // Burst 2: a third immediate request is refused.
        assert!(rl.allow(ip(1)) && rl.allow(ip(1)) && !rl.allow(ip(1)));
        assert!(rl.allow(ip(2)) && rl.allow(ip(3)));
        // ip(1) seen again (refused, but now the most recent).
        assert!(!rl.allow(ip(1)));
        // ip(4) is new: the table is full, ip(2) (least recent) goes.
        assert!(rl.allow(ip(4)));
        {
            let p = rl.peers.lock().unwrap();
            assert_eq!(p.buckets.len(), 3);
            assert_eq!(p.order.len(), 3);
            assert!(!p.buckets.contains_key(&ip(2)));
            assert!(p.buckets.contains_key(&ip(1)));
        }
        // ip(1) kept its (empty) bucket.
        assert!(!rl.allow(ip(1)));
        // Many new IPs: each admitted, the table stays bounded.
        for i in 100..10_100 {
            assert!(rl.allow(ip(i)));
        }
        let p = rl.peers.lock().unwrap();
        assert_eq!((p.buckets.len(), p.order.len()), (3, 3));
    }
}
