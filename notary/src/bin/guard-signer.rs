//! `guard-signer`: signs the commitments of commit-first sessions (guard
//! `docs/SESSIONS.md`), one connection per step of a duty.
//!
//!   POST /sign          an operator's `SignRequest` -> `SignedCommitment`
//!   GET  /commitments   every signed commitment, for anyone to post on chain
//!
//! It signs the first `keyHash` for (chainId, account, slot, blockNumber,
//! step), gives the same signature when asked for the same one again, and
//! refuses any other (409). The account must have a live duty in the provider
//! pool, and the request must be by its operator; without an answer from the
//! chain it signs nothing. The log is what keeps the rule: never roll it back
//! or share the key with a signer that has another log.

use ai_passport::commit::{read_duty, read_operator, Commitment, SignRequest, SignedCommitment};
use ai_passport::session_label::{
    hex0x, parse_address, unix_now, ChainView, RpcChainView, SessionSigner, MAX_EXPIRY_AHEAD,
};
use anyhow::{bail, ensure, Context, Result};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tracing::info;

#[derive(Parser, Debug)]
#[command(
    name = "guard-signer",
    about = "Signs one connection per step of a duty (GUARD commit-first sessions)"
)]
struct Args {
    /// Address to listen on (HTTP)
    #[arg(long, env = "GUARD_SIGNER_LISTEN", default_value = "127.0.0.1:7061")]
    listen: String,
    /// The signer's secp256k1 key: 0x-hex, or @path to a file holding it
    #[arg(long, env = "GUARD_SIGNER_KEY", hide_env_values = true)]
    key: String,
    /// Append-only log of signed commitments (fsync'ed; SAFETY-CRITICAL:
    /// never roll it back or share it between processes)
    #[arg(long, env = "GUARD_SIGNER_LOG")]
    log: PathBuf,
    /// JSON-RPC endpoint of the pool's chain
    #[arg(long, env = "GUARD_SIGNER_RPC")]
    rpc: String,
    /// The chain id that the endpoint must report
    #[arg(long, env = "GUARD_SIGNER_CHAIN_ID")]
    chain_id: u64,
    /// The ProviderPool contract
    #[arg(long, env = "GUARD_SIGNER_POOL")]
    pool: String,
    /// Notarised sessions per slot: only steps below this are signed
    #[arg(long, default_value_t = 32)]
    max_steps: u32,
}

/// What one signature is for: everything but the server key.
type Session = (u64, [u8; 20], u64, u64, u32);

fn session(c: &Commitment) -> Session {
    (c.chain_id, c.account, c.slot, c.block_number, c.step)
}

/// The signed commitments, on disk before anyone sees them.
struct Log {
    file: File,
    /// After a failed write nobody knows what the disk holds: nothing more
    /// is signed until a restart.
    failed: bool,
    signed: Vec<SignedCommitment>,
    by_session: HashMap<Session, usize>,
    by_key: HashMap<[u8; 32], usize>,
}

impl Log {
    fn open(path: &Path, signer: [u8; 20]) -> Result<Self> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)?;
        file.try_lock()
            .map_err(|e| anyhow::anyhow!("another process may use it: {e}"))?;
        // The file's name survives a crash too.
        let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
        File::open(dir.unwrap_or(Path::new(".")))?.sync_all()?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        // A last line without its end was never answered.
        let good = text.rfind('\n').map_or(0, |i| i + 1);
        if good < text.len() {
            file.set_len(good as u64)?;
        }
        // What was read may still be only in memory.
        file.sync_all()?;
        let mut log = Self {
            file,
            failed: false,
            signed: Vec::new(),
            by_session: HashMap::new(),
            by_key: HashMap::new(),
        };
        for (i, line) in text[..good].lines().enumerate() {
            let at = || format!("line {}", i + 1);
            let s: SignedCommitment = serde_json::from_str(line).with_context(at)?;
            s.verify().with_context(at)?;
            ensure!(s.signer == signer, "{}: signed by another key", at());
            ensure!(
                log.find(&s.commitment).is_ok_and(|found| found.is_none()),
                "{}: a second commitment for its step or server key",
                at()
            );
            log.insert(s);
        }
        Ok(log)
    }

    /// The signature for `c` if there is one; an error if its step or its
    /// server key belongs to another commitment.
    fn find(&self, c: &Commitment) -> Result<Option<SignedCommitment>> {
        let by_session = self.by_session.get(&session(c));
        let by_key = self.by_key.get(&c.key_hash);
        match (by_session, by_key) {
            (None, None) => Ok(None),
            (Some(a), Some(b)) if a == b => Ok(Some(self.signed[*a])),
            (Some(_), _) => bail!("this step is committed to another connection"),
            (None, Some(_)) => bail!("this server key is committed to another step"),
        }
    }

    fn insert(&mut self, s: SignedCommitment) {
        let i = self.signed.len();
        self.by_session.insert(session(&s.commitment), i);
        self.by_key.insert(s.commitment.key_hash, i);
        self.signed.push(s);
    }

    fn append(&mut self, s: SignedCommitment) -> Result<()> {
        ensure!(!self.failed, "an earlier write to the log failed");
        let line = serde_json::to_string(&s)? + "\n";
        self.failed = true;
        self.file.write_all(line.as_bytes())?;
        self.file.sync_data()?;
        self.failed = false;
        self.insert(s);
        Ok(())
    }
}

struct Signer {
    key: SessionSigner,
    chain: RpcChainView,
    chain_id: u64,
    pool: [u8; 20],
    max_steps: u32,
    log: Mutex<Log>,
}

type Refusal = (StatusCode, String);

fn refuse(code: StatusCode) -> impl Fn(anyhow::Error) -> Refusal {
    move |e| (code, format!("{e:#}"))
}

impl Signer {
    fn log(&self) -> MutexGuard<'_, Log> {
        self.log.lock().unwrap_or_else(|p| p.into_inner())
    }

    async fn sign(self: Arc<Self>, r: SignRequest) -> Result<SignedCommitment, Refusal> {
        let c = r.commitment;
        let requester = self
            .check_request(&r)
            .map_err(refuse(StatusCode::BAD_REQUEST))?;
        let (duty, operator) = async {
            let block = self.chain.block_number().await?;
            tokio::try_join!(
                read_duty(&self.chain, &self.pool, &c.account, block),
                read_operator(&self.chain, &self.pool, &c.account, block),
            )
        }
        .await
        .map_err(refuse(StatusCode::BAD_GATEWAY))?;
        let live = duty.is_some_and(|d| {
            (d.slot, d.block_number) == (c.slot, c.block_number) && unix_now() <= d.deadline
        });
        if !live {
            let why = "the account has no such live duty".to_string();
            return Err((StatusCode::FORBIDDEN, why));
        }
        if requester != operator {
            let why = format!("{} is not the account's operator", hex0x(&requester));
            return Err((StatusCode::FORBIDDEN, why));
        }
        tokio::task::spawn_blocking(move || self.sign_first(c))
            .await
            .map_err(|e| refuse(StatusCode::INTERNAL_SERVER_ERROR)(e.into()))?
    }

    fn check_request(&self, r: &SignRequest) -> Result<[u8; 20]> {
        let c = &r.commitment;
        ensure!(c.chain_id == self.chain_id, "another chain");
        ensure!(c.step < self.max_steps, "the step is too high");
        let now = unix_now();
        ensure!(
            now <= r.expiry && r.expiry <= now + MAX_EXPIRY_AHEAD,
            "the request has expired, or expires more than {MAX_EXPIRY_AHEAD} s from now"
        );
        r.requester()
    }

    /// Holds the log from the look-up until the record is on disk, so two
    /// requests for one step cannot both be first.
    fn sign_first(&self, c: Commitment) -> Result<SignedCommitment, Refusal> {
        let mut log = self.log();
        if let Some(s) = log.find(&c).map_err(refuse(StatusCode::CONFLICT))? {
            return Ok(s);
        }
        let s = SignedCommitment::sign(c, &self.key)
            .and_then(|s| log.append(s).map(|()| s))
            .map_err(refuse(StatusCode::INTERNAL_SERVER_ERROR))?;
        info!(
            "signed step {} of slot {} of {}",
            c.step,
            c.slot,
            hex0x(&c.account)
        );
        Ok(s)
    }
}

async fn sign(State(signer): State<Arc<Signer>>, Json(r): Json<SignRequest>) -> Response {
    match signer.sign(r).await {
        Ok(s) => Json(s).into_response(),
        Err((code, why)) => {
            info!("refused: {why}");
            (code, Json(serde_json::json!({ "error": why }))).into_response()
        }
    }
}

async fn commitments(State(signer): State<Arc<Signer>>) -> Json<Vec<SignedCommitment>> {
    Json(signer.log().signed.clone())
}

fn app(signer: Arc<Signer>) -> Router {
    Router::new()
        .route("/sign", post(sign))
        .route("/commitments", get(commitments))
        .layer(DefaultBodyLimit::max(4096))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(10),
        ))
        .with_state(signer)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let a = Args::parse();
    let key = match a.key.strip_prefix('@') {
        Some(p) => std::fs::read_to_string(p).with_context(|| format!("reading {p}"))?,
        None => a.key,
    };
    let key = SessionSigner::from_hex(key.trim()).context("--key")?;
    let chain = RpcChainView::new(&a.rpc)?;
    let reported = chain
        .chain_id()
        .await
        .with_context(|| format!("--rpc {}", a.rpc))?;
    ensure!(
        reported == a.chain_id,
        "--rpc is chain {reported}, not {}",
        a.chain_id
    );
    let log = Log::open(&a.log, key.address)
        .with_context(|| format!("signer log {}", a.log.display()))?;
    let listener = tokio::net::TcpListener::bind(&a.listen)
        .await
        .with_context(|| format!("--listen {}", a.listen))?;
    info!(
        "signer {} on {}, {} commitment(s) in {}",
        hex0x(&key.address),
        a.listen,
        log.signed.len(),
        a.log.display()
    );
    let signer = Signer {
        key,
        chain,
        chain_id: a.chain_id,
        pool: parse_address(&a.pool).context("--pool")?,
        max_steps: a.max_steps,
        log: Mutex::new(log),
    };
    axum::serve(listener, app(Arc::new(signer))).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const ACCOUNT: [u8; 20] = [0xa1; 20];
    const POOL: [u8; 20] = [0xb2; 20];

    fn key(byte: u8) -> SessionSigner {
        SessionSigner::new(&[byte; 32]).unwrap()
    }

    /// The pool as a JSON-RPC server: `ACCOUNT` is operated by `key(1)`.
    struct Pool {
        /// slot, blockNumber, time, deadline
        duty: Mutex<[u64; 4]>,
        down: Mutex<bool>,
    }

    async fn rpc(State(pool): State<Arc<Pool>>, Json(q): Json<Value>) -> Json<Value> {
        let word = |v: u64| format!("{v:064x}");
        let params = &q["params"][0];
        let result = if q["method"] == "eth_blockNumber" {
            "0x64".to_string()
        } else {
            assert_eq!(params["to"], hex0x(&POOL));
            assert_eq!(q["params"][1], "0x64");
            let data = params["data"].as_str().unwrap();
            let (function, account) = data.split_at(10);
            assert_eq!(account, format!("{}{}", "0".repeat(24), "a1".repeat(20)));
            let duty = *pool.duty.lock().unwrap();
            let is = |f: &str| function == hex0x(&ai_passport::session_label::chain::selector(f));
            if is("dutyOf(address)") {
                let id = u64::from(duty[3] != 0);
                format!("0x{}{}", word(id), duty.map(word).concat())
            } else {
                assert!(is("operatorOf(address)"));
                format!("0x{}{}", "0".repeat(24), hex::encode(key(1).address))
            }
        };
        if *pool.down.lock().unwrap() {
            return Json(json!({"id": 1, "error": {"code": -32000, "message": "down"}}));
        }
        Json(json!({"id": 1, "result": result}))
    }

    async fn serve(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    struct Harness {
        pool: Arc<Pool>,
        rpc: String,
        log: PathBuf,
    }

    impl Harness {
        async fn new(name: &str) -> Self {
            let log = std::env::temp_dir()
                .join(format!("guard-signer-{name}-{}.jsonl", std::process::id()));
            let _ = std::fs::remove_file(&log);
            let now = unix_now();
            let pool = Arc::new(Pool {
                duty: Mutex::new([7, 90, now, now + 600]),
                down: Mutex::new(false),
            });
            let app = Router::new().fallback(rpc).with_state(pool.clone());
            Self {
                pool,
                rpc: serve(app).await,
                log,
            }
        }

        /// Starts a signer on the log, as after a restart.
        async fn signer(&self) -> Client {
            let key = key(9);
            let signer = Signer {
                log: Mutex::new(Log::open(&self.log, key.address).unwrap()),
                key,
                chain: RpcChainView::new(&self.rpc).unwrap(),
                chain_id: 31337,
                pool: POOL,
                max_steps: 32,
            };
            let task = Arc::new(signer);
            Client(serve(app(task)).await)
        }
    }

    #[derive(Clone)]
    struct Client(String);

    impl Client {
        async fn post(&self, r: &SignRequest) -> (u16, String) {
            let client = reqwest::Client::new();
            let r = client.post(format!("{}/sign", self.0)).json(r).send();
            let r = r.await.unwrap();
            (r.status().as_u16(), r.text().await.unwrap())
        }

        async fn ask(&self, c: Commitment) -> (u16, String) {
            self.post(&request(c)).await
        }

        async fn commitments(&self) -> Vec<SignedCommitment> {
            let r = reqwest::get(format!("{}/commitments", self.0)).await;
            r.unwrap().json().await.unwrap()
        }
    }

    fn commitment(step: u32, key: u8) -> Commitment {
        Commitment {
            chain_id: 31337,
            account: ACCOUNT,
            slot: 7,
            block_number: 90,
            step,
            key_hash: [key; 32],
        }
    }

    fn request(c: Commitment) -> SignRequest {
        SignRequest::sign(c, unix_now() + 60, &key(1)).unwrap()
    }

    #[tokio::test]
    async fn first_key_of_a_step_is_signed_and_no_other() {
        let h = Harness::new("first").await;
        let signer = h.signer().await;
        let (code, first) = signer.ask(commitment(0, 1)).await;
        assert_eq!(code, 200, "{first}");
        let signed: SignedCommitment = serde_json::from_str(&first).unwrap();
        signed.verify().unwrap();
        assert_eq!(
            (signed.commitment, signed.signer),
            (commitment(0, 1), key(9).address)
        );
        // On disk already.
        assert_eq!(
            std::fs::read_to_string(&h.log).unwrap(),
            first.clone() + "\n"
        );
        assert_eq!(signer.ask(commitment(0, 1)).await, (200, first));
        assert_eq!(signer.ask(commitment(0, 2)).await.0, 409, "another key");
        assert_eq!(signer.ask(commitment(1, 1)).await.0, 409, "a used key");
        assert_eq!(signer.ask(commitment(1, 2)).await.0, 200);
        let steps: Vec<_> = signer.commitments().await;
        assert_eq!(
            steps.iter().map(|s| s.commitment.step).collect::<Vec<_>>(),
            [0, 1]
        );
        // The same slot drawn again at a later block is another duty.
        h.pool.duty.lock().unwrap()[1] = 91;
        assert_eq!(signer.ask(commitment(0, 1)).await.0, 403);
        let mut later = commitment(0, 3);
        later.block_number = 91;
        assert_eq!(signer.ask(later).await.0, 200);
        std::fs::remove_file(&h.log).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_requests_get_one_signature() {
        let h = Harness::new("race").await;
        let signer = h.signer().await;
        for step in 0..8 {
            let asks: Vec<_> = (0..16)
                .map(|i| {
                    let signer = signer.clone();
                    let c = commitment(step, step as u8 * 16 + i);
                    tokio::spawn(async move { signer.ask(c).await.0 })
                })
                .collect();
            let mut codes = Vec::new();
            for ask in asks {
                codes.push(ask.await.unwrap());
            }
            codes.sort();
            assert_eq!((codes[0], codes[1], codes[15]), (200, 409, 409));
        }
        assert_eq!(signer.commitments().await.len(), 8);
        std::fs::remove_file(&h.log).unwrap();
    }

    #[tokio::test]
    async fn restart_keeps_the_record() {
        let h = Harness::new("restart").await;
        let first = h.signer().await.ask(commitment(0, 1)).await;
        assert_eq!(first.0, 200);
        // The first signer still runs, and holds the log.
        let e = Log::open(&h.log, key(9).address).err().unwrap();
        assert!(e.to_string().contains("another process"), "{e}");

        // As after a crash in the middle of the next write.
        let mut text = std::fs::read_to_string(&h.log).unwrap();
        text.push_str("{\"chainId\":3");
        let crashed = h.log.with_extension("crashed");
        std::fs::write(&crashed, &text).unwrap();
        std::fs::remove_file(&h.log).unwrap();
        let h = Harness { log: crashed, ..h };
        let signer = h.signer().await;
        assert_eq!(signer.ask(commitment(0, 2)).await.0, 409);
        assert_eq!(signer.ask(commitment(1, 1)).await.0, 409);
        assert_eq!(signer.ask(commitment(0, 1)).await, first);
        assert_eq!(signer.ask(commitment(1, 2)).await.0, 200);
        let lines = std::fs::read_to_string(&h.log).unwrap();
        assert_eq!(lines.lines().count(), 2);

        // A log by another key, or with a contradiction, is refused.
        let other = h.log.with_extension("other");
        std::fs::write(&other, &lines).unwrap();
        assert!(Log::open(&other, key(8).address).is_err());
        let twice = SignedCommitment::sign(commitment(0, 5), &key(9)).unwrap();
        let twice = serde_json::to_string(&twice).unwrap();
        std::fs::write(&other, lines + &twice + "\n").unwrap();
        assert!(Log::open(&other, key(9).address).is_err());
        std::fs::remove_file(&other).unwrap();
        std::fs::remove_file(&h.log).unwrap();
    }

    #[tokio::test]
    async fn only_the_operator_of_a_live_duty_is_served() {
        let h = Harness::new("checks").await;
        let signer = h.signer().await;
        let c = commitment(0, 1);
        let now = unix_now();

        let stranger = SignRequest::sign(c, now + 60, &key(2)).unwrap();
        assert_eq!(signer.post(&stranger).await.0, 403);
        let mut changed = request(c);
        changed.commitment.key_hash = [2; 32];
        assert_eq!(signer.post(&changed).await.0, 403, "not what was signed");
        for expiry in [now - 1, now + MAX_EXPIRY_AHEAD + 60] {
            let r = SignRequest::sign(c, expiry, &key(1)).unwrap();
            assert_eq!(signer.post(&r).await.0, 400, "expiry");
        }
        assert_eq!(signer.ask(commitment(32, 1)).await.0, 400, "max steps");
        let mut other = c;
        other.chain_id = 1;
        assert_eq!(signer.ask(other).await.0, 400, "chain");
        other = c;
        other.slot = 8;
        assert_eq!(signer.ask(other).await.0, 403, "slot");

        *h.pool.down.lock().unwrap() = true;
        assert_eq!(signer.ask(c).await.0, 502, "no chain, no signature");
        *h.pool.down.lock().unwrap() = false;
        h.pool.duty.lock().unwrap()[3] = now - 1;
        assert_eq!(signer.ask(c).await.0, 403, "past the deadline");
        *h.pool.duty.lock().unwrap() = [0; 4];
        assert_eq!(signer.ask(c).await.0, 403, "nothing owed");
        let mut none = c;
        (none.slot, none.block_number) = (0, 0);
        assert_eq!(signer.ask(none).await.0, 403, "nothing owed");

        assert!(signer.commitments().await.is_empty());
        assert_eq!(std::fs::read_to_string(&h.log).unwrap(), "");
        std::fs::remove_file(&h.log).unwrap();
    }

    #[tokio::test]
    async fn unreachable_chain_fails_closed() {
        let mut h = Harness::new("unreachable").await;
        h.rpc = "http://127.0.0.1:1".into();
        assert_eq!(h.signer().await.ask(commitment(0, 1)).await.0, 502);
        std::fs::remove_file(&h.log).unwrap();
    }
}
