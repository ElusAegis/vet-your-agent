//! Commit-first sessions (guard `docs/SESSIONS.md`) through real MPC-TLS,
//! offline: a proven fetch and a model call against a local TLS 1.2 server,
//! a stand-in for L1 with its session log, a local drand beacon, and a notary
//! that knows nothing of GUARD.
//!
//! The notary is this crate's `notary`. Needs the `openssl` tool.

use ai_passport::commit::events::EventLog;
use ai_passport::commit::random::{connect_drand, Random, Source};
use ai_passport::commit::session::{CommitSession, Committer, LastCommitment, SlotClock};
use ai_passport::commit::{hold, insert_parameter, metadata, remove_value, Evidence};
use ai_passport::drand::{Beacon, ChainInfo, LocalBeacon, LOCAL_TEST_SECRET};
use ai_passport::encoding::{hex0x, keccak256};
use ai_passport::eth::rpc::{selector, RpcChainView};
use ai_passport::eth::SessionSigner;
use ai_passport::fetch::{notarised_get, parse_https_url, request_bytes, Extractor};
use ai_passport::notary::{NotarySignature, EXTRA_ROOT_CA_ENV};
use ai_passport::setup::CommittedConnection;
use ai_passport::utils::unix_now;
use ai_passport::{
    inspect_presentation, with_input_source, ApiProvider, Disclosure, NotaryConfig, NotaryMode,
    ProveConfig, TlsSingleShotProver, VecInputSource,
};
use axum::extract::Path as UrlPath;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, SemaphorePermit};

const SESSION_LOG: [u8; 20] = [0x5e; 20];
const ACCOUNT: [u8; 20] = [0xa1; 20];
const QUESTION: u64 = 7;
/// Short slots, and a lead that a debug build's handshake fits in.
const SLOT_SECS: u64 = 5;
const LEAD_SECS: u64 = 4;
/// From a slot to its drand round.
const ROUND_DELAY: u64 = 1;
/// From the slot of the block after a commitment to the request.
const SETTLE_SECS: u64 = 2;
const API_KEY: &str = "sk-local-test";
const REPLY: &str = "a reply without any decision";
/// This model answers with something that is no message at all.
const PAGE_MODEL: &str = "page-model";
const PAGE: &str = "Service page";
/// This one is overloaded.
const BUSY_MODEL: &str = "busy-model";
/// And this one already for the hold request.
const BUSY_HOLD_MODEL: &str = "busy-hold-model";
/// Its server knows no HEAD, which is as good as any other answer.
const HEAD_REPLY: &str = "HTTP/1.1 405 Method Not Allowed\r\ncontent-length: 7\r\n\r\n";

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn spawn(command: &mut Command, port: u16) -> Process {
    let child = Process(command.stdout(Stdio::null()).spawn().unwrap());
    for _ in 0..200 {
        let up = tokio::net::TcpStream::connect(("127.0.0.1", port)).await;
        if up.is_ok() {
            return child;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("nothing listens on port {port}");
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn openssl(dir: &Path, args: &str) {
    let mut c = Command::new("openssl");
    let out = c.current_dir(dir).args(args.split(' ')).output();
    let out = out.expect("the openssl tool");
    assert!(out.status.success(), "openssl {args}: {out:?}");
}

/// A throw-away CA with a certificate for localhost, trusted by this process
/// and its children.
fn tls_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("guard-committed-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes";
        openssl(
            &dir,
            &format!("req -x509 {key} -keyout ca.key -out ca.pem -days 2 -subj /CN=test-ca"),
        );
        openssl(
            &dir,
            &format!("req {key} -keyout server.key -out server.csr -subj /CN=localhost"),
        );
        std::fs::write(dir.join("ext"), "subjectAltName=DNS:localhost\n").unwrap();
        openssl(
            &dir,
            "x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 2 -extfile ext",
        );
        std::env::set_var(EXTRA_ROOT_CA_ENV, dir.join("ca.pem"));
        dir
    })
}

/// What the TLS server saw of one connection.
#[derive(Clone, Debug)]
struct Seen {
    handshake: Instant,
    /// Empty if there was none.
    hold: Vec<u8>,
    /// Of the request, and its unix time.
    first_byte: Option<(Instant, u64)>,
    request: Vec<u8>,
}

/// Answers a GET as a price API does and a POST as the Messages API does.
async fn tls_server(seen: Arc<Mutex<Vec<Seen>>>) -> u16 {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let dir = tls_dir();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from_pem_file(dir.join("server.pem")).unwrap()],
        PrivateKeyDer::from_pem_file(dir.join("server.key")).unwrap(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            // On a slow machine the agent gives up a handshake that would miss
            // its slot, and connects again.
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut s = Seen {
                handshake: Instant::now(),
                hold: Vec::new(),
                first_byte: None,
                request: Vec::new(),
            };
            loop {
                s.request = read_request(&mut tls, &mut s.first_byte).await;
                let (reply, last) = reply_to(&s.request);
                tls.write_all(reply.as_bytes()).await.ok();
                if last {
                    break;
                }
                s.hold = std::mem::take(&mut s.request);
                s.first_byte = None;
            }
            tls.shutdown().await.ok();
            seen.lock().unwrap().push(s);
        }
    });
    port
}

/// A whole request, or nothing.
async fn read_request(
    tls: &mut (impl AsyncReadExt + Unpin),
    first_byte: &mut Option<(Instant, u64)>,
) -> Vec<u8> {
    let (mut request, mut buf) = (Vec::new(), [0; 4096]);
    while !complete(&request) {
        match tls.read(&mut buf).await {
            Ok(n) if n > 0 => {
                first_byte.get_or_insert_with(|| (Instant::now(), unix_now()));
                request.extend_from_slice(&buf[..n]);
            }
            _ => return Vec::new(),
        }
    }
    request
}

/// The reply, and whether the connection ends after it.
fn reply_to(request: &[u8]) -> (String, bool) {
    if request.is_empty() {
        return (String::new(), true);
    }
    if request.starts_with(b"HEAD / ") {
        return (HEAD_REPLY.into(), false);
    }
    let hold = request.starts_with(b"POST /v1/messages/count_tokens ");
    let body = if hold {
        json!({"input_tokens": 8}).to_string()
    } else if request.starts_with(b"GET ") {
        json!({"ethereum": {"usd": 2500.12}}).to_string()
    } else if contains(request, PAGE_MODEL) {
        PAGE.to_string()
    } else {
        json!({
            "content": [{"type": "text", "text": REPLY}],
            "stop_reason": "end_turn",
        })
        .to_string()
    };
    let busy = contains(request, if hold { BUSY_HOLD_MODEL } else { BUSY_MODEL });
    let status = match busy {
        true => "429 Too Many Requests",
        false => "200 OK",
    };
    let connection = if hold { "keep-alive" } else { "close" };
    let reply = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: {connection}\r\n\r\n{body}",
        body.len()
    );
    (reply, !hold)
}

fn contains(bytes: &[u8], text: &str) -> bool {
    String::from_utf8_lossy(bytes).contains(text)
}

fn complete(request: &[u8]) -> bool {
    let text = String::from_utf8_lossy(request).to_ascii_lowercase();
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "));
    body.len() >= length.map_or(0, |l| l.parse().unwrap())
}

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

fn operator() -> SessionSigner {
    SessionSigner::new(&[0x48; 32]).unwrap()
}

/// What the stand-in chain does with the next commitments.
#[derive(Clone, Copy, PartialEq)]
enum Fate {
    Mined,
    /// It never gets into a block.
    Dropped,
    Reverted,
    /// Its block is replaced by one without it when the next slot starts.
    Orphaned,
}

struct Tx {
    raw: Vec<u8>,
    /// The number of its block.
    block: u64,
    fate: Fate,
}

impl Tx {
    /// Argument `i` of its call of `commit`.
    fn arg(&self, i: usize) -> &[u8] {
        let call = selector("commit(address,uint32,bytes32,uint64)");
        let at = self.raw.windows(4).position(|w| w == call).unwrap() + 4;
        &self.raw[at + 32 * i..at + 32 * (i + 1)]
    }

    fn step(&self) -> u8 {
        self.arg(1)[31]
    }

    fn is_mined(&self, head: u64) -> bool {
        match self.fate {
            Fate::Dropped => false,
            Fate::Orphaned => self.block == head,
            _ => self.block <= head,
        }
    }
}

/// L1 with a block at every slot, and the session log. Transactions go into
/// the next block, in the order of `fates`, then `Mined`.
struct Chain {
    genesis: u64,
    fates: Vec<Fate>,
    txs: Vec<Tx>,
    /// Where its session log takes random values from.
    random: Random,
    /// The block after a commitment appears so many seconds late, ...
    late: u64,
    /// ... and another one takes its place so many seconds into its slot.
    replaced: Option<u64>,
}

impl Chain {
    /// The number of the current slot, and the seconds since it started.
    fn slot(&self) -> (u64, u64) {
        let secs = unix_now() - self.genesis;
        (secs / SLOT_SECS, secs % SLOT_SECS)
    }

    fn after_commitment(&self, n: u64) -> bool {
        self.txs.iter().any(|t| t.block + 1 == n)
    }

    fn head(&self) -> u64 {
        let (n, secs) = self.slot();
        n - u64::from(self.after_commitment(n) && secs < self.late)
    }

    fn hash(&self, n: u64) -> [u8; 32] {
        let (slot, secs) = self.slot();
        let orphaned = |t: &Tx| t.fate == Fate::Orphaned && t.block == n && slot > n;
        let replaced = |secs_in| self.after_commitment(n) && (slot, secs) >= (n, secs_in);
        let other = self.txs.iter().any(orphaned) || self.replaced.is_some_and(replaced);
        keccak256(format!("block {n} {other}").as_bytes())
    }

    /// Of the parent of the beacon block with execution block `n + 1`. It may have no
    /// payload, so no execution block tells it before that one.
    fn root(&self, n: u64) -> [u8; 32] {
        keccak256(&self.hash(n))
    }

    /// The random value of the commitment in block `n`, drand aside.
    fn next_value(&self, n: u64) -> [u8; 32] {
        match self.random {
            Random::Beacon => self.root(n + 1),
            _ => self.hash(n + 1),
        }
    }

    fn answer(&mut self, method: &str, params: &Value) -> Value {
        let hex = |n: u64| json!(format!("0x{n:x}"));
        let head = self.head();
        let mined = |t: &&Tx, head: u64| t.is_mined(head);
        match method {
            "eth_getBlockByNumber" => {
                let tag = params[0].as_str().unwrap();
                let n = u64::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap_or(head);
                let txs = self.txs.iter().filter(|t| mined(t, head) && t.block == n);
                let hashes: Vec<_> = txs.map(|t| hex0x(&keccak256(&t.raw))).collect();
                json!({
                    "number": hex(n), "hash": hex0x(&self.hash(n)), "parentHash": hex0x(&self.hash(n - 1)),
                    "timestamp": hex(self.genesis + n * SLOT_SECS),
                    "baseFeePerGas": hex(1_000_000_000), "transactions": hashes,
                })
            }
            "eth_maxPriorityFeePerGas" => hex(1),
            "eth_getTransactionCount" => {
                hex(self.txs.iter().filter(|t| mined(t, head)).count() as u64)
            }
            "eth_sendRawTransaction" => {
                let raw = hex::decode(&params[0].as_str().unwrap()[2..]).unwrap();
                let hash = hex0x(&keccak256(&raw));
                let fate = match self.fates.is_empty() {
                    true => Fate::Mined,
                    false => self.fates.remove(0),
                };
                self.txs.push(Tx {
                    raw,
                    block: head + 1,
                    fate,
                });
                json!(hash)
            }
            "eth_getTransactionReceipt" => {
                let of = |t: &&Tx| params[0] == hex0x(&keccak256(&t.raw)) && mined(t, head);
                match self.txs.iter().find(of) {
                    Some(t) => self.receipt(t),
                    None => Value::Null,
                }
            }
            _ => panic!("unexpected {method}"),
        }
    }

    /// The slot time at which `step` is committed, if it is now.
    fn time_of(&self, step: u8) -> Option<u64> {
        let head = self.head();
        let is = |t: &&Tx| t.step() == step && t.fate != Fate::Reverted && t.is_mined(head);
        let t = self.txs.iter().find(is)?;
        Some(self.genesis + t.block * SLOT_SECS)
    }

    fn receipt(&self, t: &Tx) -> Value {
        let arg = |i: usize| t.arg(i);
        let slot_time = u64::from_be_bytes(arg(3)[24..].try_into().unwrap());
        assert_eq!(slot_time, self.genesis + t.block * SLOT_SECS, "sent late");
        // As on chain, steps are committed in order.
        let earlier = |step| self.time_of(step).is_some_and(|time| time < slot_time);
        let in_order = t.step().checked_sub(1).is_none_or(earlier);
        let word = |v: u64| format!("{v:064x}");
        let at = match self.random {
            // One round per second from `genesis` on.
            Random::Drand => slot_time + ROUND_DELAY - self.genesis + 1,
            _ => t.block,
        };
        let source = word(self.random as u64) + &word(at);
        let event = "Committed(bytes32,address,uint256,uint32,bytes32,uint8,uint64)";
        let data = [arg(1), arg(2)].concat();
        json!({
            "status": if t.fate == Fate::Reverted || !in_order { "0x0" } else { "0x1" },
            "gasUsed": "0x15f90",
            "logs": [{
                "address": hex0x(&SESSION_LOG),
                "topics": [
                    hex0x(&keccak256(event.as_bytes())), hex0x(&[0xa1; 32]), hex0x(arg(0)),
                    format!("0x{}", word(QUESTION)),
                ],
                "data": format!("0x{}{source}", hex::encode(data)),
            }],
        })
    }
}

async fn serve_chain(chain: Arc<Mutex<Chain>>) -> String {
    let rpc = move |Json(q): Json<Value>| async move {
        let method = q["method"].as_str().unwrap();
        let mut chain = chain.lock().unwrap();
        if method == "eth_call" {
            let revert = |why| json!({"id": 1, "error": {"code": 3, "message": why}});
            let data = q["params"][0]["data"].as_str().unwrap();
            let step = || u8::from_str_radix(&data[data.len() - 2..], 16).unwrap();
            if data.starts_with(&hex0x(&selector("commitments(address,uint256,uint32)"))) {
                let time = chain.time_of(step()).unwrap_or_default();
                let words = [u64::from(time != 0), time, 0, 0];
                let words = words.map(|w| format!("{w:064x}")).concat();
                return Json(json!({"id": 1, "result": format!("0x{words}")}));
            }
            if !data.starts_with(&hex0x(&selector("randomness(address,uint256,uint32)"))) {
                // Asked for after a reverted transaction.
                return Json(revert("AlreadyCommitted"));
            }
            // As on chain: a block's root is there from the next block on.
            let of_step = |t: &&Tx| t.step() == step();
            let n = chain.txs.iter().rfind(of_step).unwrap().block;
            return Json(match chain.head() > n + 1 {
                true => json!({"id": 1, "result": hex0x(&chain.next_value(n))}),
                false => revert("RandomUnavailable"),
            });
        }
        let result = chain.answer(method, &q["params"]);
        Json(json!({"id": 1, "result": result}))
    };
    serve(Router::new().fallback(rpc)).await
}

/// As api.drand.sh: `<url>/<chain hash>/...`.
async fn serve_drand(genesis: u64) -> (String, ChainInfo) {
    let beacon = Arc::new(LocalBeacon::new(&LOCAL_TEST_SECRET, genesis, 1).unwrap());
    let info = beacon.info.clone();
    let shown = info.clone();
    let round = move |UrlPath(r): UrlPath<u64>| async move {
        let published = r <= beacon.info.round_at(unix_now());
        let beacon: Option<Beacon> = published.then(|| beacon.beacon(r));
        beacon.map(Json).ok_or(StatusCode::NOT_FOUND)
    };
    let api = Router::new()
        .route("/info", get(|| async move { Json(shown) }))
        .route("/public/{round}", get(round));
    let app = Router::new().nest(&format!("/{}", info.hash), api);
    (serve(app).await, info)
}

/// Two harnesses at a time: with more, a machine with few cores takes longer
/// for the MPC than a slot has, and every step misses its slot.
static TURNS: Semaphore = Semaphore::const_new(ALL_TURNS);
const ALL_TURNS: usize = 2;

struct Harness {
    dir: PathBuf,
    server_port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    notary_port: u16,
    chain: Arc<Mutex<Chain>>,
    committer: Arc<Committer>,
    drand: ChainInfo,
    _notary: Process,
    _turn: SemaphorePermit<'static>,
}

impl Harness {
    async fn new(name: &str) -> Self {
        Self::with(name, Random::Drand).await
    }

    async fn with(name: &str, random: Random) -> Self {
        Self::on_turn(name, random, TURNS.acquire().await.unwrap()).await
    }

    /// With no other harness beside it, for two steps at once.
    async fn alone(name: &str, random: Random) -> Self {
        let turns = TURNS.acquire_many(ALL_TURNS as u32).await.unwrap();
        Self::on_turn(name, random, turns).await
    }

    async fn on_turn(name: &str, random: Random, turn: SemaphorePermit<'static>) -> Self {
        // Before the children start: they need the CA.
        tls_dir();
        let dir =
            std::env::temp_dir().join(format!("guard-committed-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let notary_port = free_port();
        let key = concat!(env!("CARGO_MANIFEST_DIR"), "/notary/notary.key");
        let mut notary = Command::new(env!("CARGO_BIN_EXE_notary"));
        notary.args(["--listen", "127.0.0.1", "--port", &notary_port.to_string()]);
        notary.args(["--signing-key", key]);
        let notary = spawn(&mut notary, notary_port).await;

        let genesis = unix_now() - 5 * SLOT_SECS;
        let chain = Arc::new(Mutex::new(Chain {
            genesis,
            fates: Vec::new(),
            txs: Vec::new(),
            random,
            late: 0,
            replaced: None,
        }));
        let rpc = serve_chain(chain.clone()).await;
        let (drand_url, drand) = serve_drand(genesis).await;
        let refused = connect_drand(&drand_url, &drand.hash, false).await;
        assert!(refused.is_err(), "a beacon that anyone can sign");
        let source = match random {
            Random::Drand => connect_drand(&drand_url, &drand.hash, true).await.unwrap(),
            Random::Blockhash => Source::Blockhash,
            Random::Beacon => Source::Beacon,
        };
        let committer = Arc::new(Committer {
            chain_id: 31337,
            account: ACCOUNT,
            operator: Arc::new(operator()),
            session_log: SESSION_LOG,
            rpc: RpcChainView::new(&rpc).unwrap(),
            source,
            clock: SlotClock {
                genesis,
                slot_secs: SLOT_SECS,
                lead_secs: LEAD_SECS,
                settle_secs: SETTLE_SECS,
            },
            min_priority_fee: 2_000_000_000,
            events: {
                let events = EventLog::default();
                events.start(&dir.join("run.jsonl"), "", json!({"format": "guard-run/2"}));
                events
            },
            last_commitment: LastCommitment::default(),
        });
        let seen = Arc::new(Mutex::new(Vec::new()));
        Harness {
            server_port: tls_server(seen.clone()).await,
            dir,
            seen,
            notary_port,
            chain,
            committer,
            drand,
            _notary: notary,
            _turn: turn,
        }
    }

    fn notary(&self, step: u32) -> NotaryConfig {
        NotaryConfig::builder()
            .domain("127.0.0.1".to_string())
            .port(self.notary_port)
            .mode(NotaryMode::RemoteNonTLS)
            .max_total_sent(4096)
            .max_total_recv(8192)
            .signature(NotarySignature::Secp256k1Eth)
            .commit(Some(CommitSession {
                committer: self.committer.clone(),
                question: QUESTION.to_string().parse().unwrap(),
                step,
                last_slot_time: unix_now() + 300,
                dir: self.dir.clone(),
                hold: None,
            }))
            .build()
            .unwrap()
    }

    async fn fetch(&self, step: u32) -> anyhow::Result<ai_passport::fetch::FetchOutcome> {
        let url = format!("https://localhost:{}/price?ids=ethereum", self.server_port);
        notarised_get(
            &self.notary(step),
            &parse_https_url(&url).unwrap(),
            &Extractor::Json("/ethereum/usd".into()),
            256,
            true,
            &self.dir.join(format!("step-{step}.json")),
            &self.dir.join(format!("step-{step}.full.json")),
            None,
        )
        .await
    }

    async fn model_call(&self, step: u32, model: &str) -> anyhow::Result<PathBuf> {
        self.model_call_on(step, model, None).await
    }

    async fn model_call_on(
        &self,
        step: u32,
        model: &str,
        early: Option<CommittedConnection>,
    ) -> anyhow::Result<PathBuf> {
        let source = VecInputSource::new(vec!["What now?".to_string()]);
        let prover = TlsSingleShotProver::new(self.notary(step));
        let config = self.call(model)?;
        let run = prover.run_from(&config, early);
        Ok(with_input_source(source, run).await?[0].clone())
    }

    /// A page as step 0, and a model call whose connection opens as soon as the page's is committed.
    /// Returns why there was no early connection.
    async fn page_and_early_call(&self) -> Option<String> {
        let early = async {
            let last = &self.committer.last_commitment;
            last.wait_for(QUESTION.to_string().parse().unwrap(), 0)
                .await;
            let prover = TlsSingleShotProver::new(self.notary(1));
            prover
                .connect_early(&self.call("local-model").unwrap())
                .await
        };
        let (page, early) = tokio::join!(self.fetch(0), early);
        self.check(0, &page.unwrap().presentation);
        let (early, failed) = match early {
            Ok(early) => (Some(early), None),
            Err(e) => (None, Some(format!("{e:#}"))),
        };
        let reply = self.model_call_on(1, "local-model", early).await.unwrap();
        self.check(1, &reply);
        let (page, call) = (self.evidence(0), self.evidence(1));
        assert!(call.slot_time > page.slot_time);
        failed
    }

    fn call(&self, model: &str) -> anyhow::Result<ProveConfig> {
        Ok(ProveConfig::builder()
            .provider(
                ApiProvider::builder()
                    .kind("anthropic")?
                    .domain("localhost")
                    .port(self.server_port)
                    .api_key(API_KEY)
                    .build()?,
            )
            .model_id(model)
            .proofs_dir(self.dir.clone())
            .expected_exchanges(1u32)
            .max_tokens(64u32)
            .disclosure(Disclosure::AllButAuthHeader)
            .max_request_bytes(512u32)
            .max_response_bytes(512u32)
            .build()?)
    }

    fn evidence(&self, step: u32) -> Evidence {
        Evidence::read(&self.dir.join(format!("commitment-{step}.json"))).unwrap()
    }

    /// The connections that got a request, one for each step. A step has more
    /// connections when it missed a slot.
    fn sent(&self) -> Vec<Seen> {
        let mut seen = self.seen.lock().unwrap().clone();
        seen.retain(|s| !s.request.is_empty());
        seen
    }

    /// What holds for every committed step: the server got the value in
    /// its place, after the random value was out, and all of it follows from
    /// the presentation. Returns the request that the server got.
    fn check(&self, step: u32, presentation: &Path) -> Vec<u8> {
        let mut p = inspect_presentation(presentation).unwrap();
        let e = self.evidence(step);
        let seen = self.sent()[step as usize].clone();
        remove_value(&seen.request, &e.value).unwrap();

        // Everything is shown but the API key's value in each request.
        let all = [&seen.hold[..], &seen.request].concat();
        assert_eq!(p.sent.len(), all.len());
        let keys = String::from_utf8_lossy(&all).matches(API_KEY).count();
        let is_page = seen.request.starts_with(b"GET ");
        let holds = usize::from(e.random != Random::Drand);
        assert_eq!(keys, if is_page { 0 } else { 1 + holds });
        let hidden = API_KEY.len() * keys;
        let shown: usize = p.sent_disclosed.iter().map(|r| r.len()).sum();
        assert_eq!(shown, all.len() - hidden);
        let differ = p.sent.iter().zip(&all).filter(|(a, b)| a != b);
        assert_eq!(differ.count(), hidden);
        assert_eq!(p.recv_disclosed, std::slice::from_ref(&(0..p.recv.len())));
        match holds {
            0 => assert!(seen.hold.is_empty()),
            _ => assert_eq!(seen.hold, hold::request(&seen.request).unwrap()),
        }

        e.take_out(&mut p).unwrap();
        assert_eq!(
            p.sent.len(),
            remove_value(&seen.request, &e.value).unwrap().len()
        );
        assert!(p.recv.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert_eq!(contains(&p.recv, "2500.12"), is_page);
        assert!(!contains(&p.recv, "input_tokens"));

        let (first_byte, at) = seen.first_byte.unwrap();
        if e.random == Random::Drand {
            let drand = std::fs::read(self.dir.join(format!("drand-{step}.json"))).unwrap();
            let drand: Value = serde_json::from_slice(&drand).unwrap();
            let published = self.drand.round_time(drand["round"].as_u64().unwrap());
            assert_eq!(published, e.slot_time + ROUND_DELAY);
            assert!(at >= published, "a request byte before the drand round");
            assert_eq!(drand["sigG1"].as_str().unwrap().len(), 2 + 256);
        } else {
            let value = self.chain.lock().unwrap().next_value(e.block_number);
            assert_eq!(e.randomness, value, "not the value of the contract");
            let settled = e.slot_time + SLOT_SECS + SETTLE_SECS;
            assert!(at >= settled, "a request byte before the block settled");
        }
        println!(
            "step {step}: request {} ms after the handshake, {:?}",
            (first_byte - seen.handshake).as_millis(),
            e.timings
        );

        assert_eq!(p.signature_alg, "secp256k1eth");
        let text = std::fs::read_to_string(presentation).unwrap();
        assert!(!text.contains("guard."), "no extension of ours");
        seen.request
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fetch_and_model_call_are_committed_first() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("ai_passport=info")
        .with_test_writer()
        .try_init();
    let h = Harness::new("both").await;

    let fetch = h.fetch(0).await.unwrap();
    assert_eq!(fetch.extracted.text, "2500.12");
    let sent = h.check(0, &fetch.presentation);
    assert_eq!(h.check(0, &fetch.full_presentation), sent);
    // The pinned bytes, and only the parameter more.
    let url = format!("https://localhost:{}/price?ids=ethereum", h.server_port);
    let pinned = request_bytes(&parse_https_url(&url).unwrap());
    assert_eq!(fetch.request, pinned);
    let value = h.evidence(0).value;
    assert_eq!(sent, insert_parameter(&pinned, &value).unwrap());

    let presentation = h.model_call(1, "local-model").await.unwrap();
    let sent = h.check(1, &presentation);
    let sent = String::from_utf8_lossy(&sent);
    assert!(sent.contains(&metadata(&h.evidence(1).value)));
    assert!(!sent.contains("x-guard"));
    let p = inspect_presentation(&presentation).unwrap();
    assert!(contains(&p.recv, REPLY));

    // A whole reply that is no message is evidence like any other.
    let presentation = h.model_call(2, PAGE_MODEL).await.unwrap();
    h.check(2, &presentation);
    let p = inspect_presentation(&presentation).unwrap();
    assert!(contains(&p.recv, PAGE));

    let events = std::fs::read_to_string(h.dir.join("run.jsonl")).unwrap();
    let events: Vec<Value> = events
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // Without the reply, which the agent logs.
    assert_eq!(events[0]["format"], "guard-run/2");
    let kinds: Vec<_> = events[1..6].iter().map(|e| e["kind"].as_str()).collect();
    let expected = ["connect", "commit", "random", "request", "signed"];
    assert_eq!(kinds, expected.map(Some));
    assert_eq!(events[3]["inRequest"], hex0x(&value));
    assert_eq!(events[6]["step"], 1);

    // A refusal of the API is no answer, and the step stays bound to it.
    for why in ["429", "never retried"] {
        let e = h.model_call(3, BUSY_MODEL).await.unwrap_err();
        assert!(format!("{e:#}").contains(why), "{e:#}");
    }

    // No second connection for a step, not even a TCP one, also when only
    // the chain still knows of the first.
    let e = h.fetch(0).await.unwrap_err();
    assert!(format!("{e:#}").contains("never retried"), "{e:#}");
    std::fs::remove_file(h.dir.join("commitment-0.json")).unwrap();
    let e = h.fetch(0).await.unwrap_err();
    assert!(format!("{e:#}").contains("by an earlier run"), "{e:#}");
    assert_eq!(h.sent().len(), 4);
    std::fs::remove_dir_all(&h.dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missed_slot_costs_only_the_connection() {
    let h = Harness::new("missed").await;
    h.chain.lock().unwrap().fates = vec![Fate::Dropped];
    let fetch = h.fetch(0).await.unwrap();
    h.check(0, &fetch.presentation);
    let e = h.evidence(0);
    assert_eq!(e.misses, 1);

    let seen = h.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].first_byte.is_none() && seen[0].request.is_empty());

    let tried = |n: u32| -> Value {
        let file = h.dir.join(format!("commitment-0.try-{n}.json"));
        serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap()
    };
    let (first, second) = (tried(0), tried(1));
    assert_eq!(second["txHash"], e.tx_hash);
    for k in ["salt", "clientRandom", "serverRandom", "serverKey"] {
        assert_ne!(first[k], second[k], "{k}");
    }
    // The dropped transaction is replaced.
    assert_eq!(first["nonce"], second["nonce"]);
    assert!(first["priorityFee"].as_u64() < second["priorityFee"].as_u64());
    std::fs::remove_dir_all(&h.dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_commitment_sends_nothing() {
    let h = Harness::new("refused").await;
    h.chain.lock().unwrap().fates = vec![Fate::Reverted];
    let e = format!("{:#}", h.fetch(0).await.unwrap_err());
    assert!(
        e.contains("refused the commitment of step 0") && e.contains("AlreadyCommitted"),
        "{e}"
    );
    let seen = loop {
        if let Some(s) = h.seen.lock().unwrap().first() {
            break s.clone();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(seen.first_byte.is_none() && seen.request.is_empty());
    assert!(!h.dir.join("commitment-0.json").exists());
    assert!(!h.dir.join("step-0.json").exists());
    std::fs::remove_dir_all(&h.dir).unwrap();
}

/// A fetch and a model call, held open until the next block gives the value.
async fn both_wait_for_the_next_block(h: &Harness) {
    let fetch = h.fetch(0).await.unwrap();
    assert_eq!(fetch.extracted.text, "2500.12");
    let sent = h.check(0, &fetch.presentation);
    assert_eq!(h.check(0, &fetch.full_presentation), sent);
    assert_eq!(
        remove_value(&sent, &h.evidence(0).value).unwrap(),
        fetch.request
    );
    let presentation = h.model_call(1, "local-model").await.unwrap();
    h.check(1, &presentation);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn value_is_the_next_block_hash() {
    let h = Harness::with("blockhash", Random::Blockhash).await;
    both_wait_for_the_next_block(&h).await;

    // The hold request is refused: no evidence, and no second try.
    for why in [
        "the hold request was answered with HTTP 429",
        "never retried",
    ] {
        let e = h.model_call(2, BUSY_HOLD_MODEL).await.unwrap_err();
        assert!(format!("{e:#}").contains(why), "{e:#}");
    }
    std::fs::remove_dir_all(&h.dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_log_tells_the_beacon_root_a_block_later() {
    let h = Harness::with("beacon", Random::Beacon).await;
    both_wait_for_the_next_block(&h).await;
    for step in [0, 1] {
        assert!(sent_at(&h, step) >= h.evidence(step as u32).slot_time + 2 * SLOT_SECS);
    }
    std::fs::remove_dir_all(&h.dir).unwrap();
}

/// When the first byte of the request of step `step` arrived.
fn sent_at(h: &Harness, step: usize) -> u64 {
    h.sent()[step].first_byte.unwrap().1
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn orphaned_commitment_costs_only_the_connection() {
    let h = Harness::with("orphaned", Random::Blockhash).await;
    h.chain.lock().unwrap().fates = vec![Fate::Orphaned];
    let fetch = h.fetch(0).await.unwrap();
    h.check(0, &fetch.presentation);
    assert_eq!(h.evidence(0).misses, 1);
    let seen = h.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert!(!seen[0].hold.is_empty() && seen[0].request.is_empty());
    std::fs::remove_dir_all(&h.dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn early_connection_opens_while_the_page_waits() {
    let h = kept_early_call("early", Random::Beacon, &[]).await;
    let (page, call) = (h.evidence(0), h.evidence(1));
    assert_eq!((page.misses, call.misses), (0, 0));
    // At the latest: it may have waited for its slot after the set-up.
    let set_up_from = call.slot_time - LEAD_SECS - call.timings.mpc_setup / 1000;
    assert!(set_up_from < sent_at(&h, 0), "not early");
    std::fs::remove_dir_all(&h.dir).unwrap();
}

/// A page and an early call that kept its slot. A debug build on a busy machine can miss it, so
/// there are three tries.
async fn kept_early_call(name: &str, random: Random, fates: &[Fate]) -> Harness {
    for _ in 0..3 {
        let h = Harness::alone(name, random).await;
        h.chain.lock().unwrap().fates = fates.to_vec();
        match h.page_and_early_call().await {
            None => return h,
            Some(why) => assert_eq!(why, "it missed its slot"),
        }
    }
    panic!("three early connections in a row missed their slot");
}

/// The block of the page's commitment is replaced, so the contract refuses the early one. Both
/// steps start again, one after the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn early_connection_ends_if_the_page_starts_again() {
    let h = Harness::alone("early-orphaned", Random::Blockhash).await;
    h.chain.lock().unwrap().fates = vec![Fate::Orphaned];
    let failed = h.page_and_early_call().await;
    assert_eq!(failed.as_deref(), Some("it missed its slot"));
    assert_eq!((h.evidence(0).misses, h.evidence(1).misses), (1, 1));
    std::fs::remove_dir_all(&h.dir).unwrap();
}

/// The block of the early commitment is replaced while the page is still open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn early_connection_whose_block_is_replaced_is_dropped() {
    let fates = [Fate::Mined, Fate::Orphaned];
    let h = kept_early_call("early-replaced", Random::Blockhash, &fates).await;
    assert_eq!((h.evidence(0).misses, h.evidence(1).misses), (0, 1));
    std::fs::remove_dir_all(&h.dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaced_next_block_gives_the_new_value() {
    let h = Harness::with("replaced", Random::Blockhash).await;
    h.chain.lock().unwrap().replaced = Some(1);
    let fetch = h.fetch(0).await.unwrap();
    // `check` compares with the value of the new block.
    h.check(0, &fetch.presentation);
    assert_eq!(h.evidence(0).misses, 0);
    std::fs::remove_dir_all(&h.dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_next_block_needs_one_on_top() {
    let h = Harness::with("late", Random::Blockhash).await;
    h.chain.lock().unwrap().late = SETTLE_SECS + 1;
    let fetch = h.fetch(0).await.unwrap();
    h.check(0, &fetch.presentation);
    assert!(sent_at(&h, 0) >= h.evidence(0).slot_time + 2 * SLOT_SECS);
    std::fs::remove_dir_all(&h.dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_source_than_the_aid_names_stops_the_step() {
    let h = Harness::with("source", Random::Beacon).await;
    h.chain.lock().unwrap().random = Random::Blockhash;
    let e = format!("{:#}", h.fetch(0).await.unwrap_err());
    assert!(e.contains("from source 2, but the AID says Beacon"), "{e}");
    assert!(!h.dir.join("commitment-0.json").exists());
    std::fs::remove_dir_all(&h.dir).unwrap();
}
