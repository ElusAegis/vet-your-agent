//! Commit-first sessions (guard `docs/SESSIONS.md`) through real MPC-TLS,
//! offline: a proven fetch and a model call against a local TLS 1.2 server,
//! a stand-in for L1 with its session log, a local drand beacon, and a notary
//! that knows nothing of GUARD.
//!
//! The notary is `$STOCK_NOTARY_BIN` (`stock-notary/`, the unmodified
//! TLSNotary release) if set, else this crate's `notary` without any GUARD
//! option, which speaks the same protocol. Needs the `openssl` tool.

use ai_passport::commit::session::{connect_drand, CommitSession, Committer, SlotClock};
use ai_passport::commit::{header_line, insert_header_line, Evidence};
use ai_passport::fetch::{notarised_get, parse_https_url, request_bytes, Extractor};
use ai_passport::notary::{NotarySignature, EXTRA_ROOT_CA_ENV};
use ai_passport::session_label::chain::{selector, RpcChainView};
use ai_passport::session_label::drand::{Beacon, ChainInfo, LocalBeacon, LOCAL_TEST_SECRET};
use ai_passport::session_label::{hex0x, keccak256, unix_now, SessionSigner};
use ai_passport::{
    inspect_presentation, with_input_source, ApiProvider, Disclosure, NotaryConfig, NotaryMode,
    ProveConfig, Prover, TlsSingleShotProver, VecInputSource,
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

const SESSION_LOG: [u8; 20] = [0x5e; 20];
const ACCOUNT: [u8; 20] = [0xa1; 20];
const QUESTION: u64 = 7;
/// Short slots, and a lead that a debug build's handshake fits in.
const SLOT_SECS: u64 = 5;
const LEAD_SECS: u64 = 4;
/// From a slot to its drand round.
const ROUND_DELAY: u64 = 1;
const API_KEY: &str = "sk-local-test";
const REPLY: &str = "a reply without any decision";
/// This model answers with something that is no message at all.
const PAGE_MODEL: &str = "page-model";
const PAGE: &str = "Service page";
/// This one is overloaded.
const BUSY_MODEL: &str = "busy-model";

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
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut s = Seen {
                handshake: Instant::now(),
                first_byte: None,
                request: Vec::new(),
            };
            let mut buf = [0u8; 4096];
            while !complete(&s.request) {
                match tls.read(&mut buf).await {
                    Ok(n) if n > 0 => {
                        s.first_byte
                            .get_or_insert_with(|| (Instant::now(), unix_now()));
                        s.request.extend_from_slice(&buf[..n]);
                    }
                    _ => break,
                }
            }
            if complete(&s.request) {
                let body = match s.request.starts_with(b"GET ") {
                    true => json!({"ethereum": {"usd": 2500.12}}).to_string(),
                    _ if contains(&s.request, PAGE_MODEL) => PAGE.to_string(),
                    false => json!({
                        "content": [{"type": "text", "text": REPLY}],
                        "stop_reason": "end_turn",
                    })
                    .to_string(),
                };
                let status = match contains(&s.request, BUSY_MODEL) {
                    true => "429 Too Many Requests",
                    false => "200 OK",
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                tls.write_all(reply.as_bytes()).await.unwrap();
                tls.shutdown().await.ok();
            }
            seen.lock().unwrap().push(s);
        }
    });
    port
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
}

struct Tx {
    raw: Vec<u8>,
    /// The number of its block.
    block: u64,
    fate: Fate,
}

/// L1 with a block at every slot, and the session log. Transactions go into
/// the next block, in the order of `fates`, then `Mined`.
struct Chain {
    genesis: u64,
    fates: Vec<Fate>,
    txs: Vec<Tx>,
}

impl Chain {
    fn head(&self) -> u64 {
        (unix_now() - self.genesis) / SLOT_SECS
    }

    fn answer(&mut self, method: &str, params: &Value) -> Value {
        let hex = |n: u64| json!(format!("0x{n:x}"));
        let mined = |t: &&Tx, head: u64| t.fate != Fate::Dropped && t.block <= head;
        let head = self.head();
        match method {
            "eth_getBlockByNumber" => {
                let tag = params[0].as_str().unwrap();
                let n = u64::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap_or(head);
                let txs = self.txs.iter().filter(|t| mined(t, head) && t.block == n);
                let hashes: Vec<_> = txs.map(|t| hex0x(&keccak256(&t.raw))).collect();
                json!({
                    "number": hex(n), "timestamp": hex(self.genesis + n * SLOT_SECS),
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

    fn receipt(&self, t: &Tx) -> Value {
        let call = selector("commit(address,uint32,bytes32,uint64)");
        let at = t.raw.windows(4).position(|w| w == call).unwrap() + 4;
        let arg = |i: usize| &t.raw[at + 32 * i..at + 32 * (i + 1)];
        let slot_time = u64::from_be_bytes(arg(3)[24..].try_into().unwrap());
        assert_eq!(slot_time, self.genesis + t.block * SLOT_SECS, "sent late");
        let word = |v: u64| format!("{v:064x}");
        // One round per second from `genesis` on.
        let round = word(slot_time + ROUND_DELAY - self.genesis + 1);
        let event = "Committed(address,uint256,uint32,bytes32,uint64)";
        let data = [arg(1), arg(2)].concat();
        json!({
            "status": if t.fate == Fate::Mined { "0x1" } else { "0x0" },
            "gasUsed": "0x15f90",
            "logs": [{
                "address": hex0x(&SESSION_LOG),
                "topics": [
                    hex0x(&keccak256(event.as_bytes())), hex0x(arg(0)), format!("0x{}", word(QUESTION)),
                ],
                "data": format!("0x{}{round}", hex::encode(data)),
            }],
        })
    }
}

async fn serve_chain(chain: Arc<Mutex<Chain>>) -> String {
    let rpc = move |Json(q): Json<Value>| async move {
        let method = q["method"].as_str().unwrap();
        // The session log's refusal, asked for after a reverted transaction.
        if method == "eth_call" {
            return Json(json!({"id": 1, "error": {"code": 3, "message": "AlreadyCommitted"}}));
        }
        let result = chain.lock().unwrap().answer(method, &q["params"]);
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

struct Harness {
    dir: PathBuf,
    server_port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    notary_port: u16,
    chain: Arc<Mutex<Chain>>,
    committer: Arc<Committer>,
    drand: ChainInfo,
    _notary: Process,
}

impl Harness {
    async fn new(name: &str) -> Self {
        // Before the children start: they need the CA.
        tls_dir();
        let dir =
            std::env::temp_dir().join(format!("guard-committed-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let notary_port = free_port();
        let key = concat!(env!("CARGO_MANIFEST_DIR"), "/notary/notary.key");
        let mut notary = match std::env::var_os("STOCK_NOTARY_BIN") {
            Some(bin) => {
                println!("notary: {}", bin.to_string_lossy());
                let mut c = Command::new(bin);
                c.args(["--listen", &format!("127.0.0.1:{notary_port}")]);
                c
            }
            None => {
                let mut c = Command::new(env!("CARGO_BIN_EXE_notary"));
                c.args(["--listen", "127.0.0.1", "--port", &notary_port.to_string()]);
                c
            }
        };
        notary.args(["--signing-key", key]);
        let notary = spawn(&mut notary, notary_port).await;

        let genesis = unix_now() - 5 * SLOT_SECS;
        let chain = Arc::new(Mutex::new(Chain {
            genesis,
            fates: Vec::new(),
            txs: Vec::new(),
        }));
        let rpc = serve_chain(chain.clone()).await;
        let (drand_url, drand) = serve_drand(genesis).await;
        let refused = connect_drand(&drand_url, &drand.hash, false).await;
        assert!(refused.is_err(), "a beacon that anyone can sign");
        let committer = Arc::new(Committer {
            chain_id: 31337,
            account: ACCOUNT,
            operator: Arc::new(operator()),
            session_log: SESSION_LOG,
            rpc: RpcChainView::new(&rpc).unwrap(),
            drand: connect_drand(&drand_url, &drand.hash, true).await.unwrap(),
            clock: SlotClock {
                genesis,
                slot_secs: SLOT_SECS,
                lead_secs: LEAD_SECS,
            },
            min_priority_fee: 2_000_000_000,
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
        let config = ProveConfig::builder()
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
            .build()?;
        let source = VecInputSource::new(vec!["What now?".to_string()]);
        let prover = TlsSingleShotProver::new(self.notary(step));
        let files = with_input_source(source, prover.run(&config)).await?;
        Ok(files[0].clone())
    }

    fn evidence(&self, step: u32) -> Evidence {
        Evidence::read(&self.dir.join(format!("commitment-{step}.json"))).unwrap()
    }

    /// What holds for every committed step: the server got the header line
    /// directly after the request line, after the drand round was out, and
    /// all of it follows from the presentation. Returns the bytes sent.
    fn check(&self, step: u32, presentation: &Path) -> Vec<u8> {
        let p = inspect_presentation(presentation).unwrap();
        let e = self.evidence(step);
        e.check(&p.handshake.unwrap()).unwrap();
        e.check_sent(&p.sent).unwrap();
        let drand = std::fs::read(self.dir.join(format!("drand-{step}.json"))).unwrap();
        let drand: Value = serde_json::from_slice(&drand).unwrap();
        assert_eq!(drand["round"], e.drand_round);
        assert_eq!(drand["sigG1"].as_str().unwrap().len(), 2 + 256);

        let seen = self.seen.lock().unwrap()[(step + e.misses) as usize].clone();
        let line_end = seen.request.windows(2).position(|w| w == b"\r\n").unwrap() + 2;
        assert!(seen.request[line_end..].starts_with(header_line(&e.value).as_bytes()));
        let hidden = API_KEY.len();
        let shown: usize = p.sent_disclosed.iter().map(|r| r.len()).sum();
        assert_eq!(p.sent.len(), seen.request.len());
        if seen.request.starts_with(b"GET ") {
            assert_eq!(p.sent, seen.request);
        } else {
            // Everything but the API key's value.
            assert_eq!(shown, p.sent.len() - hidden);
            let differ = p.sent.iter().zip(&seen.request).filter(|(a, b)| a != b);
            assert_eq!(differ.count(), hidden);
        }

        let (first_byte, at) = seen.first_byte.unwrap();
        let published = self.drand.round_time(e.drand_round);
        assert_eq!(published, e.slot_time + ROUND_DELAY);
        assert!(at >= published, "a request byte before the drand round");
        println!(
            "step {step}: request {} ms after the handshake, {:?}",
            (first_byte - seen.handshake).as_millis(),
            e.timings
        );

        assert!(p.guard_sessions.is_empty() && p.guard_steps.is_empty());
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
    // The pinned bytes, and only the header line more.
    let url = format!("https://localhost:{}/price?ids=ethereum", h.server_port);
    let pinned = request_bytes(&parse_https_url(&url).unwrap());
    assert_eq!(fetch.request, pinned);
    let value = h.evidence(0).value;
    assert_eq!(sent, insert_header_line(&pinned, &value).unwrap());

    let presentation = h.model_call(1, "local-model").await.unwrap();
    let sent = h.check(1, &presentation);
    let head = "POST /v1/messages HTTP/1.1\r\nx-guard-commitment: 0x";
    assert!(sent.starts_with(head.as_bytes()));
    let p = inspect_presentation(&presentation).unwrap();
    assert!(contains(&p.recv, REPLY));

    // A whole reply that is no message is evidence like any other.
    let presentation = h.model_call(2, PAGE_MODEL).await.unwrap();
    h.check(2, &presentation);
    let p = inspect_presentation(&presentation).unwrap();
    assert!(contains(&p.recv, PAGE));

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
    assert_eq!(h.seen.lock().unwrap().len(), 4);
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
