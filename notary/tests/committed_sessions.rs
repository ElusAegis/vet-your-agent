//! Commit-first sessions (guard `docs/SESSIONS.md`) through real MPC-TLS,
//! offline: a proven fetch and a model call against a local TLS 1.2 server,
//! two `guard-signer` processes, and a notary that knows nothing of GUARD.
//!
//! The notary is `$STOCK_NOTARY_BIN` (`stock-notary/`, the unmodified
//! TLSNotary release) if set, else this crate's `notary` without any GUARD
//! option, which speaks the same protocol. Needs the `openssl` tool.

use ai_passport::commit::{
    check_commitment_file, check_sent_request, header_line, insert_header_line, key_hash,
    Commitment, SignRequest, SignedCommitment,
};
use ai_passport::fetch::{notarised_get, parse_https_url, request_bytes, Extractor};
use ai_passport::notary::{NotarySignature, EXTRA_ROOT_CA_ENV};
use ai_passport::session_label::chain::selector;
use ai_passport::session_label::{hex0x, unix_now, SessionLabel, SessionSigner};
use ai_passport::{
    inspect_presentation, with_input_source, ApiProvider, Disclosure, NotaryConfig, NotaryMode,
    ProveConfig, Prover, TlsSingleShotProver, VecInputSource,
};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const POOL: [u8; 20] = [0xb2; 20];
const ACCOUNT: [u8; 20] = [0xa1; 20];
const BLOCK: u64 = 90;
const SLOT: u64 = 7;
const API_KEY: &str = "sk-local-test";
const REPLY: &str = "a reply without any decision";
/// This model answers with something that is no message at all.
const PAGE_MODEL: &str = "page-model";
const PAGE: &str = "Service page";
/// How long the signers take, so that an early request would show.
const SIGNER_DELAY: Duration = Duration::from_millis(400);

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
    /// Of the request.
    first_byte: Option<Instant>,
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
                        s.first_byte.get_or_insert_with(Instant::now);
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
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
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

/// The chain: `ACCOUNT` owes an answer, and `operator()` runs it.
async fn chain() -> String {
    async fn rpc(Json(q): Json<Value>) -> Json<Value> {
        let word = |v: u64| format!("{v:064x}");
        let data = q["params"][0]["data"].as_str().unwrap_or_default();
        let result = match q["method"].as_str().unwrap() {
            "eth_chainId" => "0x7a69".to_string(),
            "eth_blockNumber" => "0x64".to_string(),
            _ if data.starts_with(&hex0x(&selector("dutyOf(address)"))) => {
                let now = unix_now();
                format!("0x{}", [1, SLOT, BLOCK, now, now + 600].map(word).concat())
            }
            _ => format!("0x{}{}", "0".repeat(24), hex::encode(operator().address)),
        };
        Json(json!({"id": 1, "result": result}))
    }
    serve(Router::new().fallback(rpc)).await
}

/// In front of a signer: slow, and notes when an answer leaves.
#[derive(Clone)]
struct Door {
    signer: String,
    answered: Arc<Mutex<Vec<Instant>>>,
}

async fn forward(State(d): State<Door>, body: String) -> Response {
    let request = reqwest::Client::new()
        .post(format!("{}/sign", d.signer))
        .header("content-type", "application/json")
        .body(body);
    let answer = request.send().await.unwrap();
    let (status, text) = (answer.status(), answer.text().await.unwrap());
    tokio::time::sleep(SIGNER_DELAY).await;
    d.answered.lock().unwrap().push(Instant::now());
    (status, text).into_response()
}

struct Harness {
    dir: PathBuf,
    server_port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    notary_port: u16,
    signers: Vec<String>,
    doors: Vec<String>,
    answered: Arc<Mutex<Vec<Instant>>>,
    _processes: Vec<Process>,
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
        let mut processes = vec![spawn(&mut notary, notary_port).await];

        let rpc = chain().await;
        let answered = Arc::new(Mutex::new(Vec::new()));
        let (mut signers, mut doors) = (Vec::new(), Vec::new());
        for byte in [1u8, 2] {
            let port = free_port();
            let mut c = Command::new(env!("CARGO_BIN_EXE_guard-signer"));
            c.args(["--listen", &format!("127.0.0.1:{port}")])
                .args(["--key", &hex0x(&[byte; 32]), "--rpc", &rpc])
                .args(["--chain-id", "31337", "--pool", &hex0x(&POOL), "--log"])
                .arg(dir.join(format!("signer-{byte}.jsonl")));
            processes.push(spawn(&mut c, port).await);
            let signer = format!("http://127.0.0.1:{port}");
            let door = Door {
                signer: signer.clone(),
                answered: answered.clone(),
            };
            let app = Router::new().route("/sign", post(forward));
            signers.push(signer);
            doors.push(serve(app.with_state(door)).await);
        }
        let seen = Arc::new(Mutex::new(Vec::new()));
        Harness {
            server_port: tls_server(seen.clone()).await,
            dir,
            seen,
            notary_port,
            signers,
            doors,
            answered,
            _processes: processes,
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
            .commit(Some(ai_passport::commit::CommitSession {
                label: SessionLabel {
                    chain_id: 31337,
                    account: ACCOUNT,
                    slot: SLOT,
                },
                block_number: BLOCK,
                step,
                operator: Arc::new(operator()),
                signers: self.doors.clone(),
                threshold: 2,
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

    /// What holds for every committed step: the server got the header line
    /// directly after the request line, after both signers had answered, and
    /// all of it follows from the presentation. Returns the bytes sent.
    fn check(&self, step: u32, presentation: &Path) -> Vec<u8> {
        let p = inspect_presentation(presentation).unwrap();
        let key = p.server_key.unwrap();
        let file = self.dir.join(format!("commitment-{step}.json"));
        let value = check_commitment_file(&file, &key).unwrap();
        check_sent_request(&file, &key, &p.sent).unwrap();

        let seen = self.seen.lock().unwrap()[step as usize].clone();
        let line_end = seen.request.windows(2).position(|w| w == b"\r\n").unwrap() + 2;
        assert!(seen.request[line_end..].starts_with(header_line(&value).as_bytes()));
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

        let answered = self.answered.lock().unwrap();
        let last = answered[2 * step as usize + 1];
        let first_byte = seen.first_byte.unwrap();
        assert!(first_byte > last, "a request byte before the signatures");
        println!(
            "step {step}: request {} ms after the handshake, {} ms after the last signature",
            (first_byte - seen.handshake).as_millis(),
            (first_byte - last).as_millis()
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
    let key = inspect_presentation(&fetch.presentation)
        .unwrap()
        .server_key;
    let value = check_commitment_file(&h.dir.join("commitment-0.json"), &key.unwrap()).unwrap();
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

    // Both signers hold both commitments, for anyone to post on chain.
    for signer in &h.signers {
        let r = reqwest::get(format!("{signer}/commitments")).await.unwrap();
        let signed: Vec<SignedCommitment> = r.json().await.unwrap();
        let steps: Vec<u32> = signed.iter().map(|s| s.commitment.step).collect();
        assert_eq!(steps, [0, 1, 2]);
    }

    // No second connection for a step, not even a TCP one.
    let e = h.fetch(0).await.unwrap_err();
    assert!(format!("{e:#}").contains("never retried"), "{e:#}");
    assert_eq!(h.seen.lock().unwrap().len(), 3);
    std::fs::remove_dir_all(&h.dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_step_sends_nothing() {
    let h = Harness::new("refused").await;
    // One signer has signed another connection for step 0.
    let other = Commitment {
        chain_id: 31337,
        account: ACCOUNT,
        slot: SLOT,
        block_number: BLOCK,
        step: 0,
        key_hash: key_hash(&[4; 65]),
    };
    let request = SignRequest::sign(other, unix_now() + 60, &operator()).unwrap();
    let post = reqwest::Client::new().post(format!("{}/sign", h.signers[1]));
    assert!(post
        .json(&request)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    let e = format!("{:#}", h.fetch(0).await.unwrap_err());
    assert!(e.contains("1 of 2 signatures") && e.contains("409"), "{e}");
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
