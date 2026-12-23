//! Runs the real `notary` binary with `--session-log` on localhost and talks
//! the GRD1 preamble to it (no MPC-TLS: the session-label admission happens
//! before the tlsn session). The chain is a mock JSON-RPC server in this
//! process (or anvil, when installed, for the eth_call latency). Full
//! notarisations with labels are covered by `scripts/e2e-session-label.sh`.

use ai_passport::session_label::chain::{
    NEXT_SLOT_SIG, PAUSED_SIG, SESSION_POLICY_SIG, WITNESS_POLICY_SIG,
};
use ai_passport::session_label::{
    chain::selector, eth_address, hex0x, request_session_start, AccountState, Admission,
    BeaconSource, ChainInfo, ChainView, DrandClient, LocalBeacon, RpcChainView, SessionLabel,
    SessionLog, SessionPolicy, SessionRequest, SessionSigner, SessionStart, SlotState, WitnessAck,
    WitnessPolicy, WitnessRequest, ALREADY_STARTED,
};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::compat::TokioAsyncReadCompatExt;

/// Compressed public key of the notary's `--insecure-test-key`.
const TEST_KEY_PUB: &str = "037b48f19c139b6888fb5e383a4d72c2335186fd5858e7ae743ab4bf8e071b06e7";
const HOST_KEY: [u8; 32] = [0x48; 32];
/// The raw secret of `--insecure-test-key` (notary/notary/notary.key, TLSNotary's PUBLIC fixture).
const NOTARY_TEST_KEY: [u8; 32] = [
    0x6c, 0x60, 0xa6, 0x9b, 0xe5, 0x87, 0xc7, 0x09, 0x4a, 0x28, 0xa4, 0x56, 0x75, 0xd7, 0xce, 0xd3,
    0x64, 0xe6, 0xa4, 0xce, 0xfc, 0xec, 0x12, 0x50, 0xba, 0x85, 0x6b, 0x1d, 0xe0, 0x88, 0xe6, 0xfe,
];
const ACCOUNT: &str = "0x00000000000000000000000000000000000A11CE";

fn notary_addr() -> [u8; 20] {
    eth_address(&hex::decode(TEST_KEY_PUB).unwrap()).unwrap()
}

fn host() -> SessionSigner {
    SessionSigner::new(&HOST_KEY).unwrap()
}

// ------------------------------------------------------------- mock chain

/// Minimal JSON-RPC server: eth_chainId = 31337, and eth_call answers
/// sessionPolicy()/paused()/nextSlot() of ACCOUNT from `state` (any other
/// address has no code: empty return data).
struct MockRpc {
    url: String,
    state: Arc<Mutex<AccountState>>,
    /// witnessPolicy(): (witnesses, threshold); empty: the call returns no data.
    witnesses: Arc<Mutex<(Vec<[u8; 20]>, u8)>>,
    /// The next this many sessionPolicy() calls fail (an RPC error).
    fail_policy: Arc<AtomicU64>,
}

async fn mock_rpc(state: AccountState) -> MockRpc {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let state = Arc::new(Mutex::new(state));
    let witnesses = Arc::new(Mutex::new((Vec::new(), 0u8)));
    let fail_policy = Arc::new(AtomicU64::new(0));
    let st = state.clone();
    let wt = witnesses.clone();
    let fp = fail_policy.clone();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let st = st.clone();
            let wt = wt.clone();
            let fp = fp.clone();
            tokio::spawn(async move {
                // keep-alive: serve requests until the client closes
                let mut buf = Vec::new();
                loop {
                    let Some(body) = read_http_body(&mut tcp, &mut buf).await else {
                        return;
                    };
                    let policy = String::from_utf8_lossy(&body)
                        .contains(&hex::encode(selector(SESSION_POLICY_SIG)));
                    let resp = if policy && take_one(&fp) {
                        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"rate limited"}}"#
                            .to_string()
                    } else {
                        answer(&body, &st.lock().unwrap(), &wt.lock().unwrap())
                    };
                    let out = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{resp}",
                        resp.len()
                    );
                    if tcp.write_all(out.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    MockRpc {
        url,
        state,
        witnesses,
        fail_policy,
    }
}

async fn read_http_body(tcp: &mut TcpStream, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map(|v| v.trim().parse().unwrap())
                .unwrap_or(0);
            if buf.len() >= end + 4 + len {
                let body = buf[end + 4..end + 4 + len].to_vec();
                buf.drain(..end + 4 + len);
                return Some(body);
            }
        }
        let mut chunk = [0u8; 4096];
        let n = tcp.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn word_u(v: u128) -> String {
    format!("{v:064x}")
}

fn word_a(a: &[u8; 20]) -> String {
    format!("{:0>64}", hex::encode(a))
}

fn answer(body: &[u8], s: &AccountState, w: &(Vec<[u8; 20]>, u8)) -> String {
    let req: serde_json::Value = serde_json::from_slice(body).unwrap();
    let id = req["id"].clone();
    let result = match req["method"].as_str().unwrap() {
        "eth_chainId" => "0x7a69".to_string(),
        "eth_blockNumber" => "0x2a".to_string(),
        "eth_call" => {
            let to = req["params"][0]["to"].as_str().unwrap().to_lowercase();
            let data = req["params"][0]["data"].as_str().unwrap();
            let sel = |sig| hex0x(&selector(sig));
            let evil = to.starts_with("0x00000000000000000000000000000000000e0e");
            if to != ACCOUNT.to_lowercase() && !evil {
                "0x".into()
            } else if data == sel(SESSION_POLICY_SIG) {
                format!(
                    "0x{}{}{}{}{}",
                    word_a(&s.session_notary),
                    word_a(&if evil {
                        SessionSigner::new(&[0x66; 32]).unwrap().address
                    } else {
                        s.session_host
                    }),
                    word_u(s.abort_grace as u128),
                    word_u(s.abort_penalty),
                    word_u(s.reporter_reward)
                )
            } else if data == sel(PAUSED_SIG) {
                format!("0x{}", word_u(s.paused as u128))
            } else if data == sel(NEXT_SLOT_SIG) {
                format!("0x{}", word_u(s.next_slot as u128))
            } else if data == sel(WITNESS_POLICY_SIG) && w.1 > 0 {
                let mut out = format!(
                    "0x{}{}{}",
                    word_u(64),
                    word_u(w.1 as u128),
                    word_u(w.0.len() as u128)
                );
                for a in &w.0 {
                    out.push_str(&word_a(a));
                }
                out
            } else {
                "0x".into()
            }
        }
        m => panic!("unexpected RPC method {m}"),
    };
    serde_json::json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
}

fn good_state(next_slot: u64) -> AccountState {
    AccountState {
        session_notary: notary_addr(),
        session_host: host().address,
        abort_grace: 60,
        next_slot,
        ..Default::default()
    }
}

// ------------------------------------------------------------- notary

struct Notary {
    child: Child,
    port: u16,
    feed: u16,
    _drand: Drand,
}

impl Drop for Notary {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A `drand-local` child (quicknet scheme, test key).
struct Drand {
    child: Child,
    url: String,
    info: PathBuf,
}

impl Drop for Drand {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_drand(dir: &Path, period: u64) -> Drand {
    let port = free_port();
    let info = dir.join(format!("drand-info-{port}.json"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_drand-local"))
        .args(["--listen", &format!("127.0.0.1:{port}")])
        .args(["--period", &period.to_string()])
        .arg("--write-info")
        .arg(&info)
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            std::fs::File::create(dir.join(format!("drand-{port}.log"))).unwrap(),
        ))
        .spawn()
        .expect("spawning drand-local");
    for _ in 0..400 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() && info.exists() {
            return Drand {
                child,
                url: format!("http://127.0.0.1:{port}"),
                info,
            };
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("drand-local never listened on {port}");
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The demo flag that opens the notary to every account.
const OPEN: &str = "--open-to-all-accounts-insecure";
/// For `spawn_notary_with`: start the notary with no allow-list at all.
const NO_LIST: &str = "--test-no-allow-list";

fn spawn_notary(log: &Path, out: &Path, rpc: &str, drand: &Drand) -> (Child, u16, u16) {
    spawn_notary_with(log, out, rpc, drand, &[])
}

fn spawn_notary_with(
    log: &Path,
    out: &Path,
    rpc: &str,
    drand: &Drand,
    extra: &[&str],
) -> (Child, u16, u16) {
    let (port, feed) = (free_port(), free_port());
    // M1: the notary serves listed accounts only; ACCOUNT unless the test
    // sets the list itself (or passes NO_LIST: no list at all).
    let own_list = extra
        .iter()
        .any(|a| a.starts_with("--allow-account") || *a == OPEN || *a == NO_LIST);
    let allow = format!("31337:{ACCOUNT}");
    let child = Command::new(env!("CARGO_BIN_EXE_notary"))
        .args(extra.iter().filter(|a| **a != NO_LIST))
        .args(if own_list {
            vec![]
        } else {
            vec!["--allow-account", allow.as_str()]
        })
        .args(["--drand-url", &drand.url])
        .arg("--drand-chain")
        .arg(&drand.info)
        // drand-local's default (public) test key.
        .arg("--allow-test-beacon")
        // Tests fire many admissions from 127.0.0.1 at once.
        .args(["--session-peer-inflight", "1000"])
        .args(if extra.contains(&"--max-connections-per-ip") {
            &[][..]
        } else {
            &["--max-connections-per-ip", "1000"][..]
        })
        .args(["--listen", "127.0.0.1", "--port", &port.to_string()])
        .arg("--insecure-test-key")
        .arg("--session-log")
        .arg(log)
        // GRD1 over plain TCP here (local test); the binary refuses
        // --session-log without TLS otherwise.
        .arg("--allow-plaintext-sessions")
        // These tests change the chain between requests.
        .args(["--session-policy-ttl-ms", "0"])
        .args(["--session-rpc", rpc])
        .args(["--session-feed", &format!("127.0.0.1:{feed}")])
        .env("RUST_LOG", "info")
        .env("NO_PROXY", "127.0.0.1,localhost")
        .stdout(Stdio::from(std::fs::File::create(out).unwrap()))
        .stderr(Stdio::from(
            std::fs::File::create(out.with_extension("err")).unwrap(),
        ))
        .spawn()
        .expect("spawning notary");
    (child, port, feed)
}

async fn start_notary(log: &Path, out: &Path, rpc: &str) -> Notary {
    start_notary_with(log, out, rpc, &[]).await
}

async fn start_notary_with(log: &Path, out: &Path, rpc: &str, extra: &[&str]) -> Notary {
    let drand = spawn_drand(log.parent().unwrap(), 3);
    let (child, port, feed) = spawn_notary_with(log, out, rpc, &drand, extra);
    let notary = Notary {
        child,
        port,
        feed,
        _drand: drand,
    };
    for _ in 0..200 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return notary;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("notary never listened on {port}");
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("notary-session-log-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn label(slot: u64) -> SessionLabel {
    format!("31337:{ACCOUNT}:{slot}").parse().unwrap()
}

fn request(signer: &SessionSigner, slot: u64) -> SessionRequest {
    signer
        .sign_request(&label(slot), ai_passport::session_label::unix_now() + 120)
        .unwrap()
}

async fn start_with(port: u16, req: &SessionRequest) -> anyhow::Result<SessionStart> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    tcp.set_nodelay(true)?;
    request_session_start(&mut tcp.compat(), req).await
}

fn http() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

// ------------------------------------------------------------- tests

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admits_first_start_refuses_second_and_survives_restart() {
    let dir = tmp("restart");
    let log = dir.join("sessions.jsonl");
    let rpc = mock_rpc(good_state(7)).await;

    let n = start_notary(&log, &dir.join("notary1.log"), &rpc.url).await;
    let first = start_with(n.port, &request(&host(), 7))
        .await
        .expect("first start admitted");
    assert_eq!(
        first.notary,
        hex0x(&notary_addr()),
        "signed by the notary key"
    );
    assert_eq!(first.started.host, host().address);
    let second = start_with(n.port, &request(&host(), 7)).await.unwrap_err();
    assert!(
        format!("{second:#}").contains(ALREADY_STARTED),
        "{second:#}"
    );

    // A stream without the preamble is refused with an error reply.
    let mut raw = TcpStream::connect(("127.0.0.1", n.port)).await.unwrap();
    raw.write_all(b"\x16\x03\x01\x00\x10not a preamble..")
        .await
        .unwrap();
    let mut reply = Vec::new();
    raw.read_to_end(&mut reply).await.unwrap();
    let text = String::from_utf8_lossy(&reply[4..]);
    assert!(
        text.contains(r#""ok":false"#) && text.contains("GRD1"),
        "{text}"
    );

    // A second notary on the same log fails fast (exclusive lock).
    let drand = spawn_drand(&dir, 3);
    let (mut child, _, _) = spawn_notary(&log, &dir.join("notary-dup.log"), &rpc.url, &drand);
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(!status.success());
    let dup = std::fs::read_to_string(dir.join("notary-dup.err")).unwrap();
    assert!(dup.contains("locked by another process"), "{dup}");

    // Restart: the log is reloaded, slot 7 stays burnt; the chain moves on.
    drop(n);
    let n = start_notary(&log, &dir.join("notary2.log"), &rpc.url).await;
    let again = start_with(n.port, &request(&host(), 7)).await.unwrap_err();
    assert!(format!("{again:#}").contains(ALREADY_STARTED), "{again:#}");
    rpc.state.lock().unwrap().next_slot = 8;
    let other = start_with(n.port, &request(&host(), 8))
        .await
        .expect("slot 8 admitted");
    assert!(other.started.started_at >= first.started.started_at);

    // Only admissions are logged.
    let text = std::fs::read_to_string(&log).unwrap();
    assert_eq!(text.lines().count(), 2, "{text}");
    assert!(text.lines().all(|l| l.contains(r#""kind":"start""#)));
    assert!(text.contains(r#""account":"0x00000000000000000000000000000000000a11ce""#));
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusals_do_not_consume_the_slot_and_feed_serves_starts() {
    let dir = tmp("refusals");
    let log = dir.join("sessions.jsonl");
    let rpc = mock_rpc(good_state(5)).await;
    let n = start_notary(&log, &dir.join("notary.log"), &rpc.url).await;
    let stranger = SessionSigner::new(&[0x22; 32]).unwrap();

    let refused = |r: anyhow::Result<SessionStart>, text: &str| {
        let e = format!("{:#}", r.unwrap_err());
        assert!(e.contains(text), "expected '{text}' in: {e}");
    };
    // Anyone but the host: refused.
    refused(
        start_with(n.port, &request(&stranger, 5)).await,
        "sessionHost",
    );
    // The host's request with a forged field: bad signature.
    let mut forged = request(&host(), 5);
    forged.slot = 6;
    refused(
        start_with(n.port, &forged).await,
        "bad SessionRequest signature",
    );
    // Expired.
    let expired = host().sign_request(&label(5), 1).unwrap();
    refused(start_with(n.port, &expired).await, "expired");
    // Lookahead (slot != nextSlot).
    refused(start_with(n.port, &request(&host(), 6)).await, "nextSlot 5");
    // Paused; another notary configured on the account.
    rpc.state.lock().unwrap().paused = true;
    refused(start_with(n.port, &request(&host(), 5)).await, "paused");
    *rpc.state.lock().unwrap() = AccountState {
        session_notary: [9; 20],
        ..good_state(5)
    };
    refused(
        start_with(n.port, &request(&host(), 5)).await,
        "sessionNotary",
    );
    *rpc.state.lock().unwrap() = good_state(5);
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "",
        "a refusal was logged"
    );

    // The feed has nothing yet, then the honest start.
    let base = format!("http://127.0.0.1:{}", n.feed);
    let c = http();
    let list_url = format!("{base}/sessions?chainId=31337&account={ACCOUNT}");
    let empty: Vec<SessionStart> = c.get(&list_url).send().await.unwrap().json().await.unwrap();
    assert!(empty.is_empty());
    let start = start_with(n.port, &request(&host(), 5))
        .await
        .expect("admitted");

    let list: Vec<SessionStart> = c.get(&list_url).send().await.unwrap().json().await.unwrap();
    assert_eq!(list, std::slice::from_ref(&start));
    // v1.2: the published start carries the drand round, nonce and client
    // random (before the handshake), and they re-derive.
    let e = list[0].checked_entropy().unwrap();
    assert!(e.drand_round > 0);
    let one = c
        .get(format!("{base}/sessions/31337/{ACCOUNT}/5"))
        .send()
        .await
        .unwrap();
    assert_eq!(one.status(), 200);
    let one: SessionStart = one.json().await.unwrap();
    assert_eq!(one, start);
    assert_eq!(one.recover_signer().unwrap(), notary_addr());
    let missing = c
        .get(format!("{base}/sessions/31337/{ACCOUNT}/6"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
    let page: Vec<SessionStart> = c
        .get(format!("{list_url}&fromSlot=6&limit=10"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(page.is_empty(), "fromSlot");
    for q in ["limit=0", "limit=1001", "fromSlot=x"] {
        let r = c.get(format!("{list_url}&{q}")).send().await.unwrap();
        assert_eq!(r.status(), 400, "{q}");
    }
    let bad = c
        .get(format!("{base}/sessions?chainId=31337&account=0x12"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
    let stats: serde_json::Value = c
        .get(format!("{base}/stats"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    println!("feed /stats: {stats}");
    println!("feed /sessions: {}", serde_json::to_string(&list).unwrap());
    assert_eq!(stats["starts"], 1);
    // 6 refusals above + the readiness probe of start_notary (connect, EOF).
    assert_eq!(stats["refused"], 7);
    assert_eq!(stats["notary"], hex0x(&notary_addr()));
    // drand-local runs with period 3: the default bound is 2 periods.
    assert_eq!(stats["drandMaxAgeSecs"], 6);
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_simultaneous_provers_one_admitted() {
    let dir = tmp("race");
    let rpc = mock_rpc(good_state(42)).await;
    // Each GRD1 in flight holds a reserve token while it is admitted (audit
    // recheck R4): room for all fifty, so each meets the admission's own rule.
    let n = start_notary_with(
        &dir.join("sessions.jsonl"),
        &dir.join("notary.log"),
        &rpc.url,
        &[],
    )
    .await;
    let req = request(&host(), 42);
    let tasks: Vec<_> = (0..50)
        .map(|_| {
            let (port, req) = (n.port, req.clone());
            tokio::spawn(async move { start_with(port, &req).await })
        })
        .collect();
    let mut ok = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            // Or refused before admission while two others hold the
            // account's reserved connections (audit N7-D).
            Err(e) => assert!(
                format!("{e:#}").contains(ALREADY_STARTED)
                    || format!("{e:#}").contains(NEW_SLOT_NO_RESERVE),
                "{e:#}"
            ),
        }
    }
    assert_eq!(ok, 1);
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

fn stats(v: &mut [Duration]) -> String {
    v.sort();
    let q = |p: f64| v[((v.len() as f64 * p).ceil() as usize).min(v.len()) - 1];
    format!(
        "median {:.3} ms, p95 {:.3} ms, max {:.3} ms",
        q(0.5).as_secs_f64() * 1e3,
        q(0.95).as_secs_f64() * 1e3,
        v[v.len() - 1].as_secs_f64() * 1e3
    )
}

/// In-process chain view (no RPC at all).
struct StaticChain(Mutex<AccountState>);

#[async_trait::async_trait]
impl ChainView for StaticChain {
    async fn chain_id(&self) -> anyhow::Result<u64> {
        Ok(31337)
    }
    async fn block_number(&self) -> anyhow::Result<u64> {
        Ok(1)
    }
    async fn session_policy(&self, _: &[u8; 20], _: u64) -> anyhow::Result<Option<SessionPolicy>> {
        Ok(Some(self.0.lock().unwrap().policy()))
    }
    async fn slot_state(&self, _: &[u8; 20], _: u64) -> anyhow::Result<SlotState> {
        Ok(self.0.lock().unwrap().slot_state())
    }
}

/// Admission latency over 200 fresh slots, each the account's nextSlot:
/// (a) in process, mocked chain view, real fsync'ed log file: signature
///     verification + check-and-insert + sign + fsync + wire round trip;
/// (b) the real binary over TCP with a localhost mock JSON-RPC (3 eth_calls).
/// `cargo test -p notary --release --test session_log -- --nocapture admission_latency`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_latency() {
    let dir = tmp("latency");
    let runs = 200u64;

    // (a)
    let notary = Arc::new(SessionSigner::new(&[0x4e; 32]).unwrap());
    let chain = Arc::new(StaticChain(Mutex::new(AccountState {
        session_notary: notary.address,
        ..good_state(0)
    })));
    let log = Arc::new(SessionLog::open(&dir.join("inproc.jsonl"), notary.address).unwrap());
    let drand = spawn_drand(&dir, 3);
    let beacon = Arc::new(
        DrandClient::connect(&drand.url, Some(ChainInfo::from_file(&drand.info).unwrap()))
            .await
            .unwrap(),
    );
    let adm = Arc::new(Admission::new(
        log,
        notary,
        chain.clone(),
        31337,
        beacon.clone(),
    ));
    let mut inproc = Vec::new();
    for slot in 0..runs {
        chain.0.lock().unwrap().next_slot = slot;
        let req = request(&host(), slot);
        let (a, b) = tokio::io::duplex(4096);
        let adm2 = adm.clone();
        let server = tokio::spawn(async move { adm2.serve(&mut b.compat(), "p").await });
        let t0 = Instant::now();
        request_session_start(&mut a.compat(), &req).await.unwrap();
        inproc.push(t0.elapsed());
        server.await.unwrap().unwrap();
    }

    // (b)
    let rpc = mock_rpc(good_state(0)).await;
    let n = start_notary(
        &dir.join("sessions.jsonl"),
        &dir.join("notary.log"),
        &rpc.url,
    )
    .await;
    let (mut total, mut rt) = (Vec::new(), Vec::new());
    for slot in 0..runs {
        rpc.state.lock().unwrap().next_slot = slot;
        let req = request(&host(), slot);
        let t0 = Instant::now();
        let tcp = TcpStream::connect(("127.0.0.1", n.port)).await.unwrap();
        tcp.set_nodelay(true).unwrap();
        let t1 = Instant::now();
        request_session_start(&mut tcp.compat(), &req)
            .await
            .unwrap();
        let t2 = Instant::now();
        total.push(t2 - t0);
        rt.push(t2 - t1);
    }
    println!(
        "admission x{runs}, in process, mocked chain view (verify + fsync + sign): {}",
        stats(&mut inproc)
    );
    println!(
        "admission x{runs}, notary binary + localhost mock RPC (round trip):      {}",
        stats(&mut rt)
    );
    println!(
        "admission x{runs}, notary binary + localhost mock RPC (connect + rt):    {}",
        stats(&mut total)
    );
    // (c) the drand part alone: fetch /public/latest + BLS verify (what an
    // admission pays once per period; cached otherwise), and verify alone.
    let mut fetch = Vec::new();
    for _ in 0..runs {
        let t0 = Instant::now();
        beacon.fetch(None).await.unwrap();
        fetch.push(t0.elapsed());
    }
    let b = beacon.fetch(None).await.unwrap();
    let chain_v = beacon.info.verifier().unwrap();
    let mut verify = Vec::new();
    for _ in 0..runs {
        let t0 = Instant::now();
        chain_v.verify(b.round, &b.signature).unwrap();
        verify.push(t0.elapsed());
    }
    let mut nonce = Vec::new();
    for _ in 0..runs {
        let t0 = Instant::now();
        std::hint::black_box(rand::random::<[u8; 32]>());
        nonce.push(t0.elapsed());
    }
    println!(
        "drand x{runs}: GET /public/latest + BLS verify (drand-local, uncached):  {}",
        stats(&mut fetch)
    );
    println!(
        "drand x{runs}: BLS verify only (quicknet scheme):                       {}",
        stats(&mut verify)
    );
    println!(
        "nonce x{runs}: 32 bytes from the CSPRNG:                                 {}",
        stats(&mut nonce)
    );
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

/// Tiny GuardAccount stand-in for anvil (`anvil_setCode`): storage slots
/// 0..6 = sessionNotary, sessionHost, abortGrace, abortPenalty,
/// reporterReward, nextSlot, paused; answers sessionPolicy(), nextSlot(),
/// paused(). Same code as `scripts/e2e-session-label.sh`.
pub const MOCK_ACCOUNT_CODE: &str = "0x60003560e01c80639cfa8f021461002b578063448bdfd71461004f5780635c975abb1461005b57600080fd5b60005460005260015460205260025460405260035460605260045460805260a06000f35b60055460005260206000f35b60065460005260206000f3";

/// eth_call latency of the notary's chain view against anvil (skipped when
/// anvil is not installed).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anvil_chain_view_latency() {
    let anvil = std::env::var("HOME")
        .map(|h| PathBuf::from(h).join(".foundry/bin/anvil"))
        .ok()
        .filter(|p| p.exists());
    let Some(anvil) = anvil else {
        println!("anvil not installed: skipped");
        return;
    };
    let port = free_port();
    let mut child = Command::new(anvil)
        .args(["--port", &port.to_string(), "--silent"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let url = format!("http://127.0.0.1:{port}");
    let c = http();
    let rpc = |method: &str, params: serde_json::Value| {
        let (c, url) = (c.clone(), url.clone());
        let body = serde_json::json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        async move { c.post(&url).json(&body).send().await }
    };
    let mut up = false;
    for _ in 0..100 {
        if rpc("eth_chainId", serde_json::json!([])).await.is_ok() {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(up, "anvil did not start");
    let word = |s: String| format!("0x{s:0>64}");
    rpc(
        "anvil_setCode",
        serde_json::json!([ACCOUNT, MOCK_ACCOUNT_CODE]),
    )
    .await
    .unwrap();
    for (slot, v) in [
        (0, hex::encode(notary_addr())),
        (1, hex::encode(host().address)),
        (5, "7".to_string()),
    ] {
        rpc(
            "anvil_setStorageAt",
            serde_json::json!([ACCOUNT, format!("0x{slot}"), word(v)]),
        )
        .await
        .unwrap();
    }
    let view =
        RpcChainView::with_client(&url, reqwest::Client::builder().no_proxy().build().unwrap())
            .unwrap();
    let acct = ai_passport::session_label::parse_address(ACCOUNT).unwrap();
    let t0 = Instant::now();
    let st = view.account_state(&acct).await.unwrap();
    let first = t0.elapsed();
    assert_eq!(st, good_state(7).with_grace(0));
    let mut v = Vec::new();
    for _ in 0..50 {
        let t = Instant::now();
        view.account_state(&acct).await.unwrap();
        v.push(t.elapsed());
    }
    println!(
        "anvil account_state (eth_blockNumber, then 3 eth_calls at that block): first {:.3} ms; x50 {}",
        first.as_secs_f64() * 1e3,
        stats(&mut v)
    );
    let _ = child.kill();
    let _ = child.wait();
}

trait WithGrace {
    fn with_grace(self, g: u64) -> Self;
}

impl WithGrace for AccountState {
    fn with_grace(mut self, g: u64) -> Self {
        self.abort_grace = g;
        self
    }
}

/// drand-local serves drand's API; DrandClient verifies every round against
/// the pinned chain, caches per period, and refuses another chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drand_local_round_trip() {
    let dir = tmp("drand");
    let d = spawn_drand(&dir, 1);
    let pinned = ChainInfo::from_file(&d.info).unwrap();
    let client = DrandClient::connect(&d.url, Some(pinned.clone()))
        .await
        .unwrap();
    let a = client.latest().await.unwrap();
    assert!(a.round > 0);
    assert_eq!(a.round_time, pinned.round_time(a.round));
    // The same test key recomputes the same round.
    let local = LocalBeacon::new(
        &ai_passport::session_label::drand::LOCAL_TEST_SECRET,
        pinned.genesis_time,
        1,
    )
    .unwrap();
    assert_eq!(local.info, pinned);
    assert_eq!(
        hex::encode(a.signature),
        local.beacon(a.round).signature,
        "drand-local signs with the test key"
    );
    let one = client.fetch(Some(1)).await.unwrap();
    assert_eq!(one.round, 1);
    // A round in the future is not served.
    assert!(client.fetch(Some(a.round + 100)).await.is_err());
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let b = client.latest().await.unwrap();
    assert!(b.round > a.round, "{} then {}", a.round, b.round);
    println!(
        "drand-local chain {} round {} -> {} (randomness {})",
        pinned.hash,
        a.round,
        b.round,
        hex::encode(b.randomness())
    );
    // Pinned to another chain (another key): refused at connect.
    let other = LocalBeacon::new(&[0x55; 32], pinned.genesis_time, 1).unwrap();
    let err = DrandClient::connect(&d.url, Some(other.info))
        .await
        .err()
        .unwrap();
    assert!(format!("{err:#}").contains("not the pinned"), "{err:#}");
    // The real quicknet chain is not what drand-local serves either.
    assert!(DrandClient::connect(&d.url, Some(ChainInfo::quicknet()))
        .await
        .is_err());
    drop(d);
    std::fs::remove_dir_all(&dir).ok();
}

/// --session-log needs --drand-url; a --drand-chain the endpoint does not
/// serve stops the notary at startup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notary_needs_a_verified_drand_chain() {
    let dir = tmp("drand-flags");
    let rpc = mock_rpc(good_state(1)).await;
    let run = |extra: Vec<String>| {
        let out = Command::new(env!("CARGO_BIN_EXE_notary"))
            .args(["--listen", "127.0.0.1", "--port", &free_port().to_string()])
            .arg("--insecure-test-key")
            .arg("--session-log")
            .arg(dir.join("s.jsonl"))
            .arg("--allow-plaintext-sessions")
            .args(["--session-rpc", &rpc.url])
            .args(extra)
            .env("NO_PROXY", "127.0.0.1,localhost")
            .output()
            .unwrap();
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).to_string() + &String::from_utf8_lossy(&out.stdout)
    };
    // The mock RPC runs on another worker while this one blocks.
    let e = tokio::task::block_in_place(|| run(vec![]));
    assert!(e.contains("--session-log needs --drand-url"), "{e}");
    let d = spawn_drand(&dir, 3);
    let wrong = dir.join("quicknet.json");
    std::fs::write(
        &wrong,
        serde_json::to_string(&ChainInfo::quicknet()).unwrap(),
    )
    .unwrap();
    let e = tokio::task::block_in_place(|| {
        run(vec![
            "--drand-url".into(),
            d.url.clone(),
            "--drand-chain".into(),
            wrong.display().to_string(),
        ])
    });
    assert!(e.contains("not the pinned"), "{e}");
    // The right chain, but it is the public local test beacon: refused
    // without --allow-test-beacon (pinned or not; unpinned also warns).
    let e = tokio::task::block_in_place(|| {
        run(vec![
            "--drand-url".into(),
            d.url.clone(),
            "--drand-chain".into(),
            d.info.display().to_string(),
        ])
    });
    assert!(e.contains("public local test beacon"), "{e}");
    let e = tokio::task::block_in_place(|| run(vec!["--drand-url".into(), d.url.clone()]));
    assert!(e.contains("public local test beacon"), "{e}");
    assert!(e.contains("drand chain NOT PINNED"), "{e}");
    drop(d);
    std::fs::remove_dir_all(&dir).ok();
}

/// Whether the notary closes `tcp` within `within` (EOF or reset, after
/// any error reply).
async fn closed_within(tcp: &mut TcpStream, within: Duration) -> bool {
    let mut buf = [0u8; 256];
    tokio::time::timeout(within, async {
        loop {
            match tcp.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await
    .is_ok()
}

/// Idle connections cannot lock out admissions: past --max-connections a
/// connection is closed at once (the accept loop keeps running), idle ones
/// are dropped after --handshake-timeout-ms, and then a host is admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_connections_do_not_block_a_later_admission() {
    let dir = tmp("conn-cap");
    let rpc = mock_rpc(good_state(1)).await;
    let n = start_notary_with(
        &dir.join("s.jsonl"),
        &dir.join("notary.out"),
        &rpc.url,
        &["--max-connections", "3", "--handshake-timeout-ms", "1500"],
    )
    .await;
    // Let the readiness probe's connection go.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut idle = Vec::new();
    for _ in 0..3 {
        idle.push(TcpStream::connect(("127.0.0.1", n.port)).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Full: the next connection is closed right away (well before the idle
    // ones time out), and admitting on it fails.
    let mut extra = TcpStream::connect(("127.0.0.1", n.port)).await.unwrap();
    assert!(closed_within(&mut extra, Duration::from_millis(700)).await);
    assert!(start_with(n.port, &request(&host(), 1)).await.is_err());
    // The idle ones are closed after the handshake timeout...
    for t in &mut idle {
        assert!(closed_within(t, Duration::from_secs(5)).await);
    }
    // ...and the slot is admitted afterwards (the loop survived). The client
    // sees EOF a moment before the notary's task drops its connection permit,
    // so give the release up to 3 s.
    let mut st = start_with(n.port, &request(&host(), 1)).await;
    for _ in 0..30 {
        if st.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        st = start_with(n.port, &request(&host(), 1)).await;
    }
    let st = st.unwrap();
    assert_eq!(st.label(), label(1));
    let err = std::fs::read_to_string(dir.join("notary.err")).unwrap_or_default()
        + &std::fs::read_to_string(dir.join("notary.out")).unwrap_or_default();
    assert!(
        err.contains("connection limit (3 shared, 2 reserved for listed accounts)"),
        "{err}"
    );
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

const B5_FLAGS: [&str; 6] = [
    "--max-connections",
    "4",
    "--max-connections-per-ip",
    "2",
    "--handshake-timeout-ms",
    "5000",
];

/// A TCP connection to the notary from source address `ip` (any 127/8
/// address is local on Linux): another peer IP on one machine.
async fn connect_from(ip: &str, port: u16) -> std::io::Result<TcpStream> {
    let s = tokio::net::TcpSocket::new_v4()?;
    s.bind(format!("{ip}:0").parse().unwrap())?;
    s.connect(([127, 0, 0, 1], port).into()).await
}

/// A GRD5 step request for step 1 of `slot` from 127.0.0.1: the notary's
/// answer (step 0 has no attestation here, so an admission check that is
/// reached refuses with "previous step not attested"), or the error.
async fn step_answer(port: u16, slot: u64, start: &SessionStart) -> String {
    let req = ai_passport::session_label::StepRequest::sign(
        &host(),
        &label(slot),
        1,
        [0xa0; 32],
        ai_passport::session_label::unix_now() + 120,
    )
    .unwrap();
    let r = async {
        let tcp = connect_from("127.0.0.1", port).await?;
        ai_passport::session_label::step::request_step_start(&mut tcp.compat(), &req, start).await
    }
    .await;
    match r {
        Ok(_) => "admitted".into(),
        Err(e) => format!("{e:#}"),
    }
}

/// Audit B5: strangers holding idle sockets cannot keep a started slot's
/// next step out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_strangers_do_not_block_a_started_slot() {
    let dir = tmp("b5");
    let rpc = mock_rpc(good_state(1)).await;
    let n = start_notary_with(
        &dir.join("s.jsonl"),
        &dir.join("notary.out"),
        &rpc.url,
        &B5_FLAGS,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // The host starts slot 1 from 127.0.0.1.
    let start = start_with(n.port, &request(&host(), 1)).await.unwrap();
    // Strangers on four other IPs open as many idle sockets as they can.
    let mut idle = Vec::new();
    for ip in ["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"] {
        for _ in 0..8 {
            idle.push(connect_from(ip, n.port).await.unwrap());
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    // At most two per IP and four in all (the shared part; the host's
    // step-0 connection moved to its account's reserve): the rest were
    // closed.
    let mut open = 0;
    for t in &mut idle {
        if !closed_within(t, Duration::from_millis(300)).await {
            open += 1;
        }
    }
    assert!((3..=4).contains(&open), "{open} stranger sockets open");
    // A stranger on a fifth IP has no place: it is nobody's verified host.
    let mut s5 = connect_from("127.0.0.6", n.port).await.unwrap();
    assert!(closed_within(&mut s5, Duration::from_millis(700)).await);
    // The host's step still reaches admission (refused only because step 0
    // has no attestation in this test, not closed at the door): from its
    // address it waits on its account's place, then takes a reserved
    // connection.
    let a = step_answer(n.port, 1, &start).await;
    assert!(a.contains("not attested"), "{a}");
    let log = std::fs::read_to_string(dir.join("notary.err")).unwrap_or_default()
        + &std::fs::read_to_string(dir.join("notary.out")).unwrap_or_default();
    assert!(log.contains("per-IP connection limit (2) reached"), "{log}");
    assert!(log.contains("waits on a listed account's place"), "{log}");
    assert!(
        log.contains("takes a reserved connection of 31337:0x"),
        "{log}"
    );
    drop(idle);
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

// ------------------------------------------------------------- v1.3 witnesses

const WITNESS_KEYS: [[u8; 32]; 3] = [[0x57; 32], [0x58; 32], [0x59; 32]];

struct WitnessProc {
    child: Child,
    url: String,
    addr: [u8; 20],
}

impl Drop for WitnessProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn spawn_witness(dir: &Path, key: &[u8; 32], rpc: &str, drand: &Drand) -> WitnessProc {
    let port = free_port();
    let addr = SessionSigner::new(key).unwrap().address;
    let mut child = Command::new(env!("CARGO_BIN_EXE_guard-witness"))
        .args(["--listen", &format!("127.0.0.1:{port}")])
        .args(["--key", &hex0x(key)])
        .arg("--log")
        .arg(dir.join(format!("witness-{}.jsonl", hex::encode(&addr[..4]))))
        .args(["--rpc", rpc])
        .arg("--drand-chain")
        .arg(&drand.info)
        .arg("--allow-test-beacon")
        .args(["--notary", &hex0x(&notary_addr())])
        .env("NO_PROXY", "127.0.0.1,localhost")
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join(format!("witness-{port}.log")))
                .unwrap(),
        ))
        .spawn()
        .expect("spawning guard-witness");
    for _ in 0..200 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return WitnessProc {
                child,
                url: format!("http://127.0.0.1:{port}"),
                addr,
            };
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("guard-witness never listened on {port}");
}

async fn witness_feed(w: &WitnessProc, slot: u64) -> Vec<WitnessAck> {
    let t = http()
        .get(format!("{}/v1/witness/31337/{ACCOUNT}/{slot}", w.url))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    serde_json::from_str(&t).unwrap_or_else(|e| panic!("{e}: {t}"))
}

/// guard-witness refuses to start without a notary allowlist (`--notary`)
/// unless `--any-notary` is given explicitly.
#[test]
fn guard_witness_needs_a_notary_allowlist() {
    let out = Command::new(env!("CARGO_BIN_EXE_guard-witness"))
        .args(["--key", &hex0x(&WITNESS_KEYS[0])])
        .args(["--log", "/nonexistent/witness.jsonl"])
        .args(["--rpc", "http://127.0.0.1:1"])
        .args(["--drand-chain", "/nonexistent/info.json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--any-notary"), "{err}");
}

/// The real notary and three real witnesses (2-of-3) over a mock chain:
/// admission collects a quorum, the start carries a SessionStartV3 over the
/// acks, a second start is refused, a host that pre-asks a witness only burns
/// that witness's count, and with two witnesses down the slot is not started.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn witness_quorum_admission() {
    let dir = tmp("witness");
    let rpc = mock_rpc(good_state(7)).await;
    let drand = spawn_drand(&dir, 3);
    let mut ws = Vec::new();
    for k in &WITNESS_KEYS {
        ws.push(spawn_witness(&dir, k, &rpc.url, &drand).await);
    }
    ws.sort_by_key(|a| a.addr);
    let policy = WitnessPolicy {
        witnesses: ws.iter().map(|w| w.addr).collect(),
        threshold: 2,
    };
    *rpc.witnesses.lock().unwrap() = (policy.witnesses.clone(), 2);
    let mut extra: Vec<String> = Vec::new();
    for w in &ws {
        extra.push("--witness".into());
        extra.push(format!("{}={}", hex0x(&w.addr), w.url));
    }
    let extra: Vec<&str> = extra.iter().map(String::as_str).collect();
    let (child, port, feed) = spawn_notary_with(
        &dir.join("sessions.jsonl"),
        &dir.join("notary.out"),
        &rpc.url,
        &drand,
        &extra,
    );
    let _notary = Notary {
        child,
        port,
        feed,
        _drand: drand,
    };
    for _ in 0..200 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Honest slot 7: a 2-of-3 quorum with count 1, checked like the account does.
    let start = start_with(port, &request(&host(), 7)).await.unwrap();
    let w = start.witnessed.clone().expect("a witnessed start");
    assert!(w.witnesses.len() >= 2);
    w.check_policy(
        &start.started,
        start.entropy.as_ref().unwrap(),
        &notary_addr(),
        &policy,
    )
    .unwrap();
    // The feed serves the same witnessed start.
    let fed: SessionStart = http()
        .get(format!(
            "http://127.0.0.1:{feed}/sessions/31337/{ACCOUNT}/7"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fed.witnessed, start.witnessed);
    // 2. A second start for slot 7 is refused at the notary (before any witness).
    let e = start_with(port, &request(&host(), 7)).await.unwrap_err();
    assert!(format!("{e:#}").contains(ALREADY_STARTED), "{e:#}");
    // Every witness that answered counted exactly one request for slot 7.
    for wp in &ws {
        let acks = witness_feed(wp, 7).await;
        assert!(acks.len() <= 1 && acks.iter().all(|a| a.count == 1));
    }

    // 3. Witnesses count only notary-signed requests.
    let beacon: serde_json::Value = http()
        .get(format!("{}/public/latest", _notary._drand.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let round = beacon["round"].as_u64().unwrap();
    let drand_signature: [u8; 48] = hex::decode(beacon["signature"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let ask = |wurl: String, body: serde_json::Value| async move {
        http()
            .post(format!("{wurl}/v1/witness"))
            .json(&body)
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()
    };
    // 3a. The host (or anyone holding its signed request) asks witness 0 for
    // slot 8 itself, signing the request with its own key: refused, nothing
    // counted, and the notary's attempt then gets count 1 from all three.
    rpc.state.lock().unwrap().next_slot = 8;
    let now = ai_passport::session_label::unix_now();
    let mut pre = WitnessRequest::sign(
        &host(),
        request(&host(), 8),
        now,
        round,
        drand_signature,
        [9; 32],
    )
    .unwrap();
    pre.notary = notary_addr();
    let r = ask(ws[0].url.clone(), serde_json::to_value(&pre).unwrap()).await;
    assert_eq!(r["ok"], false, "{r}");
    assert!(
        r["error"].as_str().unwrap().contains("notary signature"),
        "{r}"
    );
    assert!(witness_feed(&ws[0], 8).await.is_empty());
    let start8 = start_with(port, &request(&host(), 8)).await.unwrap();
    let w8 = start8.witnessed.unwrap();
    assert!(w8.witnesses.iter().all(|a| a.count == 1));
    // 3b. After the start, the notary-signed request is replayed to every
    // witness (rebuilt from a witness's public feed, which carries the
    // notary's request signature): the same ack again, NOT a new count.
    let q = &w8.witnesses[0];
    let replay = serde_json::json!({
        "request": request(&host(), 8),
        "notary": hex0x(&q.notary),
        "startedAt": q.started_at,
        "drandRound": q.drand_round,
        "drandSignature": hex0x(&start8.entropy.as_ref().unwrap().drand_signature),
        "nonce": hex0x(&q.nonce),
        "notarySignature": q.request_signature,
    });
    for wp in &ws {
        let r = ask(wp.url.clone(), replay.clone()).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["ack"]["count"], 1, "{r}");
        assert!(witness_feed(wp, 8).await.iter().all(|a| a.count == 1));
    }
    // 3c. A misbehaving notary (its key) signs a second request for the
    // started slot 8: the witness counts it (count 2), and its ack carries
    // the notary's signature, i.e. reportWitnessRecount evidence.
    let notary_key = SessionSigner::new(&NOTARY_TEST_KEY).unwrap();
    assert_eq!(notary_key.address, notary_addr());
    let beacon: serde_json::Value = http()
        .get(format!("{}/public/latest", _notary._drand.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let again = WitnessRequest::sign(
        &notary_key,
        request(&host(), 8),
        ai_passport::session_label::unix_now().max(q.started_at + 1),
        beacon["round"].as_u64().unwrap(),
        hex::decode(beacon["signature"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        [0x0a; 32],
    )
    .unwrap();
    let r = ask(ws[0].url.clone(), serde_json::to_value(&again).unwrap()).await;
    assert_eq!(r["ack"]["count"], 2, "{r}");
    let recount: WitnessAck = serde_json::from_value(r["ack"].clone()).unwrap();
    assert!(recount.notary_signed(&notary_addr()) && recount.started_at > q.started_at);

    // 4. Two witnesses down: no quorum, the slot is NOT started (feed 404),
    // nothing is logged at the notary.
    rpc.state.lock().unwrap().next_slot = 9;
    let w1 = ws.remove(1);
    let w2 = ws.remove(1);
    drop((w1, w2));
    let e = start_with(port, &request(&host(), 9)).await.unwrap_err();
    assert!(format!("{e:#}").contains("no witness quorum"), "{e:#}");
    let st = http()
        .get(format!(
            "http://127.0.0.1:{feed}/sessions/31337/{ACCOUNT}/9"
        ))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st, reqwest::StatusCode::NOT_FOUND);
    // (the notary gives up as soon as a quorum is impossible, so the request
    // to the live witness may or may not have arrived)
    assert!(witness_feed(&ws[0], 9).await.len() <= 1);
    // Two starts (slots 7 and 8); one attempt line per witness request
    // attempt (slots 7, 8 and the failed 9), each logged before signing.
    let lines = std::fs::read_to_string(dir.join("sessions.jsonl")).unwrap();
    let kinds: Vec<String> = lines
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["kind"].to_string())
        .collect();
    assert_eq!(
        kinds,
        ["attempt", "start", "attempt", "start", "attempt"].map(|k| format!("\"{k}\""))
    );
}

/// The stranger's key: the mock chain's `sessionPolicy()` of its own
/// contracts (`evil_label`) names it as their host.
fn evil() -> SessionSigner {
    SessionSigner::new(&[0x66; 32]).unwrap()
}

async fn victim_retries(port: u16, start: &SessionStart) -> Vec<String> {
    let mut v = vec![];
    for w in [0u64, 1000, 2000, 4000] {
        tokio::time::sleep(Duration::from_millis(w)).await;
        v.push(step_answer(port, 1, start).await);
    }
    v
}

/// The stranger's own contracts: `sessionPolicy()` names this notary and the
/// stranger's key, and needs no witness quorum.
fn evil_label(account: u8, slot: u64) -> SessionLabel {
    format!("31337:0x00000000000000000000000000000000000e0e{account:02x}:{slot}")
        .parse()
        .unwrap()
}

/// `l` signed by `s` (as its host), sent from `ip`.
async fn start_from(
    ip: &str,
    port: u16,
    s: &SessionSigner,
    l: &SessionLabel,
) -> anyhow::Result<SessionStart> {
    let r = s
        .sign_request(l, ai_passport::session_label::unix_now() + 120)
        .unwrap();
    let tcp = connect_from(ip, port).await?;
    request_session_start(&mut tcp.compat(), &r).await
}

/// Asks the notary to start `label` for the stranger from 127.0.0.9.
async fn evil_start(port: u16, l: &SessionLabel) -> anyhow::Result<SessionStart> {
    start_from("127.0.0.9", port, &evil(), l).await
}

/// Fills the shared part (224 sockets from seven addresses), then opens 32
/// sockets from the stranger's own address; returns them all.
async fn flood(port: u16) -> Vec<TcpStream> {
    let mut idle = Vec::new();
    for last in 2..=8 {
        for _ in 0..32 {
            idle.push(
                connect_from(&format!("127.0.0.{last}"), port)
                    .await
                    .unwrap(),
            );
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    for _ in 0..32 {
        idle.push(connect_from("127.0.0.9", port).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    idle
}

/// The notary's refusal of a new slot whose reserved places are held.
const NEW_SLOT_NO_RESERVE: &str = "both of its reserved connections are held";

fn notary_output(dir: &Path, name: &str) -> String {
    std::fs::read_to_string(dir.join(name)).unwrap_or_default()
        + &std::fs::read_to_string(dir.join(name).with_extension("err")).unwrap_or_default()
}

/// M1: a well-signed request for an account the operator did not list is
/// refused before anything is logged (replaces the open-notary tests in
/// which the stranger's own contracts took reserve tokens: recheck R4, 3,
/// round 4 `r4_one_ip_refuses_every_new_slot_for_good`, and F2's two
/// addresses, `r5_two_addresses_take_all_tokens`). The control: an open demo
/// notary admits the same requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_account_is_refused_before_anything_is_logged() {
    let dir = tmp("unlisted");
    let rpc = mock_rpc(good_state(1)).await;
    let log = dir.join("s.jsonl");
    let n = start_notary_with(
        &log,
        &dir.join("notary.out"),
        &rpc.url,
        &["--max-connections-per-ip", "32"],
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let start = start_with(n.port, &request(&host(), 1)).await.unwrap();
    // 16 of the stranger's contracts, each from two addresses.
    for i in 0..16u8 {
        for from in ["127.0.0.9", "127.0.0.10"] {
            let e = start_from(from, n.port, &evil(), &evil_label(i, 1))
                .await
                .unwrap_err();
            assert!(
                format!("{e:#}").contains("is not served by this notary"),
                "{e:#}"
            );
        }
    }
    // A step for an unlisted account: refused the same way.
    let st = ai_passport::session_label::StepRequest::sign(
        &evil(),
        &evil_label(0, 1),
        1,
        [0xa0; 32],
        ai_passport::session_label::unix_now() + 120,
    )
    .unwrap();
    let tcp = connect_from("127.0.0.9", n.port).await.unwrap();
    let e = ai_passport::session_label::step::request_step_start(&mut tcp.compat(), &st, &start)
        .await
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("is not served by this notary"),
        "{e:#}"
    );
    // Nothing logged for them; the listed account's start only.
    // (Matched on the parsed `account` field: a substring of the line can
    // also occur in a random signature or nonce.)
    let text = std::fs::read_to_string(&log).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    let accounts: Vec<String> = text
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["account"].as_str().unwrap().to_lowercase()
        })
        .collect();
    assert_eq!(accounts, vec![ACCOUNT.to_lowercase()], "{text}");
    let stats: serde_json::Value = http()
        .get(format!("http://127.0.0.1:{}/stats", n.feed))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats["starts"], 1, "{stats}");
    // The listed account's next step still gets in under the flood.
    let idle = flood(n.port).await;
    for a in victim_retries(n.port, &start).await {
        assert!(
            a.contains("previous step not attested"),
            "victim's step kept out: {a}"
        );
    }
    drop(idle);
    drop(n);
    // Control: open to all (demo flag), the same request is admitted.
    let dir2 = tmp("unlisted-open");
    let n = start_notary_with(
        &dir2.join("s.jsonl"),
        &dir2.join("notary.out"),
        &rpc.url,
        &[OPEN],
    )
    .await;
    evil_start(n.port, &evil_label(0, 1))
        .await
        .expect("admitted by an open notary");
    let out = notary_output(&dir2, "notary.out");
    assert!(out.contains("--open-to-all-accounts-insecure"), "{out}");
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&dir2).ok();
}

/// M1: with an empty list file, or no list at all, every account is
/// refused (nothing logged); the list file takes comments; a bad line stops
/// the notary at start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_empty_or_missing_list_refuses_every_account() {
    let dir = tmp("empty-list");
    let rpc = mock_rpc(good_state(1)).await;
    let empty = dir.join("empty.txt");
    std::fs::write(&empty, "# nobody yet\n\n").unwrap();
    let empty = empty.to_str().unwrap().to_string();
    for (name, extra) in [
        ("empty", vec!["--allow-accounts", empty.as_str()]),
        ("missing", vec![NO_LIST]),
    ] {
        let log = dir.join(format!("{name}.jsonl"));
        let out = format!("{name}.out");
        let n = start_notary_with(&log, &dir.join(&out), &rpc.url, &extra).await;
        let e = start_with(n.port, &request(&host(), 1)).await.unwrap_err();
        assert!(
            format!("{e:#}").contains("is not served by this notary"),
            "{name}: {e:#}"
        );
        drop(n);
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        assert_eq!(text.lines().count(), 0, "{name}: {text}");
        assert!(
            notary_output(&dir, &out).contains("no account is listed"),
            "{name}"
        );
    }
    // A list with comments and the account: admitted.
    let list = dir.join("list.txt");
    std::fs::write(
        &list,
        format!("# GUARD accounts\n31337:{ACCOUNT}  # the demo account\n\n1:{ACCOUNT}\n"),
    )
    .unwrap();
    let n = start_notary_with(
        &dir.join("listed.jsonl"),
        &dir.join("listed.out"),
        &rpc.url,
        &["--allow-accounts", list.to_str().unwrap()],
    )
    .await;
    start_with(n.port, &request(&host(), 1))
        .await
        .expect("listed: admitted");
    drop(n);
    let out = notary_output(&dir, "listed.out");
    assert!(out.contains("is for chain 1"), "{out}");
    assert!(out.contains("serving 1 listed account(s) only"), "{out}");
    // A bad line: the notary does not start.
    std::fs::write(&list, "31337:not-an-address\n").unwrap();
    let drand = spawn_drand(&dir, 3);
    let (mut child, _, _) = spawn_notary_with(
        &dir.join("bad.jsonl"),
        &dir.join("bad.out"),
        &rpc.url,
        &drand,
        &["--allow-accounts", list.to_str().unwrap()],
    );
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(!status.success());
    let out = notary_output(&dir, "bad.out");
    assert!(
        out.contains("--allow-accounts") || out.contains("list.txt"),
        "{out}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// Recheck 4, F1 (was `r5_victim_starts_without_a_token_and_is_shut_out`):
/// the stranger sends the victim's public label under its own key, from 16
/// connections at once, while the victim starts its slot. Before, such
/// requests made the victim's start skip its capacity check, and its next
/// step was shut out (6 of 8 trials). Now they are never verified, so they
/// never touch the victim's reserve (the admission refuses them): the victim
/// is admitted and its next step gets in under the flood, every trial.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_a_stranger_with_the_victims_label_cannot_touch_its_reserve() {
    for trial in 0..3 {
        let dir = tmp(&format!("r5-strip{trial}"));
        let rpc = mock_rpc(good_state(1)).await;
        let n = start_notary_with(
            &dir.join("s.jsonl"),
            &dir.join("n.out"),
            &rpc.url,
            &["--max-connections-per-ip", "32"],
        )
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let port = n.port;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut js = vec![];
        for _ in 0..16 {
            let stop = stop.clone();
            js.push(tokio::spawn(async move {
                let mut refused = 0;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    if let Err(e) = start_from("127.0.0.18", port, &evil(), &label(1)).await {
                        if format!("{e:#}").contains("is not the account's sessionHost") {
                            refused += 1;
                        }
                    }
                }
                refused
            }));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let start = start_with(port, &request(&host(), 1))
            .await
            .expect("the victim's slot is admitted");
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut refused = 0;
        for j in js {
            refused += j.await.unwrap();
        }
        assert!(refused > 0, "the stranger's requests reached the admission");
        let idle = flood(port).await;
        // The stranger's address is nobody's home: closed at the door.
        let mut s = connect_from("127.0.0.18", port).await.unwrap();
        assert!(closed_within(&mut s, Duration::from_millis(700)).await);
        let a = victim_retries(port, &start).await;
        for x in &a {
            assert!(
                x.contains("previous step not attested"),
                "trial {trial}: {a:?}"
            );
        }
        drop(idle);
        let out = notary_output(&dir, "n.out");
        assert!(
            !out.lines()
                .any(|l| l.contains("127.0.0.18:") && l.contains("takes a reserved")),
            "{out}"
        );
        drop(n);
        std::fs::remove_dir_all(&dir).ok();
    }
}

/// Recheck 4, F2 and F3 (were `r3_sixteen_self_made_slots_take_the_reserve`,
/// `r3_one_contract_many_slots`, `r5_two_addresses_take_all_tokens`,
/// `r5_incumbent_is_expelled_for_good`): even a LISTED account run by a
/// stranger (40 of them, slots from four addresses, its idle sockets on its
/// own waiting places) cannot use up another listed account's reserve. The
/// victim's next step and its next slot get in under the flood.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_one_listed_account_cannot_drain_another() {
    let dir = tmp("drain");
    let rpc = mock_rpc(good_state(1)).await;
    let list = dir.join("list.txt");
    let mut text = format!("31337:{ACCOUNT}\n");
    for i in 0..40u8 {
        text.push_str(&format!(
            "{}\n",
            evil_label(i, 1).to_string().rsplit_once(':').unwrap().0
        ));
    }
    std::fs::write(&list, text).unwrap();
    let n = start_notary_with(
        &dir.join("s.jsonl"),
        &dir.join("notary.out"),
        &rpc.url,
        &[
            "--max-connections-per-ip",
            "32",
            "--allow-accounts",
            list.to_str().unwrap(),
        ],
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let start = start_with(n.port, &request(&host(), 1)).await.unwrap();
    for i in 0..40u8 {
        let from = format!("127.0.0.{}", 9 + i % 4);
        start_from(&from, n.port, &evil(), &evil_label(i, 1))
            .await
            .expect("a listed account's slot is admitted");
    }
    let idle = flood(n.port).await;
    for a in victim_retries(n.port, &start).await {
        assert!(
            a.contains("previous step not attested"),
            "victim's step kept out: {a}"
        );
    }
    // The victim's next slot, under the same flood.
    rpc.state.lock().unwrap().next_slot = 2;
    let r = request(&host(), 2);
    let tcp = connect_from("127.0.0.1", n.port).await.unwrap();
    request_session_start(&mut tcp.compat(), &r)
        .await
        .expect("the victim's next slot is admitted");
    drop(idle);
    let out = notary_output(&dir, "notary.out");
    let victim = format!(
        "takes a reserved connection of 31337:{}",
        ACCOUNT.to_lowercase()
    );
    assert!(out.matches(&victim).count() >= 5, "{out}");
    assert!(out.contains("serving 41 listed account(s) only"), "{out}");
    std::fs::remove_dir_all(&dir).ok();
}

/// Audit recheck 2 (round 3), known limit: a host whose IP changes mid-slot
/// has no waiting place at the new address until one of its requests is
/// verified there (on the shared part; `doors` unit test
/// `the_last_addresses_of_the_host_are_its_homes`). With the shared part
/// full, the step is closed at the door.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_victim_ip_change() {
    let dir = tmp("poc-r3ip");
    let rpc = mock_rpc(good_state(1)).await;
    let n = start_notary_with(
        &dir.join("s.jsonl"),
        &dir.join("notary.out"),
        &rpc.url,
        &["--max-connections-per-ip", "32"],
    )
    .await;
    let tcp = connect_from("127.0.0.20", n.port).await.unwrap();
    let start = request_session_start(&mut tcp.compat(), &request(&host(), 1))
        .await
        .unwrap();
    let idle = flood(n.port).await;
    let a = step_answer(n.port, 1, &start).await;
    assert!(!a.contains("not attested"), "the step got in: {a}");
    drop(idle);
    std::fs::remove_dir_all(&dir).ok();
}

/// Audit recheck 3, O-2 (was round 4's PoC): a silently lost connection of
/// the host's own (accepted, then nothing) held the slot's one token, so
/// with the shared part full all four retries were closed at the door. Now
/// it holds one of the account's two waiting places, never a reserved
/// connection, and every retry gets in (no connection is replaced: F4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_one_stuck_connection_blocks_the_retries() {
    let dir = tmp("poc-r4s");
    let rpc = mock_rpc(good_state(1)).await;
    let n = start_notary_with(
        &dir.join("s.jsonl"),
        &dir.join("notary.out"),
        &rpc.url,
        &["--max-connections-per-ip", "32"],
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let start = start_with(n.port, &request(&host(), 1)).await.unwrap();
    let idle = flood(n.port).await;
    let stuck = connect_from("127.0.0.1", n.port).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let answers = victim_retries(n.port, &start).await;
    for a in &answers {
        assert!(
            a.contains("previous step not attested"),
            "retry kept out by a stuck connection: {answers:?}"
        );
    }
    drop(stuck);
    drop(idle);
    std::fs::remove_dir_all(&dir).ok();
}

/// Recheck 4, F4 (was `r5_kick_during_admission_burns_the_step`, which needed
/// a hook in the notary): a connection from the host's own address at the
/// moment its step is admitted replaced the step's connection after the step
/// was logged, so the step was used up with no reply (8 of 24). Now the
/// step's connection takes its reserved place before admission and nothing
/// replaces it: every step that is logged gets its reply. Step 0's
/// attestation is written to the log while the notary is stopped, so that
/// step 1 can really be admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_an_admitted_step_always_gets_its_reply() {
    const SLOTS: u64 = 4;
    let dir = tmp("r5-kick");
    let rpc = mock_rpc(good_state(1)).await;
    let logp = dir.join("s.jsonl");
    let flags = ["--max-connections-per-ip", "32", "--max-step-gap-secs", "0"];
    let n = start_notary_with(&logp, &dir.join("n1.out"), &rpc.url, &flags).await;
    let mut starts = vec![];
    for slot in 1..=SLOTS {
        rpc.state.lock().unwrap().next_slot = slot;
        starts.push(start_with(n.port, &request(&host(), slot)).await.unwrap());
    }
    drop(n);
    {
        let log = SessionLog::open(&logp, notary_addr()).unwrap();
        for slot in 1..=SLOTS {
            log.record_attestation(&label(slot), 0, &[0xa0; 32])
                .unwrap();
        }
    }
    let n = start_notary_with(&logp, &dir.join("n2.out"), &rpc.url, &flags).await;
    let port = n.port;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // The restarted notary learns the host's address from a verified
    // request (an already started slot: refused, nothing consumed).
    let e = start_with(port, &request(&host(), SLOTS))
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains(ALREADY_STARTED), "{e:#}");
    let (mut ok, mut burnt, mut out) = (0, 0, 0);
    for (i, start) in starts.iter().enumerate() {
        let slot = i as u64 + 1;
        let idle = flood(port).await;
        let step = ai_passport::session_label::StepRequest::sign(
            &host(),
            &label(slot),
            1,
            [0xa0; 32],
            ai_passport::session_label::unix_now() + 120,
        )
        .unwrap();
        let v = connect_from("127.0.0.1", port).await.unwrap();
        // Connections from the same address right after the step's, as the
        // step is admitted.
        let kicker = tokio::spawn(async move {
            let mut cs = vec![];
            for _ in 0..8 {
                if let Ok(c) = connect_from("127.0.0.1", port).await {
                    cs.push(c);
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(cs);
        });
        let r = ai_passport::session_label::step::request_step_start(&mut v.compat(), &step, start)
            .await;
        kicker.await.unwrap();
        let logged = std::fs::read_to_string(&logp).unwrap().lines().any(|l| {
            l.contains("\"kind\":\"step\"")
                && l.contains(&format!("\"slot\":{slot}"))
                && l.contains("\"step\":1")
        });
        match (&r, logged) {
            (Ok(_), true) => ok += 1,
            (Err(e), true) => {
                burnt += 1;
                println!("slot {slot}: step logged, host got {e:#}");
            }
            (Err(e), false) => {
                out += 1;
                println!("slot {slot}: not admitted: {e:#}");
            }
            (Ok(_), false) => panic!("admitted but not logged"),
        }
        drop(idle);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    println!("admitted with a reply {ok}, logged without one {burnt}, not admitted {out}");
    assert_eq!(burnt, 0);
    assert_eq!(ok, SLOTS as usize);
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

/// Audit N7-A and the restart finding: with the host's address listed
/// (`--allow-account chainId:0xacct@IP`), the host's signed requests
/// replayed from two other addresses neither take its reserve nor make the
/// notary forget its address, and after a restart the host's next step gets
/// in under a flood at once, before the notary has seen it again (the
/// auditor's runs without a listed address: 0 of 4 in both cases).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n7_a_listed_host_address_survives_replays_and_restarts() {
    let dir = tmp("n7-listed-host");
    let rpc = mock_rpc(good_state(1)).await;
    let logp = dir.join("s.jsonl");
    let listed = format!("--allow-account=31337:{ACCOUNT}@127.0.0.1");
    let flags = ["--max-connections-per-ip", "32", listed.as_str()];
    let n = start_notary_with(&logp, &dir.join("a.out"), &rpc.url, &flags).await;
    let captured = request(&host(), 1);
    let start = start_with(n.port, &captured).await.unwrap();
    // The replayer: the GRD1 and a GRD5 of the host, from two addresses.
    for ip in ["127.0.0.21", "127.0.0.22"] {
        let tcp = connect_from(ip, n.port).await.unwrap();
        let e = request_session_start(&mut tcp.compat(), &captured)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains(ALREADY_STARTED), "{e:#}");
        let r = ai_passport::session_label::StepRequest::sign(
            &host(),
            &label(1),
            1,
            [0xa0; 32],
            ai_passport::session_label::unix_now() + 120,
        )
        .unwrap();
        let tcp = connect_from(ip, n.port).await.unwrap();
        let e = ai_passport::session_label::step::request_step_start(&mut tcp.compat(), &r, &start)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("not attested"), "{e:#}");
    }
    // A new slot from another address is refused before admission.
    rpc.state.lock().unwrap().next_slot = 2;
    let e = start_from("127.0.0.21", n.port, &host(), &label(2))
        .await
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("only from the host address its operator listed"),
        "{e:#}"
    );
    rpc.state.lock().unwrap().next_slot = 1;
    let out = notary_output(&dir, "a.out");
    for l in out.lines().filter(|l| l.contains("takes a reserved")) {
        assert!(l.contains("127.0.0.1:"), "a replay took the reserve: {l}");
    }
    let idle = flood(n.port).await;
    for a in victim_retries(n.port, &start).await {
        assert!(a.contains("not attested"), "host's step kept out: {a}");
    }
    drop(idle);
    drop(n);
    // Restart: flood first, then the host's step, which gets in at once.
    let n = start_notary_with(&logp, &dir.join("b.out"), &rpc.url, &flags).await;
    let idle = flood(n.port).await;
    let a = step_answer(n.port, 1, &start).await;
    assert!(a.contains("not attested"), "after a restart: {a}");
    let out = notary_output(&dir, "b.out");
    assert!(out.contains("waits on a listed account's place"), "{out}");
    assert!(out.contains("1 with a listed host address"), "{out}");
    drop(idle);
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

/// Audit N7-D: while two hung sessions of the account hold both its
/// reserved connections, its next slot is refused before admission
/// (nothing logged, the slot not consumed), and starts once one ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n7_new_slot_refused_while_both_reserved_places_are_held() {
    let dir = tmp("n7-full");
    let rpc = mock_rpc(good_state(1)).await;
    let logp = dir.join("s.jsonl");
    let n = start_notary_with(
        &logp,
        &dir.join("a.out"),
        &rpc.url,
        &["--max-connections-per-ip", "32"],
    )
    .await;
    let mut hung = vec![];
    for slot in 1..=2 {
        rpc.state.lock().unwrap().next_slot = slot;
        let mut c = connect_from("127.0.0.1", n.port).await.unwrap().compat();
        request_session_start(&mut c, &request(&host(), slot))
            .await
            .unwrap();
        hung.push(c);
    }
    rpc.state.lock().unwrap().next_slot = 3;
    let e = start_with(n.port, &request(&host(), 3)).await.unwrap_err();
    assert!(format!("{e:#}").contains(NEW_SLOT_NO_RESERVE), "{e:#}");
    assert_eq!(std::fs::read_to_string(&logp).unwrap().lines().count(), 2);
    drop(hung.pop());
    tokio::time::sleep(Duration::from_millis(300)).await;
    start_with(n.port, &request(&host(), 3))
        .await
        .expect("a place is free again");
    drop(hung);
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

/// Audit N7-B: before, 1,074 idle sockets on the session feed from one
/// address used up the notary's 1,024 file descriptors and a host's step got
/// no answer for 25 s. Now the feeds hold at most `--feed-max-connections`
/// (default 128), 8 per IP, on places of their own: with the notary's limit
/// set to 1,024 and 1,100 idle feed sockets from 20 addresses, the notary
/// holds far fewer descriptors than its limit, and the host's next step is
/// answered at every attempt; the feed serves again once they are gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n7_feed_sockets_do_not_starve_hosts() {
    let dir = tmp("n7-feed-fd");
    let rpc = mock_rpc(good_state(1)).await;
    let n = start_notary_with(
        &dir.join("s.jsonl"),
        &dir.join("a.out"),
        &rpc.url,
        &["--max-connections-per-ip", "32"],
    )
    .await;
    let pid = n.child.id().to_string();
    let limited = Command::new("prlimit")
        .args(["--pid", &pid, "--nofile=1024:1024"])
        .status()
        .is_ok_and(|s| s.success());
    let start = start_with(n.port, &request(&host(), 1)).await.unwrap();
    let mut idle = vec![];
    for i in 0..1100 {
        if let Ok(t) = connect_from(&format!("127.0.1.{}", 10 + i % 20), n.feed).await {
            idle.push(t);
        }
    }
    assert!(idle.len() > 1024, "{} feed sockets opened", idle.len());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).map(|d| d.count());
    if let Ok(fds) = fds {
        assert!(fds < 128 + 300, "notary holds {fds} descriptors");
    }
    let t0 = Instant::now();
    for a in tokio::time::timeout(Duration::from_secs(25), victim_retries(n.port, &start))
        .await
        .expect("the host got no answer")
    {
        assert!(a.contains("not attested"), "host's step kept out: {a}");
    }
    let took = t0.elapsed();
    let out = notary_output(&dir, "a.out");
    assert!(!out.contains("accept failed"), "{out}");
    assert!(out.contains("session feed connection limit (128 in all, 8 per IP)"));
    drop(idle);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let stats: serde_json::Value = http()
        .get(format!("http://127.0.0.1:{}/stats", n.feed))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats["starts"], 1, "{stats}");
    println!(
        "N7-B: 1100 idle feed sockets, notary limit 1024 ({}), notary fds {fds:?}; host's 4 attempts answered in {took:?} (cloud x86)",
        if limited { "prlimit" } else { "prlimit unavailable: own limit" }
    );
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

/// Audit N8-1: a failed first chain read (here an RPC error; a stranger can
/// cause one by keeping its own address's admissions busy) no longer sends a
/// new slot on to the shared part, past the notary's checks. With the
/// host's address listed, the host's captured, unused GRD1 sent by a
/// stranger is refused for its address whatever the read gives; the host's
/// own is refused with "retry", nothing logged and the slot not used, and
/// gets in at the next attempt. With both reserved places held, a new slot
/// is refused for that whatever the read gives. Before: "ADMITTED" in each
/// case (auditor's `n8_nothome_bypass_rpc_error`,
/// `n8_new_slot_refusal_bypass_and_harm`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n8_a_failed_chain_read_does_not_skip_the_new_slot_checks() {
    let dir = tmp("n8-read-fails");
    let rpc = mock_rpc(good_state(1)).await;
    let logp = dir.join("s.jsonl");
    let listed = format!("--allow-account=31337:{ACCOUNT}@127.0.0.1");
    let n = start_notary_with(
        &logp,
        &dir.join("a.out"),
        &rpc.url,
        &["--max-connections-per-ip", "32", listed.as_str()],
    )
    .await;
    let captured = request(&host(), 1);
    let send = |ip: &'static str| {
        let (c, p) = (captured.clone(), n.port);
        async move {
            let tcp = connect_from(ip, p).await.unwrap();
            request_session_start(&mut tcp.compat(), &c).await
        }
    };
    let lines = || {
        std::fs::read_to_string(&logp)
            .unwrap_or_default()
            .lines()
            .count()
    };
    for fail in [0, 1] {
        rpc.fail_policy.store(fail, SeqCst);
        let e = send("127.0.0.66").await.unwrap_err();
        assert!(
            format!("{e:#}").contains("only from the host address its operator listed"),
            "stranger, {fail} failed read(s): {e:#}"
        );
    }
    assert_eq!(lines(), 0);
    rpc.fail_policy.store(1, SeqCst);
    let e = send("127.0.0.1").await.unwrap_err();
    let e = format!("{e:#}");
    assert!(
        e.contains("could not be read from chain") && e.contains("retry"),
        "{e}"
    );
    assert_eq!(lines(), 0, "a refused read logged a start");
    send("127.0.0.1").await.expect("the host's retry gets in");
    assert_eq!(lines(), 1);
    // N7-D the same way: both reserved places held by hung sessions.
    let mut hung = vec![];
    for slot in 2..=3 {
        rpc.state.lock().unwrap().next_slot = slot;
        let mut c = connect_from("127.0.0.1", n.port).await.unwrap().compat();
        request_session_start(&mut c, &request(&host(), slot))
            .await
            .unwrap();
        hung.push(c);
    }
    rpc.state.lock().unwrap().next_slot = 4;
    for fail in [0, 1] {
        rpc.fail_policy.store(fail, SeqCst);
        let e = start_with(n.port, &request(&host(), 4)).await.unwrap_err();
        assert!(
            format!("{e:#}").contains(NEW_SLOT_NO_RESERVE),
            "{fail} failed read(s): {e:#}"
        );
    }
    assert_eq!(lines(), 3);
    drop(hung);
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

/// Takes one from `n` if it is above zero. (A loop instead of `fetch_update`, which newer Rust deprecates.)
fn take_one(n: &std::sync::atomic::AtomicU64) -> bool {
    use std::sync::atomic::Ordering::SeqCst;
    let mut cur = n.load(SeqCst);
    loop {
        if cur == 0 {
            return false;
        }
        match n.compare_exchange(cur, cur - 1, SeqCst, SeqCst) {
            Ok(_) => return true,
            Err(now) => cur = now,
        }
    }
}
