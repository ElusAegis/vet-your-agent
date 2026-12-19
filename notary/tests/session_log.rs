//! Runs the real `notary` binary with `--session-log` on localhost and talks
//! the GRD1 preamble to it (no MPC-TLS: the session-label admission happens
//! before the tlsn session). Full notarisations with labels are covered by
//! `scripts/e2e-session-label.sh`.

use ai_passport::session_label::{
    eth_address, request_session_start, SessionLabel, SessionStart, ALREADY_STARTED,
};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncReadCompatExt;

/// Compressed public key of the notary's `--insecure-test-key`.
const TEST_KEY_PUB: &str = "037b48f19c139b6888fb5e383a4d72c2335186fd5858e7ae743ab4bf8e071b06e7";

struct Notary {
    child: Child,
    port: u16,
}

impl Drop for Notary {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn start_notary(log: &Path, out: &Path) -> Notary {
    let port = free_port();
    let child = Command::new(env!("CARGO_BIN_EXE_notary"))
        .args(["--listen", "127.0.0.1", "--port", &port.to_string()])
        .arg("--insecure-test-key")
        .arg("--session-log")
        .arg(log)
        .env("RUST_LOG", "info")
        .stdout(Stdio::from(std::fs::File::create(out).unwrap()))
        .stderr(Stdio::null())
        .spawn()
        .expect("spawning notary");
    let notary = Notary { child, port };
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

async fn start(port: u16, label: &SessionLabel) -> anyhow::Result<SessionStart> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    tcp.set_nodelay(true)?;
    request_session_start(&mut tcp.compat(), label).await
}

fn label(slot: u64) -> SessionLabel {
    format!("31337:0x00000000000000000000000000000000000A11CE:{slot}")
        .parse()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admits_first_start_refuses_second_and_survives_restart() {
    let dir = tmp("restart");
    let log = dir.join("sessions.jsonl");
    let notary_addr = format!(
        "0x{}",
        hex_lower(&eth_address(&hex_decode(TEST_KEY_PUB)).unwrap())
    );

    let n = start_notary(&log, &dir.join("notary1.log")).await;
    let first = start(n.port, &label(7))
        .await
        .expect("first start admitted");
    assert_eq!(
        first.notary, notary_addr,
        "SessionStart signed by the notary key"
    );
    let second = start(n.port, &label(7)).await.unwrap_err();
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

    // Restart: the log is reloaded, slot 7 stays burnt, slot 8 is new.
    drop(n);
    let n = start_notary(&log, &dir.join("notary2.log")).await;
    let again = start(n.port, &label(7)).await.unwrap_err();
    assert!(format!("{again:#}").contains(ALREADY_STARTED), "{again:#}");
    let other = start(n.port, &label(8)).await.expect("slot 8 admitted");
    assert!(other.started_at >= first.started_at);

    let text = std::fs::read_to_string(&log).unwrap();
    let kinds: Vec<&str> = text
        .lines()
        .map(|l| {
            if l.contains(r#""kind":"start""#) {
                "start"
            } else {
                "refused"
            }
        })
        .collect();
    assert_eq!(kinds, ["start", "refused", "refused", "start"]);
    assert!(text.contains(r#""account":"0x00000000000000000000000000000000000a11ce""#));
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_simultaneous_provers_one_admitted() {
    let dir = tmp("race");
    let n = start_notary(&dir.join("sessions.jsonl"), &dir.join("notary.log")).await;
    let tasks: Vec<_> = (0..50)
        .map(|_| {
            let port = n.port;
            tokio::spawn(async move { start(port, &label(42)).await })
        })
        .collect();
    let mut ok = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(e) => assert!(format!("{e:#}").contains(ALREADY_STARTED), "{e:#}"),
        }
    }
    assert_eq!(ok, 1);
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

/// Admission latency: TCP connect + GRD1 round trip (incl. the notary's
/// fsync) over 200 fresh labels. `cargo test -p notary --release --test
/// session_log -- --nocapture admission_latency`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_latency() {
    let dir = tmp("latency");
    let n = start_notary(&dir.join("sessions.jsonl"), &dir.join("notary.log")).await;
    let runs = 200;
    let (mut total, mut rt) = (Vec::new(), Vec::new());
    for slot in 0..runs {
        let t0 = Instant::now();
        let tcp = TcpStream::connect(("127.0.0.1", n.port)).await.unwrap();
        tcp.set_nodelay(true).unwrap();
        let t1 = Instant::now();
        request_session_start(&mut tcp.compat(), &label(1000 + slot))
            .await
            .unwrap();
        let t2 = Instant::now();
        total.push(t2 - t0);
        rt.push(t2 - t1);
    }
    let stats = |v: &mut Vec<Duration>| {
        v.sort();
        let q = |p: f64| v[((v.len() as f64 * p).ceil() as usize).min(v.len()) - 1];
        format!(
            "median {:.3} ms, p95 {:.3} ms, max {:.3} ms",
            q(0.5).as_secs_f64() * 1e3,
            q(0.95).as_secs_f64() * 1e3,
            v[v.len() - 1].as_secs_f64() * 1e3
        )
    };
    println!(
        "admission over {runs} runs (preamble round trip incl. fsync): {}",
        stats(&mut rt)
    );
    println!(
        "admission over {runs} runs (TCP connect + round trip):       {}",
        stats(&mut total)
    );
    drop(n);
    std::fs::remove_dir_all(&dir).ok();
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
