//! What a notary session does when its connection misbehaves: the prover gets
//! far ahead of the notary, disappears, or stalls.

mod common;

use ai_passport::notary::{
    notarize, session_config, NotaryPolicy, NotarySignature, DEFAULT_MAX_STREAMS,
    DEFAULT_SESSION_TIMEOUT, DEFAULT_SETUP_TIMEOUT,
};
use ai_passport::Disclosure;
use anyhow::{Context, Result};
use common::{Exchange, RSA_SERVER};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tlsn::config::tls_commit::mpc::MpcTlsConfig;
use tlsn_server_fixture_certs::SERVER_DOMAIN;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::task::JoinHandle;
use tokio_util::compat::TokioAsyncReadCompatExt;

const MAX_SENT: usize = 8 * 1024;
const MAX_RECV: usize = 4 * 1024;
/// The mux default, below the backlog of a MAX_SENT + MAX_RECV session.
const MUX_DEFAULT_STREAMS: usize = 512;
/// Silence after which the relay takes the prover to be waiting for a reply.
const PROVER_IDLE: Duration = Duration::from_secs(1);
/// The same while the relay holds newly opened streams. The prover computes
/// between two batches of streams, which takes over 0.5 s on a busy machine,
/// and a proof delivered in pieces never becomes a backlog.
const PROVER_IDLE_IN_PROOF: Duration = Duration::from_secs(10);
const PIPE: usize = 1 << 26;

fn policy(max_streams: usize) -> NotaryPolicy {
    NotaryPolicy {
        max_sent_data: MAX_SENT,
        max_recv_data: MAX_RECV,
        signing_key: [0x4e; 32],
        signatures: vec![NotarySignature::Secp256k1Eth],
        root_store: RSA_SERVER.roots(),
        max_streams,
        setup_timeout: DEFAULT_SETUP_TIMEOUT,
        session_timeout: DEFAULT_SESSION_TIMEOUT,
    }
}

/// An exchange that fills MAX_SENT and MAX_RECV.
fn full_exchange() -> Result<Exchange> {
    let len = MAX_RECV - 300;
    Ok(Exchange {
        mpc: MpcTlsConfig::builder()
            .max_sent_data(MAX_SENT)
            .max_recv_data(MAX_RECV)
            .defer_decryption_from_start(true)
            .build()?,
        server: RSA_SERVER,
        request: hyper::Request::get("/")
            .header("host", SERVER_DOMAIN)
            .header("connection", "close")
            .header("x-api-key", "secret")
            .header("x-pad", "a".repeat(MAX_SENT - 300))
            .body(String::new())?,
        reply: vec![format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n{}",
            "b".repeat(len)
        )],
        session: session_config(MUX_DEFAULT_STREAMS)?,
    })
}

/// Counts the streams opened in the bytes of a mux connection.
#[derive(Default)]
struct OpenedStreams {
    header: Vec<u8>,
    /// Bytes left of the current frame's body.
    body: usize,
    count: usize,
}

impl OpenedStreams {
    /// Frame header of tlsn-mux: tag, flags, length (4 bytes), stream id (8).
    const HEADER: usize = 14;
    const DATA: u8 = 0;
    const SYN: u8 = 0x04;

    fn read(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let skipped = self.body.min(bytes.len());
            self.body -= skipped;
            bytes = &bytes[skipped..];
            let taken = (Self::HEADER - self.header.len()).min(bytes.len());
            self.header.extend(&bytes[..taken]);
            bytes = &bytes[taken..];
            if self.header.len() < Self::HEADER {
                continue;
            }
            // Only data frames have a body, and only they open streams.
            if self.header[0] == Self::DATA {
                let length = self.header[2..6].try_into().expect("4 bytes");
                self.body = u32::from_be_bytes(length) as usize;
                self.count += usize::from(self.header[1] & Self::SYN != 0);
            }
            self.header.clear();
        }
    }
}

/// Forwards the prover's bytes to the notary. While `hold` is set, it holds
/// them back until the prover falls silent, then delivers them at once. Returns
/// the most streams opened by one such delivery.
async fn relay(
    mut prover: ReadHalf<DuplexStream>,
    mut notary: WriteHalf<DuplexStream>,
    hold: Arc<AtomicBool>,
) -> usize {
    let mut held = Vec::new();
    let mut opened = OpenedStreams::default();
    let mut backlog = 0;
    loop {
        let idle = match opened.count {
            0 => PROVER_IDLE,
            _ => PROVER_IDLE_IN_PROOF,
        };
        let before = held.len();
        let read = tokio::time::timeout(idle, prover.read_buf(&mut held)).await;
        opened.read(&held[before..]);
        let ended = matches!(read, Ok(Ok(0) | Err(_)));
        if read.is_ok() && !ended && hold.load(Ordering::Relaxed) {
            continue;
        }
        backlog = backlog.max(std::mem::take(&mut opened.count));
        if notary.write_all(&held).await.is_err() || ended {
            let _ = notary.shutdown().await;
            return backlog;
        }
        held.clear();
    }
}

/// Runs a full session whose proof reaches the notary in bursts, so the notary
/// holds the largest possible backlog of streams. Returns the prover's and the
/// notary's result, and checks that the backlog exceeds the mux default.
async fn session_with_backlog(max_streams: usize) -> (Result<()>, Result<()>) {
    let (prover_io, prover_end) = tokio::io::duplex(PIPE);
    let (notary_end, notary_io) = tokio::io::duplex(PIPE);
    let (prover_read, mut prover_write) = tokio::io::split(prover_end);
    let (mut notary_read, notary_write) = tokio::io::split(notary_end);
    let hold = Arc::new(AtomicBool::new(false));
    let relay = tokio::spawn(relay(prover_read, notary_write, hold.clone()));
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut notary_read, &mut prover_write).await;
        let _ = prover_write.shutdown().await;
    });

    let notary =
        tokio::spawn(async move { notarize(notary_io.compat(), &policy(max_streams)).await });
    let prover = async {
        let (session, _) = common::exchange(prover_io.compat(), full_exchange()?).await?;
        hold.store(true, Ordering::Relaxed);
        let disclosure = Disclosure::AllButAuthHeader;
        ai_passport::notarise::notarise_session(session, disclosure, &["x-api-key"]).await?;
        Ok(())
    };
    let prover = within(600, prover).await.and_then(|result| result);
    let notary = notary_result(notary, 10).await;
    let backlog = within(20, relay).await.expect("the relay hangs").unwrap();
    assert!(
        backlog > MUX_DEFAULT_STREAMS,
        "the notary got at most {backlog} streams at once; prover: {prover:?}, notary: {notary:?}"
    );
    (prover, notary)
}

async fn within<T>(secs: u64, work: impl std::future::Future<Output = T>) -> Result<T> {
    tokio::time::timeout(Duration::from_secs(secs), work)
        .await
        .context("still running")
}

async fn notary_result(notary: JoinHandle<Result<()>>, secs: u64) -> Result<()> {
    within(secs, notary).await.expect("the notary hangs")?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_stream_limit_fits_the_backlog_of_a_slow_notary() {
    let (prover, notary) = session_with_backlog(DEFAULT_MAX_STREAMS).await;
    notary.unwrap();
    prover.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_over_the_stream_limit_fails_on_both_sides() {
    let (prover, notary) = session_with_backlog(MUX_DEFAULT_STREAMS).await;
    let (prover, notary) = (prover.unwrap_err(), notary.unwrap_err());
    println!("prover: {prover:#}\nnotary: {notary:#}");
    assert!(format!("{notary:#}").contains("connection"), "{notary:#}");
}

/// The other end of a stalled session: it sends nothing and reads until the
/// notary closes the connection.
async fn until_closed(mut io: DuplexStream) -> Result<()> {
    let mut sent = Vec::new();
    within(10, io.read_to_end(&mut sent)).await??;
    Ok(())
}

#[tokio::test]
async fn stalled_session_ends_at_its_deadline() {
    const SHORT: Duration = Duration::from_millis(200);
    let idle = NotaryPolicy {
        setup_timeout: SHORT,
        ..policy(DEFAULT_MAX_STREAMS)
    };
    let session = NotaryPolicy {
        session_timeout: SHORT,
        ..policy(DEFAULT_MAX_STREAMS)
    };
    for (policy, part) in [(idle, "setup"), (session, "session")] {
        let (peer, notary_io) = tokio::io::duplex(PIPE);
        let err = within(10, notarize(notary_io.compat(), &policy))
            .await
            .expect("the notary hangs")
            .unwrap_err();
        let expected = format!("{part} exceeded its deadline of 0.2 s");
        assert!(err.to_string().contains(&expected), "{err:#}");
        until_closed(peer).await.unwrap();
    }
}

#[tokio::test]
async fn aborted_session_closes_its_connection() {
    let (peer, notary_io) = tokio::io::duplex(PIPE);
    let notary =
        tokio::spawn(
            async move { notarize(notary_io.compat(), &policy(DEFAULT_MAX_STREAMS)).await },
        );
    tokio::time::sleep(Duration::from_millis(100)).await;
    notary.abort();
    until_closed(peer).await.unwrap();
}
