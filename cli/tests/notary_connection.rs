//! What a notary session does when its connection misbehaves: the prover gets
//! far ahead of the notary, disappears, or stalls.

mod common;

use ai_passport::notary::{
    notarize, session_config, NotaryPolicy, NotarySignature, DEFAULT_MAX_STREAMS,
    DEFAULT_SESSION_TIMEOUT,
};
use ai_passport::Disclosure;
use anyhow::{Context, Result};
use common::Exchange;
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
const PIPE: usize = 1 << 26;

fn policy(max_streams: usize) -> NotaryPolicy {
    NotaryPolicy {
        max_sent_data: MAX_SENT,
        max_recv_data: MAX_RECV,
        signing_key: [0x4e; 32],
        signatures: vec![NotarySignature::Secp256k1Eth],
        root_store: common::roots(),
        replay_cache: None,
        max_streams,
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

/// Forwards the prover's bytes to the notary. While `hold` is set, it holds
/// them back until the prover falls silent, then delivers them at once.
async fn relay(
    mut prover: ReadHalf<DuplexStream>,
    mut notary: WriteHalf<DuplexStream>,
    hold: Arc<AtomicBool>,
) {
    let mut held = Vec::new();
    loop {
        let read = tokio::time::timeout(PROVER_IDLE, prover.read_buf(&mut held)).await;
        let ended = matches!(read, Ok(Ok(0) | Err(_)));
        if read.is_ok() && !ended && hold.load(Ordering::Relaxed) {
            continue;
        }
        if notary.write_all(&held).await.is_err() || ended {
            let _ = notary.shutdown().await;
            return;
        }
        held.clear();
    }
}

/// Runs a full session whose proof reaches the notary in bursts, so the notary
/// holds the largest possible backlog of streams. Returns the prover's and the
/// notary's result.
async fn session_with_backlog(max_streams: usize) -> (Result<()>, Result<()>) {
    let (prover_io, prover_end) = tokio::io::duplex(PIPE);
    let (notary_end, notary_io) = tokio::io::duplex(PIPE);
    let (prover_read, mut prover_write) = tokio::io::split(prover_end);
    let (mut notary_read, notary_write) = tokio::io::split(notary_end);
    let hold = Arc::new(AtomicBool::new(false));
    tokio::spawn(relay(prover_read, notary_write, hold.clone()));
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut notary_read, &mut prover_write).await;
        let _ = prover_write.shutdown().await;
    });

    let notary = tokio::spawn(async move {
        notarize(notary_io.compat(), &policy(max_streams), None, None).await
    });
    let prover = async {
        let (session, _) =
            common::exchange(prover_io.compat(), full_exchange()?, None, None).await?;
        hold.store(true, Ordering::Relaxed);
        let disclosure = Disclosure::AllButAuthHeader;
        ai_passport::notarise::notarise_session(session, disclosure, &["x-api-key"]).await?;
        Ok(())
    };
    let prover = within(600, prover).await.and_then(|result| result);
    (prover, notary_result(notary, 10).await)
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
    let (peer, notary_io) = tokio::io::duplex(PIPE);
    let policy = NotaryPolicy {
        session_timeout: Duration::from_millis(200),
        ..policy(DEFAULT_MAX_STREAMS)
    };
    let err = within(10, notarize(notary_io.compat(), &policy, None, None))
        .await
        .expect("the notary hangs")
        .unwrap_err();
    assert!(err.to_string().contains("deadline of 0.2 s"), "{err:#}");
    until_closed(peer).await.unwrap();
}

#[tokio::test]
async fn aborted_session_closes_its_connection() {
    let (peer, notary_io) = tokio::io::duplex(PIPE);
    let notary = tokio::spawn(async move {
        notarize(notary_io.compat(), &policy(DEFAULT_MAX_STREAMS), None, None).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    notary.abort();
    until_closed(peer).await.unwrap();
}
