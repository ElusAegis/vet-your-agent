//! Connections to the notary's HTTP feeds (`--session-feed`,
//! `--receipt-feed`), and the file-descriptor budget (audit N7-B).
//!
//! The feeds are public. Before, they took any number of connections:
//! 1,074 idle sockets from one address used up the process's 1,024 file
//! descriptors, and hosts' connections to the notary got no answer. Now:
//!
//! - the feeds (both together) hold at most `--feed-max-connections`
//!   connections, at most `--feed-max-connections-per-ip` per peer IP; one
//!   past that is closed at once (each costs a descriptor only for that
//!   moment);
//! - a feed connection is closed after [`FEED_IDLE`] without a byte in
//!   either direction, and after [`FEED_LIFETIME`] in all;
//! - these places are the feeds' own: the notary's connections (the shared
//!   part, the listed accounts' reserved and waiting places, `doors`) never
//!   share them, and at start the notary makes sure its descriptor limit
//!   holds both, plus [`FD_MARGIN`] for its own files and outgoing
//!   connections ([`ensure_fd_budget`]), raising the soft limit if it can
//!   and refusing to start if it cannot.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};
use tracing::{error, warn};

/// A feed connection that moves no byte for this long is closed.
pub const FEED_IDLE: Duration = Duration::from_secs(15);

/// A feed connection is closed after this long in all.
pub const FEED_LIFETIME: Duration = Duration::from_secs(60);

/// Descriptors kept for the notary's own use: listeners, the session log
/// and replay cache, chain, drand and witness HTTP connections, stdio, and
/// the one connection the accept loops close at a time.
pub const FD_MARGIN: u64 = 128;

/// Pause after a failed accept.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// The feeds' connection places, shared by both feeds.
pub struct FeedGate {
    total: Arc<Semaphore>,
    max: usize,
    per_ip: usize,
    open: Mutex<HashMap<IpAddr, usize>>,
    idle: Duration,
    lifetime: Duration,
}

/// A feed connection's place (released on drop).
pub struct FeedPass {
    gate: Arc<FeedGate>,
    ip: IpAddr,
    _permit: OwnedSemaphorePermit,
}

impl Drop for FeedPass {
    fn drop(&mut self) {
        let mut m = self.gate.open.lock().unwrap();
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

impl FeedGate {
    pub fn new(max: usize, per_ip: usize) -> Arc<Self> {
        Self::with_timeouts(max, per_ip, FEED_IDLE, FEED_LIFETIME)
    }

    pub fn with_timeouts(
        max: usize,
        per_ip: usize,
        idle: Duration,
        lifetime: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            total: Arc::new(Semaphore::new(max.max(1))),
            max: max.max(1),
            per_ip: per_ip.max(1),
            open: Mutex::new(HashMap::new()),
            idle,
            lifetime,
        })
    }

    /// Connections the feeds may hold at once.
    pub fn max(&self) -> usize {
        self.max
    }

    /// A place for a connection from `ip`, or `None` (close it).
    pub fn enter(self: &Arc<Self>, ip: IpAddr) -> Option<FeedPass> {
        let ip = ip.to_canonical();
        let mut open = self.open.lock().unwrap();
        let n = open.get(&ip).copied().unwrap_or(0);
        if n >= self.per_ip {
            return None;
        }
        let permit = self.total.clone().try_acquire_owned().ok()?;
        open.insert(ip, n + 1);
        Some(FeedPass {
            gate: self.clone(),
            ip,
            _permit: permit,
        })
    }

    /// Connections open now.
    #[cfg(test)]
    pub fn open(&self) -> usize {
        self.max - self.total.available_permits()
    }
}

/// A feed's listener for `axum::serve`: only connections that get a place
/// are handed on, each with its timeouts.
pub struct FeedListener {
    inner: TcpListener,
    gate: Arc<FeedGate>,
    name: &'static str,
    /// Connections closed at the door since the last warning.
    closed: u64,
    warned: Option<Instant>,
}

impl FeedListener {
    pub fn new(inner: TcpListener, gate: Arc<FeedGate>, name: &'static str) -> Self {
        Self {
            inner,
            gate,
            name,
            closed: 0,
            warned: None,
        }
    }

    /// One warning per second at most, with the count.
    fn closing(&mut self, peer: SocketAddr) {
        self.closed += 1;
        if self
            .warned
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
        {
            warn!(
                "{} connection limit ({} in all, {} per IP) reached: closing {peer} ({} closed since the last warning)",
                self.name, self.gate.max, self.gate.per_ip, self.closed
            );
            self.closed = 0;
            self.warned = Some(Instant::now());
        }
    }
}

impl axum::serve::Listener for FeedListener {
    type Io = FeedConn;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((tcp, peer)) => match self.gate.enter(peer.ip()) {
                    Some(pass) => {
                        return (
                            FeedConn::new(tcp, pass, self.gate.idle, self.gate.lifetime),
                            peer,
                        )
                    }
                    None => {
                        drop(tcp);
                        self.closing(peer);
                    }
                },
                Err(e) => {
                    error!(
                        "{} accept failed: {e}; retrying in {} ms",
                        self.name,
                        ACCEPT_BACKOFF.as_millis()
                    );
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// A feed connection: fails with `TimedOut` once idle for the gate's idle
/// time or past its lifetime (hyper then closes it), and holds its place
/// until dropped.
pub struct FeedConn {
    tcp: TcpStream,
    _pass: FeedPass,
    idle_after: Duration,
    idle: Pin<Box<Sleep>>,
    end: Pin<Box<Sleep>>,
}

impl FeedConn {
    fn new(tcp: TcpStream, pass: FeedPass, idle: Duration, lifetime: Duration) -> Self {
        let now = Instant::now();
        Self {
            tcp,
            _pass: pass,
            idle_after: idle,
            idle: Box::pin(tokio::time::sleep_until(now + idle)),
            end: Box::pin(tokio::time::sleep_until(now + lifetime)),
        }
    }

    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        self.end.as_mut().poll(cx).is_ready() || self.idle.as_mut().poll(cx).is_ready()
    }

    fn moved(&mut self) {
        let at = Instant::now() + self.idle_after;
        self.idle.as_mut().reset(at);
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "feed connection idle or too long")
}

impl AsyncRead for FeedConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.tcp).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    this.moved();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending if this.expired(cx) => Poll::Ready(Err(timed_out())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for FeedConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.tcp).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.moved();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending if this.expired(cx) => Poll::Ready(Err(timed_out())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.tcp).poll_flush(cx) {
            Poll::Pending if this.expired(cx) => Poll::Ready(Err(timed_out())),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_shutdown(cx)
    }
}

/// Make sure the process may open `need` file descriptors: raise the soft
/// limit up to the hard one if needed, else refuse. Returns the soft limit.
#[cfg(unix)]
#[allow(clippy::useless_conversion)] // rlim_t is u64 on 64-bit targets only
pub fn ensure_fd_budget(need: u64) -> anyhow::Result<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes into the struct we pass.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        anyhow::bail!(
            "reading the file-descriptor limit: {}",
            io::Error::last_os_error()
        );
    }
    let soft = u64::from(lim.rlim_cur);
    if soft >= need {
        return Ok(soft);
    }
    let hard = u64::from(lim.rlim_max);
    if hard < need {
        anyhow::bail!(
            "the notary needs {need} file descriptors (--max-connections, the listed accounts' reserved and \
             waiting places, the feeds' --feed-max-connections, and {FD_MARGIN} of its own), but the hard \
             limit is {hard}: raise it (ulimit -Hn) or lower those limits"
        );
    }
    lim.rlim_cur = libc::rlim_t::try_from(need)?;
    // SAFETY: setrlimit reads the struct we pass.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } != 0 {
        anyhow::bail!(
            "raising the file-descriptor limit from {soft} to {need}: {}",
            io::Error::last_os_error()
        );
    }
    Ok(need)
}

#[cfg(not(unix))]
pub fn ensure_fd_budget(need: u64) -> anyhow::Result<u64> {
    Ok(need)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([127, 0, 0, last])
    }

    #[test]
    fn caps_in_all_and_per_ip() {
        let g = FeedGate::new(10, 3);
        let mine: Vec<_> = std::iter::from_fn(|| g.enter(ip(1))).take(100).collect();
        assert_eq!(mine.len(), 3);
        let more: Vec<_> = (2..=20).filter_map(|l| g.enter(ip(l))).collect();
        assert_eq!(more.len(), 7);
        assert_eq!(g.open(), 10);
        assert!(g.enter(ip(99)).is_none());
        drop(mine);
        assert!(g.enter(ip(1)).is_some());
    }

    /// An idle feed connection is closed after the idle time and frees its
    /// place; one that keeps talking is closed at its lifetime.
    #[tokio::test]
    async fn idle_and_lifetime() {
        let gate =
            FeedGate::with_timeouts(4, 4, Duration::from_millis(200), Duration::from_millis(900));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let mut fl = FeedListener::new(l, gate.clone(), "test feed");
        let _c = TcpStream::connect(addr).await.unwrap();
        let (mut conn, _) = axum::serve::Listener::accept(&mut fl).await;
        assert_eq!(gate.open(), 1);
        let t0 = Instant::now();
        let mut b = [0u8; 8];
        let e = conn.read(&mut b).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(t0.elapsed() < Duration::from_millis(600));
        drop(conn);
        assert_eq!(gate.open(), 0);
        // Talking every 100 ms: still closed at the lifetime.
        let mut c = TcpStream::connect(addr).await.unwrap();
        let (mut conn, _) = axum::serve::Listener::accept(&mut fl).await;
        let talker = tokio::spawn(async move {
            for _ in 0..30 {
                if c.write_all(b"x").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let t0 = Instant::now();
        let err = loop {
            match conn.read(&mut b).await {
                Ok(0) => panic!("eof"),
                Ok(_) => continue,
                Err(e) => break e,
            }
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let el = t0.elapsed();
        assert!(
            el >= Duration::from_millis(800) && el < Duration::from_millis(1500),
            "{el:?}"
        );
        talker.abort();
    }
}
