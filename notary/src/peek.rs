//! Reading a GUARD preamble before admission: the notary checks the account
//! against its operator's list and, for a listed account's verified host,
//! moves the connection to the account's reserve
//! ([`crate::doors::Pass::identify`]) before anything is admitted. The
//! admission code reads the preamble itself, so the bytes are read here and
//! handed back in front of the stream ([`Prefixed`]).

use ai_passport::session_label::step::{StepRequest, STEP_MAGIC};
use ai_passport::session_label::{SessionRequest, MAGIC, MAX_LEN};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// A GUARD request.
pub enum Request {
    /// `GRD1`: step 0 of a slot.
    Session(SessionRequest),
    /// `GRD5`: a later step.
    Step(StepRequest),
}

impl Request {
    /// (chainId, account).
    pub fn account(&self) -> (u64, [u8; 20]) {
        match self {
            Request::Session(r) => (r.chain_id, r.account),
            Request::Step(r) => (r.chain_id, r.account),
        }
    }
}

/// What [`read`] found.
pub struct Preamble {
    /// Everything read, to be read again by the admission.
    pub bytes: Vec<u8>,
    /// A `GRD1` or `GRD5` request that parsed; `None` for anything else (the
    /// admission refuses it without logging).
    pub request: Option<Request>,
}

/// Reads until `buf` holds `n` bytes; false at EOF.
async fn fill<S: AsyncRead + Unpin>(io: &mut S, buf: &mut Vec<u8>, n: usize) -> io::Result<bool> {
    while buf.len() < n {
        let mut chunk = vec![0u8; n - buf.len()];
        let got = io.read(&mut chunk).await?;
        if got == 0 {
            return Ok(false);
        }
        buf.extend_from_slice(&chunk[..got]);
    }
    Ok(true)
}

/// The magic of `io` and, for `GRD1` and `GRD5`, the request frame, within
/// `timeout`. At EOF, what was read (the admission then refuses it).
pub async fn read<S: AsyncRead + Unpin>(io: &mut S, timeout: Duration) -> io::Result<Preamble> {
    let mut bytes = Vec::new();
    let read = async {
        if !fill(io, &mut bytes, 4).await? {
            return io::Result::Ok(None);
        }
        let step = match &bytes[..4] {
            m if m == MAGIC => false,
            m if m == STEP_MAGIC => true,
            _ => return Ok(None),
        };
        if !fill(io, &mut bytes, 8).await? {
            return Ok(None);
        }
        let len = u32::from_be_bytes(bytes[4..8].try_into().expect("4 bytes")) as usize;
        if len > MAX_LEN || !fill(io, &mut bytes, 8 + len).await? {
            return Ok(None);
        }
        let frame = &bytes[8..];
        Ok(if step {
            serde_json::from_slice(frame).ok().map(Request::Step)
        } else {
            serde_json::from_slice(frame).ok().map(Request::Session)
        })
    };
    let request = tokio::time::timeout(timeout, read)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "GUARD preamble timed out"))??;
    Ok(Preamble { bytes, request })
}

/// Refuses a request that [`read`] read: answers `{"ok":false,"error":..}`
/// (the `GRD1` and `GRD5` replies have this shape).
pub async fn refuse_session<S: AsyncWrite + Unpin>(io: &mut S, error: &str) -> io::Result<()> {
    let json = serde_json::json!({ "ok": false, "error": error }).to_string();
    let mut b = (json.len() as u32).to_be_bytes().to_vec();
    b.extend_from_slice(json.as_bytes());
    io.write_all(&b).await?;
    io.flush().await?;
    io.shutdown().await
}

/// `inner`, with `prefix` read first.
pub struct Prefixed<S> {
    prefix: Vec<u8>,
    at: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            at: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.at < self.prefix.len() {
            let rest = &self.prefix[self.at..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            self.at += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_prefix_is_read_first() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(b"TLS!rest").await.unwrap();
        let pre = read(&mut b, Duration::from_secs(1)).await.unwrap();
        assert_eq!(pre.bytes, b"TLS!");
        assert!(pre.request.is_none());
        let mut p = Prefixed::new(pre.bytes, b);
        let mut all = [0u8; 8];
        p.read_exact(&mut all).await.unwrap();
        assert_eq!(&all, b"TLS!rest");
        p.write_all(b"back").await.unwrap();
        let mut back = [0u8; 4];
        a.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"back");
    }

    #[tokio::test]
    async fn a_session_request_is_parsed_and_kept() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let json = br#"{"chainId":1,"account":"0x00000000000000000000000000000000000000a1","slot":7,"host":"0x00000000000000000000000000000000000000b2","expiry":9,"signature":"0x"}"#;
        let mut sent = MAGIC.to_vec();
        sent.extend_from_slice(&(json.len() as u32).to_be_bytes());
        sent.extend_from_slice(json);
        a.write_all(&sent).await.unwrap();
        let pre = read(&mut b, Duration::from_secs(1)).await.unwrap();
        assert_eq!(pre.bytes, sent);
        let Some(Request::Session(req)) = pre.request else {
            panic!("a GRD1 request")
        };
        assert_eq!(
            req.label().to_string(),
            "1:0x00000000000000000000000000000000000000a1:7"
        );
        // EOF early: what was read, for the admission to refuse.
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(b"GR").await.unwrap();
        drop(a);
        let pre = read(&mut b, Duration::from_secs(1)).await.unwrap();
        assert_eq!(pre.bytes, b"GR");
    }

    #[tokio::test]
    async fn a_step_request_is_parsed() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let json = br#"{"chainId":1,"account":"0x00000000000000000000000000000000000000a1","slot":7,"step":2,"prevAttestation":"0x0000000000000000000000000000000000000000000000000000000000000000","host":"0x00000000000000000000000000000000000000b2","expiry":9,"signature":"0x"}"#;
        let mut sent = STEP_MAGIC.to_vec();
        sent.extend_from_slice(&(json.len() as u32).to_be_bytes());
        sent.extend_from_slice(json);
        a.write_all(&sent).await.unwrap();
        let pre = read(&mut b, Duration::from_secs(1)).await.unwrap();
        assert_eq!(pre.bytes, sent);
        let Some(Request::Step(req)) = pre.request else {
            panic!("a GRD5 request")
        };
        assert_eq!((req.slot, req.step), (7, 2));
        assert_eq!(Request::Step(req).account().1[19], 0xa1);
    }
}
