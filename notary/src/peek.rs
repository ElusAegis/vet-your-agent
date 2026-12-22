//! Reading a GUARD preamble before admission (audit recheck R4): a new slot
//! (`GRD1`) must take a reserve token ([`crate::doors::Doors::hold`]) before
//! anything is admitted, and the admission code reads the preamble itself,
//! so the bytes are read here and handed back in front of the stream
//! ([`Prefixed`]).

use ai_passport::session_label::{SessionRequest, MAGIC, MAX_LEN};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// What [`read`] found.
pub struct Preamble {
    /// Everything read, to be read again by the admission.
    pub bytes: Vec<u8>,
    /// A `GRD1` preamble (step 0 of a slot), with its request if it parsed.
    pub session: Option<Option<SessionRequest>>,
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

/// The magic of `io` and, for `GRD1`, its request frame, within `timeout`.
/// At EOF, what was read (the admission then refuses it as before).
pub async fn read<S: AsyncRead + Unpin>(io: &mut S, timeout: Duration) -> io::Result<Preamble> {
    let mut bytes = Vec::new();
    let read = async {
        if !fill(io, &mut bytes, 4).await? || &bytes[..4] != MAGIC {
            return io::Result::Ok(None);
        }
        if !fill(io, &mut bytes, 8).await? {
            return Ok(Some(None));
        }
        let len = u32::from_be_bytes(bytes[4..8].try_into().expect("4 bytes")) as usize;
        if len > MAX_LEN || !fill(io, &mut bytes, 8 + len).await? {
            return Ok(Some(None));
        }
        Ok(Some(serde_json::from_slice(&bytes[8..]).ok()))
    };
    let session = tokio::time::timeout(timeout, read)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "GUARD preamble timed out"))??;
    Ok(Preamble { bytes, session })
}

/// Refuses a `GRD1` request that [`read`] read: answers
/// `{"ok":false,"error":..}`.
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
        a.write_all(b"GRD5rest").await.unwrap();
        let pre = read(&mut b, Duration::from_secs(1)).await.unwrap();
        assert_eq!(pre.bytes, b"GRD5");
        assert!(pre.session.is_none());
        let mut p = Prefixed::new(pre.bytes, b);
        let mut all = [0u8; 8];
        p.read_exact(&mut all).await.unwrap();
        assert_eq!(&all, b"GRD5rest");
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
        let req = pre.session.unwrap().unwrap();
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
}
