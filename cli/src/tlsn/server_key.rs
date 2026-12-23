//! Reads the server's ephemeral key off the TLS 1.2 handshake, on the TCP
//! stream between the prover and the server.
//!
//! The prover API gives the key only once the connection is over. The
//! ServerKeyExchange message is plaintext, so [`Tap`] parses it as it passes.
//! Nothing here is authenticated: `notarise_session` compares the key with
//! the one in the attested certificate binding.

use super::commit::ServerKey;
use anyhow::{bail, ensure, Context as _, Result};
use futures::{AsyncRead, AsyncWrite};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Instant;
use tokio::sync::oneshot;
use tracing::info;

const CHANGE_CIPHER_SPEC: u8 = 20;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const SERVER_KEY_EXCHANGE: u8 = 12;
/// `named_curve`, secp256r1, length 65 (RFC 8422 section 5.4): the only
/// group that MPC-TLS offers.
const P256_PARAMS: [u8; 4] = [3, 0, 0x17, 65];
const MAX_HANDSHAKE: usize = 1 << 18;

/// Splits a TLS byte stream, in any chunks, into records.
#[derive(Clone, Default)]
struct Records {
    header: Vec<u8>,
    left: usize,
}

impl Records {
    /// Calls `f(type, part, end)` for each part of a record's payload; `end`
    /// is true for its last part.
    fn feed(
        &mut self,
        mut data: &[u8],
        mut f: impl FnMut(u8, &[u8], bool) -> Result<()>,
    ) -> Result<()> {
        while !data.is_empty() {
            if self.header.len() < 5 {
                self.header.push(data[0]);
                data = &data[1..];
                if self.header.len() < 5 {
                    continue;
                }
                self.left = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
            }
            let (part, rest) = data.split_at(self.left.min(data.len()));
            if part.is_empty() && self.left > 0 {
                break;
            }
            self.left -= part.len();
            data = rest;
            let typ = self.header[0];
            if self.left == 0 {
                self.header.clear();
            }
            f(typ, part, self.left == 0)?;
        }
        Ok(())
    }
}

/// The server's side of the handshake.
#[derive(Default)]
struct Handshake {
    plaintext: Vec<u8>,
    encrypted: bool,
}

impl Handshake {
    /// The server's key, once its Finished message (the first handshake
    /// record after ChangeCipherSpec) has arrived.
    fn feed(&mut self, typ: u8, part: &[u8], end: bool) -> Result<Option<ServerKey>> {
        match typ {
            CHANGE_CIPHER_SPEC => self.encrypted = true,
            HANDSHAKE if self.encrypted && end => return server_key(&self.plaintext).map(Some),
            HANDSHAKE if !self.encrypted => {
                ensure!(
                    self.plaintext.len() + part.len() <= MAX_HANDSHAKE,
                    "the server's handshake is too long"
                );
                self.plaintext.extend_from_slice(part);
            }
            _ => {}
        }
        Ok(None)
    }
}

/// The key in the one ServerKeyExchange of `messages`.
fn server_key(mut messages: &[u8]) -> Result<ServerKey> {
    let mut key = None;
    while let [typ, a, b, c, rest @ ..] = messages {
        let len = u32::from_be_bytes([0, *a, *b, *c]) as usize;
        let body = rest.get(..len).context("a cut handshake message")?;
        messages = &rest[len..];
        if *typ != SERVER_KEY_EXCHANGE {
            continue;
        }
        let point = body
            .strip_prefix(&P256_PARAMS)
            .and_then(|b| b.first_chunk::<65>())
            .filter(|p| p[0] == 4)
            .context("the server's ephemeral key is not an uncompressed secp256r1 point")?;
        if key.replace(*point).is_some() {
            bail!("two ServerKeyExchange messages");
        }
    }
    key.context("no ServerKeyExchange in the handshake")
}

/// The stream to the server. No application data passes until the gate opens.
pub struct Tap<S> {
    io: S,
    inbound: Records,
    outbound: Records,
    handshake: Handshake,
    key: Option<oneshot::Sender<Result<ServerKey>>>,
    open: Arc<AtomicBool>,
    started: Instant,
    finished: Option<Instant>,
    sent: bool,
}

/// Opens the gate of a [`Tap`].
pub struct Gate(Arc<AtomicBool>);

impl Gate {
    pub fn open(self) {
        self.0.store(true, Ordering::Release);
    }
}

impl<S> Tap<S> {
    /// The receiver gets the server's key once the handshake is complete, or
    /// is dropped with the stream.
    pub fn new(io: S) -> (Self, oneshot::Receiver<Result<ServerKey>>, Gate) {
        let (key, received) = oneshot::channel();
        let open = Arc::new(AtomicBool::new(false));
        let tap = Self {
            io,
            inbound: Records::default(),
            outbound: Records::default(),
            handshake: Handshake::default(),
            key: Some(key),
            open: open.clone(),
            started: Instant::now(),
            finished: None,
            sent: false,
        };
        (tap, received, Gate(open))
    }

    fn inspect(&mut self, data: &[u8]) {
        if self.key.is_none() {
            return;
        }
        let mut key = None;
        let handshake = &mut self.handshake;
        let result = self.inbound.feed(data, |typ, part, end| {
            if key.is_none() {
                key = handshake.feed(typ, part, end)?;
            }
            Ok(())
        });
        let Some(result) = result.map(|()| key).transpose() else {
            return;
        };
        if result.is_ok() {
            self.finished = Some(Instant::now());
            info!(
                "TLS handshake with the server: {} ms",
                self.started.elapsed().as_millis()
            );
        }
        if let Some(sender) = self.key.take() {
            let _ = sender.send(result);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        self.inspect(&buf[..n]);
        Poll::Ready(Ok(n))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.sent {
            return Pin::new(&mut self.io).poll_write(cx, buf);
        }
        let has_data = |records: &mut Records, buf: &[u8]| {
            let mut found = false;
            let _ = records.feed(buf, |typ, _, _| {
                found |= typ == APPLICATION_DATA;
                Ok(())
            });
            found
        };
        if !self.open.load(Ordering::Acquire) && has_data(&mut self.outbound.clone(), buf) {
            return Poll::Ready(Err(io::Error::other(
                "application data before the session commitment",
            )));
        }
        let n = ready!(Pin::new(&mut self.io).poll_write(cx, buf))?;
        if has_data(&mut self.outbound, &buf[..n]) {
            self.sent = true;
            if let Some(finished) = self.finished {
                info!(
                    "first request byte {} ms after the TLS handshake",
                    finished.elapsed().as_millis()
                );
            }
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_close(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{io::Cursor, AsyncReadExt, AsyncWriteExt};

    fn record(typ: u8, payload: &[u8]) -> Vec<u8> {
        let mut r = vec![typ, 3, 3];
        r.extend((payload.len() as u16).to_be_bytes());
        r.extend(payload);
        r
    }

    fn message(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut m = vec![typ];
        m.extend(&(body.len() as u32).to_be_bytes()[1..]);
        m.extend(body);
        m
    }

    fn key() -> ServerKey {
        let mut k = [7; 65];
        k[0] = 4;
        k
    }

    fn key_exchange(key: &ServerKey) -> Vec<u8> {
        let body = [&P256_PARAMS[..], key, b"signature"].concat();
        message(SERVER_KEY_EXCHANGE, &body)
    }

    /// Certificate and ServerKeyExchange as `messages`, in records of `size`.
    fn handshake(messages: &[u8], size: usize) -> Vec<u8> {
        let mut out: Vec<u8> = messages
            .chunks(size)
            .flat_map(|c| record(HANDSHAKE, c))
            .collect();
        out.extend(record(CHANGE_CIPHER_SPEC, &[1]));
        out.extend(record(HANDSHAKE, &[0xee; 40]));
        out
    }

    async fn read(stream: &[u8], chunk: usize) -> Option<Result<ServerKey>> {
        let (mut tap, received, _gate) = Tap::new(Cursor::new(stream.to_vec()));
        let mut buf = vec![0; chunk];
        while tap.read(&mut buf).await.unwrap() > 0 {}
        drop(tap);
        received.await.ok()
    }

    #[tokio::test]
    async fn key_is_found_in_any_chunks_and_records() {
        let messages = [
            message(11, &[1; 300]),
            key_exchange(&key()),
            message(14, &[]),
        ]
        .concat();
        for size in [1, 7, 100, 4000] {
            let stream = handshake(&messages, size);
            for chunk in [1, 3, 64, 8192] {
                assert_eq!(read(&stream, chunk).await.unwrap().unwrap(), key());
            }
            // Not before the server's Finished message is complete.
            assert!(read(&stream[..stream.len() - 1], 64).await.is_none());
        }
    }

    #[tokio::test]
    async fn other_handshakes_are_refused() {
        let mut compressed = key();
        compressed[0] = 2;
        let two = [key_exchange(&key()), key_exchange(&key())].concat();
        for (messages, why) in [
            (message(14, &[]), "no ServerKeyExchange"),
            (key_exchange(&compressed), "not an uncompressed"),
            (message(12, &[3, 0, 0x1d, 32, 1]), "not an uncompressed"),
            (two, "two ServerKeyExchange"),
            (vec![12, 0, 9, 9, 1], "cut handshake"),
        ] {
            let e = read(&handshake(&messages, 4000), 64).await.unwrap();
            assert!(e.unwrap_err().to_string().contains(why), "{why}");
        }
    }

    #[tokio::test]
    async fn gate_holds_application_data_back() {
        let (mut tap, _key, gate) = Tap::new(Cursor::new(Vec::new()));
        let hello = record(HANDSHAKE, b"hello");
        let data = record(APPLICATION_DATA, b"GET /");
        tap.write_all(&hello).await.unwrap();
        // Also behind another record in one write.
        let both = [record(CHANGE_CIPHER_SPEC, &[1]), data.clone()].concat();
        for write in [&data, &both] {
            assert!(tap.write_all(write).await.is_err());
        }
        assert_eq!(tap.io.get_ref(), &hello);
        gate.open();
        tap.write_all(&data).await.unwrap();
        assert_eq!(tap.io.get_ref(), &[hello, data].concat());
    }
}
