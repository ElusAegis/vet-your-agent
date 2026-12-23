//! Reads both randoms and the server's ephemeral key off the TLS 1.2
//! handshake, on the TCP stream between the prover and the server.
//!
//! The prover API gives them only once the connection is over. The hello and
//! ServerKeyExchange messages are plaintext, so [`Tap`] parses them as they
//! pass. Nothing here is authenticated: `notarise_session` compares the
//! values with those in the attested certificate binding.

use super::commit::{Handshake, ServerKey};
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
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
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

/// One side's handshake messages.
#[derive(Default)]
struct Messages {
    plaintext: Vec<u8>,
    encrypted: bool,
}

impl Messages {
    /// True once the side's Finished message (the first handshake record
    /// after ChangeCipherSpec) is complete.
    fn feed(&mut self, typ: u8, part: &[u8], end: bool) -> Result<bool> {
        match typ {
            CHANGE_CIPHER_SPEC => self.encrypted = true,
            HANDSHAKE if self.encrypted && end => return Ok(true),
            HANDSHAKE if !self.encrypted => {
                ensure!(
                    self.plaintext.len() + part.len() <= MAX_HANDSHAKE,
                    "the TLS handshake is too long"
                );
                self.plaintext.extend_from_slice(part);
            }
            _ => {}
        }
        Ok(false)
    }

    /// The body of the one message of type `wanted`.
    fn one(&self, wanted: u8, name: &str) -> Result<&[u8]> {
        let mut messages = &self.plaintext[..];
        let mut found = None;
        while let [typ, a, b, c, rest @ ..] = messages {
            let len = u32::from_be_bytes([0, *a, *b, *c]) as usize;
            let body = rest.get(..len).context("a cut handshake message")?;
            messages = &rest[len..];
            if *typ == wanted && found.replace(body).is_some() {
                bail!("two {name} messages");
            }
        }
        found.with_context(|| format!("no {name} in the handshake"))
    }

    /// The random of a hello message, which follows its version.
    fn random(&self, hello: u8, name: &str) -> Result<[u8; 32]> {
        self.one(hello, name)?
            .get(2..34)
            .and_then(|r| r.try_into().ok())
            .with_context(|| format!("a cut {name}"))
    }

    fn server_key(&self) -> Result<ServerKey> {
        self.one(SERVER_KEY_EXCHANGE, "ServerKeyExchange")?
            .strip_prefix(&P256_PARAMS)
            .and_then(|b| b.first_chunk::<65>())
            .filter(|p| p[0] == 4)
            .copied()
            .context("the server's ephemeral key is not an uncompressed secp256r1 point")
    }
}

/// The stream to the server. No application data passes until the gate opens.
pub struct Tap<S> {
    io: S,
    inbound: Records,
    outbound: Records,
    client: Messages,
    server: Messages,
    done: Option<oneshot::Sender<Result<Handshake>>>,
    open: Arc<AtomicBool>,
    finished: Option<Instant>,
    sent: bool,
}

/// Opens the gate of a [`Tap`].
pub struct Gate(Arc<AtomicBool>);

impl Gate {
    pub fn open(&self) {
        self.0.store(true, Ordering::Release);
    }
}

impl<S> Tap<S> {
    /// The receiver gets the values once the handshake is complete, or is
    /// dropped with the stream.
    pub fn new(io: S) -> (Self, oneshot::Receiver<Result<Handshake>>, Gate) {
        let (done, received) = oneshot::channel();
        let open = Arc::new(AtomicBool::new(false));
        let tap = Self {
            io,
            inbound: Records::default(),
            outbound: Records::default(),
            client: Messages::default(),
            server: Messages::default(),
            done: Some(done),
            open: open.clone(),
            finished: None,
            sent: false,
        };
        (tap, received, Gate(open))
    }

    /// Reads the server's side as it arrives.
    fn inspect(&mut self, data: &[u8]) {
        if self.done.is_none() {
            return;
        }
        let mut finished = false;
        let server = &mut self.server;
        let fed = self.inbound.feed(data, |typ, part, end| {
            if !finished {
                finished = server.feed(typ, part, end)?;
            }
            Ok(())
        });
        let result = match fed {
            Ok(()) if !finished => return,
            Ok(()) => self.values(),
            Err(e) => Err(e),
        };
        self.finished = result.is_ok().then(Instant::now);
        if let Some(sender) = self.done.take() {
            let _ = sender.send(result);
        }
    }

    fn values(&self) -> Result<Handshake> {
        Ok(Handshake {
            client_random: self.client.random(CLIENT_HELLO, "ClientHello")?,
            server_random: self.server.random(SERVER_HELLO, "ServerHello")?,
            server_key: self.server.server_key()?,
        })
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
        if !self.open.load(Ordering::Acquire) {
            let mut data = false;
            let _ = self.outbound.clone().feed(buf, |typ, _, _| {
                data |= typ == APPLICATION_DATA;
                Ok(())
            });
            if data {
                return Poll::Ready(Err(io::Error::other(
                    "application data before the session commitment",
                )));
            }
        }
        let n = ready!(Pin::new(&mut self.io).poll_write(cx, buf))?;
        let this = &mut *self;
        let (client, mut data) = (&mut this.client, false);
        this.outbound
            .feed(&buf[..n], |typ, part, end| {
                data |= typ == APPLICATION_DATA;
                client.feed(typ, part, end).map(drop)
            })
            .map_err(io::Error::other)?;
        if data {
            self.sent = true;
            if let Some(finished) = self.finished {
                info!(
                    "first application byte {} ms after the TLS handshake",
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

    fn hello(typ: u8, random: u8) -> Vec<u8> {
        message(typ, &[&[3, 3][..], &[random; 32], b"the rest"].concat())
    }

    fn key_exchange(key: &ServerKey) -> Vec<u8> {
        let body = [&P256_PARAMS[..], key, b"signature"].concat();
        message(SERVER_KEY_EXCHANGE, &body)
    }

    /// The server's `messages` in records of `size`, then its Finished.
    fn handshake(messages: &[u8], size: usize) -> Vec<u8> {
        let mut out: Vec<u8> = messages
            .chunks(size)
            .flat_map(|c| record(HANDSHAKE, c))
            .collect();
        out.extend(record(CHANGE_CIPHER_SPEC, &[1]));
        out.extend(record(HANDSHAKE, &[0xee; 40]));
        out
    }

    /// What the tap finds after a ClientHello (in two writes).
    async fn read(stream: &[u8], chunk: usize) -> Option<Result<Handshake>> {
        let (mut tap, received, _gate) = Tap::new(Cursor::new(Vec::new()));
        let client = record(HANDSHAKE, &hello(CLIENT_HELLO, 0xc1));
        tap.write_all(&client[..20]).await.unwrap();
        tap.write_all(&client[20..]).await.unwrap();
        tap.io = Cursor::new(stream.to_vec());
        let mut buf = vec![0; chunk];
        while tap.read(&mut buf).await.unwrap() > 0 {}
        drop(tap);
        received.await.ok()
    }

    #[tokio::test]
    async fn values_are_found_in_any_chunks_and_records() {
        let messages = [
            hello(SERVER_HELLO, 0x5e),
            message(11, &[1; 300]),
            key_exchange(&key()),
            message(14, &[]),
        ]
        .concat();
        for size in [1, 7, 100, 4000] {
            let stream = handshake(&messages, size);
            for chunk in [1, 3, 64, 8192] {
                let found = read(&stream, chunk).await.unwrap().unwrap();
                assert_eq!(found.client_random, [0xc1; 32]);
                assert_eq!(found.server_random, [0x5e; 32]);
                assert_eq!(found.server_key, key());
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
        let two_hellos = hello(SERVER_HELLO, 1).repeat(2);
        for (messages, why) in [
            (message(14, &[]), "no ServerKeyExchange"),
            (key_exchange(&compressed), "not an uncompressed"),
            (message(12, &[3, 0, 0x1d, 32, 1]), "not an uncompressed"),
            (two, "two ServerKeyExchange"),
            (vec![12, 0, 9, 9, 1], "cut handshake"),
            (two_hellos, "two ServerHello"),
        ] {
            let messages = [hello(SERVER_HELLO, 0x5e), messages].concat();
            let e = read(&handshake(&messages, 4000), 64).await.unwrap();
            assert!(e.unwrap_err().to_string().contains(why), "{why}");
        }
        let no_hello = handshake(&key_exchange(&key()), 4000);
        let e = read(&no_hello, 64).await.unwrap().unwrap_err();
        assert!(e.to_string().contains("no ServerHello"));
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
