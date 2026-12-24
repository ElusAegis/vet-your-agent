//! The multiplexed prover <-> notary connection under one MPC session.
//!
//! A protocol step of `tlsn` does not always notice that the connection has
//! ended: a stream opened after that never becomes readable, so the step
//! waits forever. [`PeerConnection`] runs each step against the session
//! driver, so a lost connection ends the step.

use super::NotaryIo;
use anyhow::{bail, ensure, Context, Result};
use futures::AsyncReadExt;
use std::future::Future;
use std::time::Duration;
use tlsn::SessionConfig;
use tokio::task::{JoinError, JoinHandle};

/// Largest valid stream limit: tlsn's receive window (1 GiB) divided by the
/// initial window of one stream (256 KiB).
pub const MAX_STREAMS_LIMIT: usize = 4096;

/// The most bytes that a peer may send after the session: a request for an
/// attestation, or the attestation. Both grow with the transcript and stay far
/// below this.
const MAX_MESSAGE: u64 = 16 << 20;

/// How long a failed step waits for the driver, to report a lost connection.
const DRIVER_GRACE: Duration = Duration::from_millis(50);

/// The session configuration for at most `max_streams` live streams.
pub fn session_config(max_streams: usize) -> Result<SessionConfig> {
    SessionConfig::builder()
        .max_num_streams(max_streams)
        .build()
        .with_context(|| format!("invalid stream limit {max_streams}"))
}

/// Reads what the peer still sends into `message`, up to the end of the
/// stream. A longer message than [`MAX_MESSAGE`] is an error.
pub async fn read_message<S: NotaryIo>(io: &mut S, message: &mut Vec<u8>) -> Result<()> {
    let room = MAX_MESSAGE.saturating_sub(message.len() as u64);
    io.take(room + 1).read_to_end(message).await?;
    ensure!(
        message.len() as u64 <= MAX_MESSAGE,
        "a message of more than {MAX_MESSAGE} bytes"
    );
    Ok(())
}

/// One side's session driver. Dropping it closes the connection.
pub struct PeerConnection<S> {
    peer: &'static str,
    driver: Driver<S>,
    /// The raw stream, once the session has closed.
    io: Option<S>,
    /// Bytes read from `io` before [`PeerConnection::into_io`].
    received: Vec<u8>,
}

struct Driver<S>(JoinHandle<tlsn::Result<S>>);

impl<S> Drop for Driver<S> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl<S: NotaryIo> PeerConnection<S> {
    /// `driver` is the spawned session driver; `peer` names the other side in
    /// errors.
    pub fn new(peer: &'static str, driver: JoinHandle<tlsn::Result<S>>) -> Self {
        Self {
            peer,
            driver: Driver(driver),
            io: None,
            received: Vec::new(),
        }
    }

    /// Runs one protocol step. Fails as soon as the connection is lost.
    pub async fn run<T>(&mut self, step: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::pin!(step);
        if self.io.is_none() {
            tokio::select! {
                biased;
                ended = &mut self.driver.0 => self.io = Some(self.raw_stream(ended)?),
                out = &mut step => return self.explain(out).await,
            }
        }
        // A peer that has finished closes the session while this side still
        // works on received data. It keeps the raw stream open or sends its
        // next message there; a lost peer does neither.
        let io = self.io.as_mut().expect("set above");
        tokio::select! {
            biased;
            out = &mut step => return out,
            read = read_message(io, &mut self.received) => {
                read.with_context(|| format!("lost the connection to the {}", self.peer))?;
            }
        }
        if self.received.is_empty() {
            bail!(
                "lost the connection to the {}: it closed before the session finished",
                self.peer
            );
        }
        step.await
    }

    /// Returns the raw stream and the bytes already read from it. The caller
    /// must close the session first, or this waits for the peer to do so.
    pub async fn into_io(mut self) -> Result<(S, Vec<u8>)> {
        let io = match self.io.take() {
            Some(io) => io,
            None => {
                let ended = (&mut self.driver.0).await;
                self.raw_stream(ended)?
            }
        };
        Ok((io, self.received))
    }

    fn raw_stream(&self, ended: Result<tlsn::Result<S>, JoinError>) -> Result<S> {
        ended
            .context("session driver panicked")?
            .with_context(|| format!("lost the connection to the {}", self.peer))
    }

    /// Adds how the connection ended, if it did, to the error of a failed step.
    async fn explain<T>(&mut self, out: Result<T>) -> Result<T> {
        let Err(step) = out else { return out };
        Err(
            match tokio::time::timeout(DRIVER_GRACE, &mut self.driver.0).await {
                Ok(Ok(Err(driver))) => step.context(format!(
                    "lost the connection to the {} ({driver})",
                    self.peer
                )),
                Ok(Ok(Ok(_))) => step.context(format!("the {} closed the connection", self.peer)),
                _ => step,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_util::compat::TokioAsyncReadCompatExt;

    #[tokio::test]
    async fn a_message_has_a_largest_size() {
        for (extra, fits) in [(0, true), (1, false)] {
            let (mut peer, io) = tokio::io::duplex(1 << 16);
            let sent = vec![7; MAX_MESSAGE as usize + extra];
            let peer = tokio::spawn(async move {
                let _ = tokio::io::AsyncWriteExt::write_all(&mut peer, &sent).await;
            });
            let mut message = Vec::new();
            let read = read_message(&mut io.compat(), &mut message).await;
            assert_eq!(read.is_ok(), fits, "{read:?}");
            peer.await.unwrap();
        }
    }
}
