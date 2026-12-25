//! The transcript of one client connection, and the memory it may take.

use crate::transcript::TranscriptEntry;
use anyhow::{Context, Result};
use http_body_util::BodyExt;
use hyper::body::{Bytes, Incoming};
use hyper::StatusCode;
use std::fmt;
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Memory for transcripts, with a permit for every byte.
#[derive(Clone)]
pub(super) struct Memory {
    free: Arc<Semaphore>,
    /// What one session may use.
    session_bytes: usize,
}

/// Permits for the bytes of a message that is not recorded yet; dropping them
/// frees the memory.
type Reserved = OwnedSemaphorePermit;

struct Held {
    bytes: Vec<u8>,
    #[expect(dead_code, reason = "frees the memory when dropped")]
    reserved: Reserved,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// A message does not fit in the memory.
#[derive(Debug, PartialEq)]
pub(super) enum TooLarge {
    Session(usize),
    Server,
}

impl TooLarge {
    pub(super) fn status(&self) -> StatusCode {
        match self {
            Self::Session(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Server => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

impl std::error::Error for TooLarge {}

impl fmt::Display for TooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session(max) => write!(
                f,
                "a connection may take {max} bytes of memory in all, for the attestation"
            ),
            Self::Server => write!(
                f,
                "the transcripts of all connections use the memory of the proxy; try again later"
            ),
        }
    }
}

impl Memory {
    pub(super) fn new(total_bytes: usize, session_bytes: usize) -> Self {
        Self {
            free: Arc::new(Semaphore::new(total_bytes)),
            session_bytes,
        }
    }

    /// `bytes` that count as used until they are dropped.
    pub(super) fn hold(&self, bytes: Vec<u8>) -> Result<Bytes, TooLarge> {
        let reserved = self.reserve(bytes.len())?;
        Ok(Bytes::from_owner(Held { bytes, reserved }))
    }

    fn reserve(&self, bytes: usize) -> Result<Reserved, TooLarge> {
        u32::try_from(bytes)
            .ok()
            .and_then(|n| self.free.clone().try_acquire_many_owned(n).ok())
            .ok_or(TooLarge::Server)
    }
}

/// What was sent and received on one client connection.
pub(super) struct Session {
    pub(super) transcript: Vec<TranscriptEntry>,
    /// The host of the last recorded request.
    pub(super) target_host: String,
    memory: Memory,
    /// For the bytes in `transcript`.
    used: Reserved,
}

impl Session {
    pub(super) fn new(memory: Memory) -> Self {
        Self {
            transcript: Vec::new(),
            target_host: String::new(),
            used: memory.reserve(0).expect("nothing always fits"),
            memory,
        }
    }

    /// Extend `reserved` by `bytes`.
    fn reserve(&self, reserved: &mut Reserved, bytes: usize) -> Result<(), TooLarge> {
        let max = self.memory.session_bytes;
        if self.used.num_permits() + reserved.num_permits() + bytes > max {
            return Err(TooLarge::Session(max));
        }
        reserved.merge(self.memory.reserve(bytes)?);
        Ok(())
    }

    /// Read `body`, as long as it fits; the error is then [`TooLarge`].
    pub(super) async fn read(&self, body: &mut Incoming) -> Result<(Vec<u8>, Reserved)> {
        let mut reserved = self.memory.reserve(0)?;
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.context("Failed to read body")?.into_data() {
                self.reserve(&mut reserved, data.len())?;
                bytes.extend_from_slice(&data);
            }
        }
        Ok((bytes, reserved))
    }

    /// Add `entry`, for whose body there is `reserved`.
    pub(super) fn record(
        &mut self,
        entry: TranscriptEntry,
        mut reserved: Reserved,
    ) -> Result<(), TooLarge> {
        let missing = entry.size().saturating_sub(reserved.num_permits());
        self.reserve(&mut reserved, missing)?;
        self.used.merge(reserved);
        self.transcript.push(entry);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An entry that takes `bytes`.
    fn entry(bytes: usize) -> TranscriptEntry {
        let empty = size_of::<TranscriptEntry>();
        TranscriptEntry::response(200, vec![], "x".repeat(bytes - empty))
    }

    #[test]
    fn tiny_headers_count_for_the_memory_they_take() {
        let headers = vec![("a".to_owned(), String::new()); 100];
        let memory = Memory::new(100_000, 5_000);
        let mut session = Session::new(memory.clone());
        let entry = TranscriptEntry::response(200, headers, String::new());
        let result = session.record(entry, memory.reserve(0).unwrap());
        assert_eq!(result, Err(TooLarge::Session(5_000)));
    }

    #[test]
    fn sessions_share_the_memory_and_return_it() {
        let memory = Memory::new(1500, 1000);
        let nothing = || memory.reserve(0).unwrap();
        let mut a = Session::new(memory.clone());
        let mut b = Session::new(memory.clone());

        a.record(entry(600), nothing()).unwrap();
        assert_eq!(
            a.record(entry(401), nothing()),
            Err(TooLarge::Session(1000))
        );
        a.record(entry(400), nothing()).unwrap();
        assert_eq!(b.record(entry(501), nothing()), Err(TooLarge::Server));
        assert_eq!(b.transcript.len(), 0);
        b.record(entry(500), nothing()).unwrap();

        drop(a);
        b.record(entry(500), nothing()).unwrap();
        drop(b);
        assert_eq!(memory.free.available_permits(), 1500);
    }
}
