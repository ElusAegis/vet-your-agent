//! GUARD session label v1.4: the notary's optional client random replay
//! cache (`notary --replay-cache <file>`).
//!
//! In v1.4 the prover fixes the TLS client random itself (from a drand round
//! and the witnesses' acks, guard `docs/session-witness-v4.md`); the notary
//! runs the plain TLSNotary protocol and needs no GUARD logic. The one
//! optional policy is this one: never take part in two MPC-TLS sessions with
//! the same client random. It runs inside MPC-TLS (vendored tlsn patch,
//! `ClientRandomCheck`) as soon as the prover sends its client random, before
//! the ClientHello reaches the server, so a refused session has sent nothing
//! to the server and learned nothing from it. Every accepted client random
//! is appended to the file and fsync'ed BEFORE the session goes on, so a
//! crash or restart cannot forget it (the file is reloaded on start; one
//! process per file, `flock`).
//!
//! The cache narrows the trust in the notary to "never notarise the same
//! client random twice"; it cannot be used to choose which acks a session
//! uses (the notary never sees the acks, only their hash inside the random).
//!
//! Growth: 65 bytes per session, all kept in memory and on disk (about 6.5 MB
//! per 100,000 sessions). An entry older than the attesters'
//! `--max-session-age` plus a margin (an hour, say) can no longer yield an
//! accepted outcome, so the file may be pruned OFFLINE (notary stopped) by
//! dropping its oldest lines; online pruning is not implemented (it would
//! need timestamps per line and a rewrite under the lock).

use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Text of a refusal (the prover sees it as an MPC-TLS handshake error).
pub const REPLAYED: &str = "client random already used (notary replay cache)";

struct Inner {
    file: File,
    seen: HashSet<[u8; 32]>,
    poisoned: bool,
}

/// The persisted set of client randoms this notary has taken part in.
pub struct ReplayCache {
    path: PathBuf,
    inner: Mutex<Inner>,
}

impl ReplayCache {
    /// Open (or create) the cache file, lock it and load it. Lines are
    /// lowercase hex client randoms; a torn last line is dropped.
    pub fn open(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening replay cache {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => bail!(
                "replay cache {} is locked by another process (one notary per cache)",
                path.display()
            ),
            Err(TryLockError::Error(e)) => {
                return Err(e).with_context(|| format!("locking {}", path.display()))
            }
        }
        let mut seen = HashSet::new();
        let mut keep = 0u64;
        let mut reader = BufReader::new(&file);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 || !line.ends_with('\n') {
                break;
            }
            keep += n as u64;
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let b = hex::decode(t.trim_start_matches("0x"))
                .with_context(|| format!("{}: malformed line {t:?}", path.display()))?;
            let cr: [u8; 32] = b
                .try_into()
                .map_err(|_| anyhow::anyhow!("{}: not 32 bytes: {t:?}", path.display()))?;
            seen.insert(cr);
        }
        drop(reader);
        if file.metadata()?.len() > keep {
            file.set_len(keep)?;
            file.sync_data()?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            inner: Mutex::new(Inner {
                file,
                seen,
                poisoned: false,
            }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .seen
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// [`Self::check_and_insert`] from async code (the MPC-TLS follower's
    /// synchronous callback): on a multi-threaded tokio runtime the blocking
    /// lock + fsync runs under `block_in_place`, so the worker's other tasks
    /// (other sessions' MPC traffic) move to another thread meanwhile.
    pub fn check_in_async(&self, cr: &[u8; 32]) -> std::result::Result<(), String> {
        use tokio::runtime::{Handle, RuntimeFlavor};
        match Handle::try_current() {
            Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| self.check_and_insert(cr))
            }
            _ => self.check_and_insert(cr),
        }
    }

    /// Refuse a client random seen before; otherwise record it (fsync'ed)
    /// and accept. Check and insert are one step under the lock, so two
    /// concurrent sessions with one client random cannot both pass.
    pub fn check_and_insert(&self, cr: &[u8; 32]) -> std::result::Result<(), String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if g.poisoned {
            return Err("replay cache disabled after a write failure; restart the notary".into());
        }
        if g.seen.contains(cr) {
            return Err(format!("{REPLAYED}: 0x{}", hex::encode(cr)));
        }
        let line = format!("{}\n", hex::encode(cr));
        if let Err(e) = g
            .file
            .write_all(line.as_bytes())
            .and_then(|_| g.file.sync_data())
        {
            g.poisoned = true;
            return Err(format!("replay cache write failed: {e}"));
        }
        g.seen.insert(*cr);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_a_repeat_and_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("replay-cache-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("cache.txt");
        let _ = std::fs::remove_file(&path);
        {
            let c = ReplayCache::open(&path).unwrap();
            assert!(c.check_and_insert(&[1; 32]).is_ok());
            assert!(c.check_and_insert(&[2; 32]).is_ok());
            let e = c.check_and_insert(&[1; 32]).unwrap_err();
            assert!(e.contains(REPLAYED), "{e}");
            // A second process on the same file is refused.
            assert!(ReplayCache::open(&path).is_err());
        }
        // Torn last line: dropped on reload.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"abcd")
            .unwrap();
        let c = ReplayCache::open(&path).unwrap();
        assert_eq!(c.len(), 2);
        assert!(c.check_and_insert(&[2; 32]).is_err());
        assert!(c.check_and_insert(&[3; 32]).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
