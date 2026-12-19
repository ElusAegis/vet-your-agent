//! The notary's session log: SAFETY-CRITICAL STATE.
//!
//! One JSON line per admitted session start, fsync'ed before the prover hears
//! "ok". It is the only thing that stops the notary from admitting a second
//! session for a slot: losing, rolling back, or sharing it between two notary
//! processes with the same key lets a host cherry-pick sessions (and makes the
//! notary equivocate, which is provable against it). Hence:
//! - one process per log: [`SessionLog::open`] takes an exclusive `flock` and
//!   fails fast if another process holds it;
//! - a failed append is truncated back to the pre-append length; after an
//!   fsync failure the log refuses every admission until the notary restarts
//!   (the page cache state is unknown);
//! - on reload, only newline-terminated lines count (an unterminated tail was
//!   never fsync'ed and acknowledged, so it is dropped);
//! - refusals are not logged (no I/O for unauthenticated input).
//!
//! Back it up like a key; never restore an older copy.

use super::{hex0x, parse_address, parse_signature, SessionLabel, SessionSigner, SessionStart};
use super::{StartedSession, ALREADY_STARTED};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum LogLine {
    #[serde(rename = "start", rename_all = "camelCase")]
    Start {
        chain_id: u64,
        account: String,
        slot: u64,
        host: String,
        started_at: u64,
        peer: String,
        signature: String,
    },
}

/// Why an admission was not granted.
#[derive(Debug)]
pub enum AdmitError {
    /// The label was already started.
    AlreadyStarted { started_at: u64 },
    /// Logging or signing failed; nothing was admitted.
    Internal(anyhow::Error),
}

impl AdmitError {
    /// Text sent to the prover.
    pub fn reply_text(&self) -> String {
        match self {
            AdmitError::AlreadyStarted { .. } => ALREADY_STARTED.into(),
            AdmitError::Internal(_) => "notary session log unavailable".into(),
        }
    }
}

/// Where the log's bytes go (a file; a fault-injecting store in tests).
pub trait LogStore: Send {
    /// Append `bytes` at the end.
    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()>;
    /// Make everything appended so far durable.
    fn sync(&mut self) -> std::io::Result<()>;
    /// Cut the log back to `len` bytes (and make that durable).
    fn truncate(&mut self, len: u64) -> std::io::Result<()>;
}

/// The log file, opened for append and exclusively locked.
pub struct FileStore(File);

impl LogStore for FileStore {
    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.0.write_all(bytes)
    }

    fn sync(&mut self) -> std::io::Result<()> {
        self.0.sync_data()
    }

    fn truncate(&mut self, len: u64) -> std::io::Result<()> {
        self.0.set_len(len)?;
        self.0.seek(SeekFrom::End(0))?;
        self.0.sync_data()
    }
}

struct Record {
    started: StartedSession,
    signature: [u8; 65],
}

struct LogInner {
    store: Box<dyn LogStore>,
    /// Durable length of the log (end of the last fsync'ed line).
    len: u64,
    /// Set after an fsync failure: refuse everything until restart.
    poisoned: bool,
    records: Vec<Record>,
    by_label: HashMap<(u64, [u8; 20], u64), usize>,
    by_account: HashMap<(u64, [u8; 20]), Vec<usize>>,
}

impl LogInner {
    fn insert(&mut self, rec: Record) {
        let l = rec.started.label;
        let i = self.records.len();
        self.by_label.insert(l.key(), i);
        self.by_account
            .entry((l.chain_id, l.account))
            .or_default()
            .push(i);
        self.records.push(rec);
    }

    /// Append one line: all or nothing.
    fn append(&mut self, line: &[u8]) -> Result<()> {
        if self.poisoned {
            bail!("session log disabled after an fsync failure; restart the notary");
        }
        let before = self.len;
        if let Err(e) = self.store.append(line) {
            if let Err(t) = self.store.truncate(before) {
                self.poisoned = true;
                tracing::error!("session log: truncating a failed append failed: {t}");
            }
            return Err(e).context("appending to session log");
        }
        if let Err(e) = self.store.sync() {
            // fsync failed: what is on disk is unknown. Cut the line and stop
            // admitting until an operator restarts (and reloads) the notary.
            self.poisoned = true;
            if let Err(t) = self.store.truncate(before) {
                tracing::error!("session log: truncating after a failed fsync failed: {t}");
            }
            return Err(e).context("fsync session log (admissions stopped until restart)");
        }
        self.len = before + line.len() as u64;
        Ok(())
    }
}

/// Append-only JSON-lines log of admitted session starts, indexed in memory.
pub struct SessionLog {
    path: PathBuf,
    /// The notary's Ethereum address (the signer of every record).
    notary: [u8; 20],
    inner: Mutex<LogInner>,
}

impl SessionLog {
    /// Open (or create) the log, lock it exclusively (failing fast if another
    /// process holds it), and reload the admitted labels.
    pub fn open(path: &Path, notary: [u8; 20]) -> Result<Self> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening session log {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => bail!(
                "session log {} is locked by another process (one notary per log)",
                path.display()
            ),
            Err(TryLockError::Error(e)) => {
                return Err(e).with_context(|| format!("locking {}", path.display()))
            }
        }
        let mut text = String::new();
        file.read_to_string(&mut text)
            .with_context(|| format!("reading session log {}", path.display()))?;
        let keep = text.rfind('\n').map_or(0, |i| i + 1);
        if keep < text.len() {
            // Unterminated tail: never fsync'ed and acknowledged. Drop it (even
            // if it parses) so that the next append starts a new line.
            tracing::warn!(
                "session log {}: dropping {} byte(s) of an unterminated last line",
                path.display(),
                text.len() - keep
            );
            file.set_len(keep as u64)?;
            file.sync_data()?;
        }
        file.seek(SeekFrom::End(0))?;
        Self::from_parts(path, notary, Box::new(FileStore(file)), &text[..keep])
    }

    /// Build a log over `store` whose current (terminated) content is `text`.
    pub fn from_parts(
        path: &Path,
        notary: [u8; 20],
        store: Box<dyn LogStore>,
        text: &str,
    ) -> Result<Self> {
        let mut inner = LogInner {
            store,
            len: text.len() as u64,
            poisoned: false,
            records: Vec::new(),
            by_label: HashMap::new(),
            by_account: HashMap::new(),
        };
        for (i, line) in text.split_terminator('\n').enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let at = || format!("{}:{}", path.display(), i + 1);
            let LogLine::Start {
                chain_id,
                account,
                slot,
                host,
                started_at,
                signature,
                ..
            } = serde_json::from_str(line)
                .with_context(|| format!("{}: malformed session log line", at()))?;
            let label = SessionLabel {
                chain_id,
                account: parse_address(&account).with_context(at)?,
                slot,
            };
            if inner.by_label.contains_key(&label.key()) {
                bail!("{}: second start for {label}", at());
            }
            inner.insert(Record {
                started: StartedSession {
                    label,
                    host: parse_address(&host).with_context(at)?,
                    started_at,
                },
                signature: parse_signature(&signature).with_context(at)?,
            });
        }
        Ok(Self {
            path: path.to_path_buf(),
            notary,
            inner: Mutex::new(inner),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LogInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn len(&self) -> usize {
        self.lock().records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// When `label` was started, if it was.
    pub fn started_at(&self, label: &SessionLabel) -> Option<u64> {
        let g = self.lock();
        g.by_label
            .get(&label.key())
            .map(|&i| g.records[i].started.started_at)
    }

    fn to_start(&self, r: &Record) -> SessionStart {
        SessionStart {
            started: r.started,
            signature: hex0x(&r.signature),
            notary: hex0x(&self.notary),
        }
    }

    /// The signed start of `label` (feed).
    pub fn get(&self, label: &SessionLabel) -> Option<SessionStart> {
        let g = self.lock();
        g.by_label
            .get(&label.key())
            .map(|&i| self.to_start(&g.records[i]))
    }

    /// Every signed start of `(chainId, account)`, oldest first (feed).
    pub fn starts_for(&self, chain_id: u64, account: &[u8; 20]) -> Vec<SessionStart> {
        let g = self.lock();
        g.by_account
            .get(&(chain_id, *account))
            .map(|ix| ix.iter().map(|&i| self.to_start(&g.records[i])).collect())
            .unwrap_or_default()
    }

    /// Atomically check-and-insert `label` for `host` at `now`: sign, append,
    /// fsync, then return the start. Blocking (fsync); call off the async
    /// runtime. A refusal writes nothing.
    pub fn admit(
        &self,
        label: &SessionLabel,
        host: &[u8; 20],
        peer: &str,
        signer: &SessionSigner,
        now: u64,
    ) -> std::result::Result<SessionStart, AdmitError> {
        let mut g = self.lock();
        if let Some(&i) = g.by_label.get(&label.key()) {
            return Err(AdmitError::AlreadyStarted {
                started_at: g.records[i].started.started_at,
            });
        }
        let started = StartedSession {
            label: *label,
            host: *host,
            started_at: now,
        };
        let signature = signer.sign_start(&started).map_err(AdmitError::Internal)?;
        let line = LogLine::Start {
            chain_id: label.chain_id,
            account: hex0x(&label.account),
            slot: label.slot,
            host: hex0x(host),
            started_at: now,
            peer: peer.into(),
            signature: hex0x(&signature),
        };
        let mut b = serde_json::to_vec(&line).map_err(|e| AdmitError::Internal(e.into()))?;
        b.push(b'\n');
        g.append(&b).map_err(AdmitError::Internal)?;
        let rec = Record { started, signature };
        let start = self.to_start(&rec);
        g.insert(rec);
        Ok(start)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{vector_label, NOTARY_KEY};
    use super::*;
    use std::sync::{Arc, Barrier};

    pub(crate) fn tmp_log(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "guard-session-{name}-{}-{}.jsonl",
            std::process::id(),
            super::super::unix_now()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn signer() -> SessionSigner {
        SessionSigner::new(&NOTARY_KEY).unwrap()
    }

    const HOST: [u8; 20] = [0x11; 20];

    #[test]
    fn concurrent_admissions_admit_exactly_one() {
        let path = tmp_log("concurrency");
        let s = Arc::new(signer());
        let log = Arc::new(SessionLog::open(&path, s.address).unwrap());
        let n = 50;
        let barrier = Arc::new(Barrier::new(n));
        let handles: Vec<_> = (0..n)
            .map(|i| {
                let (log, s, barrier) = (log.clone(), s.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    log.admit(&vector_label(), &HOST, &format!("p{i}"), &s, 100)
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let ok = results.iter().filter(|r| r.is_ok()).count();
        let refused = results
            .iter()
            .filter(|r| matches!(r, Err(AdmitError::AlreadyStarted { .. })))
            .count();
        assert_eq!((ok, refused), (1, n - 1));
        // Refusals write nothing.
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains(r#""kind":"start""#));
        drop(log);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn second_open_fails_fast_while_locked() {
        let path = tmp_log("flock");
        let log = SessionLog::open(&path, [0; 20]).unwrap();
        let err = SessionLog::open(&path, [0; 20]).err().unwrap();
        assert!(
            format!("{err:#}").contains("locked by another process"),
            "{err:#}"
        );
        drop(log);
        SessionLog::open(&path, [0; 20]).expect("lock released on drop");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn restart_reloads_and_drops_unterminated_tails() {
        let path = tmp_log("restart");
        let s = signer();
        let other = SessionLabel {
            slot: 8,
            ..vector_label()
        };
        let first_line;
        {
            let log = SessionLog::open(&path, s.address).unwrap();
            let st = log.admit(&vector_label(), &HOST, "p1", &s, 100).unwrap();
            assert_eq!(st.started.started_at, 100);
            first_line = std::fs::read_to_string(&path).unwrap();
        }
        // A crash mid-append, garbage tail.
        let append = |b: &[u8]| {
            OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(b)
                .unwrap()
        };
        append(br#"{"kind":"start","chainId":31337,"acc"#);
        let log = SessionLog::open(&path, s.address).unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log.started_at(&vector_label()), Some(100));
        assert!(matches!(
            log.admit(&vector_label(), &HOST, "p2", &s, 101),
            Err(AdmitError::AlreadyStarted { started_at: 100 })
        ));
        drop(log);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first_line);

        // A complete, valid JSON line without its newline: it was never
        // acknowledged, so it is neither loaded nor kept.
        let valid = first_line.trim_end().replace(r#""slot":7"#, r#""slot":8"#);
        append(valid.as_bytes());
        let log = SessionLog::open(&path, s.address).unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log.started_at(&other), None);
        assert!(log.admit(&other, &HOST, "p3", &s, 102).is_ok());
        drop(log);
        let log = SessionLog::open(&path, s.address).unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log.started_at(&other), Some(102));
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
        drop(log);
        std::fs::remove_file(&path).ok();
    }

    /// In-memory store that fails on demand.
    #[derive(Clone, Default)]
    struct FaultyStore {
        bytes: Arc<Mutex<Vec<u8>>>,
        /// Write this many bytes of the next append, then fail.
        fail_append_after: Arc<Mutex<Option<usize>>>,
        fail_sync: Arc<Mutex<bool>>,
    }

    impl LogStore for FaultyStore {
        fn append(&mut self, b: &[u8]) -> std::io::Result<()> {
            if let Some(n) = self.fail_append_after.lock().unwrap().take() {
                self.bytes
                    .lock()
                    .unwrap()
                    .extend_from_slice(&b[..n.min(b.len())]);
                return Err(std::io::Error::other("disk full"));
            }
            self.bytes.lock().unwrap().extend_from_slice(b);
            Ok(())
        }
        fn sync(&mut self) -> std::io::Result<()> {
            if *self.fail_sync.lock().unwrap() {
                return Err(std::io::Error::other("EIO"));
            }
            Ok(())
        }
        fn truncate(&mut self, len: u64) -> std::io::Result<()> {
            self.bytes.lock().unwrap().truncate(len as usize);
            Ok(())
        }
    }

    #[test]
    fn failed_append_is_truncated_and_fsync_failure_stops_admissions() {
        let s = signer();
        let store = FaultyStore::default();
        let log = SessionLog::from_parts(Path::new("mem"), s.address, Box::new(store.clone()), "")
            .unwrap();
        let label = |slot| SessionLabel {
            slot,
            ..vector_label()
        };
        log.admit(&label(1), &HOST, "p", &s, 100).unwrap();
        let good = store.bytes.lock().unwrap().clone();

        // Partial write, then an error: cut back, nothing admitted.
        *store.fail_append_after.lock().unwrap() = Some(17);
        assert!(matches!(
            log.admit(&label(2), &HOST, "p", &s, 101),
            Err(AdmitError::Internal(_))
        ));
        assert_eq!(*store.bytes.lock().unwrap(), good);
        assert_eq!(log.started_at(&label(2)), None);
        // The failure was transient: the slot can still be admitted.
        log.admit(&label(2), &HOST, "p", &s, 102).unwrap();
        let good = store.bytes.lock().unwrap().clone();

        // fsync fails: cut back, and every later admission is refused.
        *store.fail_sync.lock().unwrap() = true;
        assert!(log.admit(&label(3), &HOST, "p", &s, 103).is_err());
        assert_eq!(*store.bytes.lock().unwrap(), good);
        *store.fail_sync.lock().unwrap() = false;
        let e = log.admit(&label(4), &HOST, "p", &s, 104).unwrap_err();
        assert!(
            matches!(&e, AdmitError::Internal(e) if format!("{e:#}").contains("restart")),
            "{e:?}"
        );
        assert_eq!(*store.bytes.lock().unwrap(), good);
        assert_eq!(log.len(), 2);

        // What is left reloads cleanly.
        let text = String::from_utf8(good).unwrap();
        let again =
            SessionLog::from_parts(Path::new("mem"), s.address, Box::new(store), &text).unwrap();
        assert_eq!(again.len(), 2);
    }

    #[test]
    fn feed_queries() {
        let s = signer();
        let log = SessionLog::from_parts(
            Path::new("mem"),
            s.address,
            Box::new(FaultyStore::default()),
            "",
        )
        .unwrap();
        for slot in [3, 1, 2] {
            let l = SessionLabel {
                slot,
                ..vector_label()
            };
            log.admit(&l, &HOST, "p", &s, 100 + slot).unwrap();
        }
        let all = log.starts_for(31337, &vector_label().account);
        assert_eq!(
            all.iter().map(|s| s.started.label.slot).collect::<Vec<_>>(),
            [3, 1, 2],
            "newest last"
        );
        assert!(all
            .iter()
            .all(|st| st.recover_signer().unwrap() == s.address));
        assert!(log.starts_for(1, &vector_label().account).is_empty());
        assert_eq!(
            log.get(&SessionLabel {
                slot: 1,
                ..vector_label()
            })
            .unwrap()
            .started
            .started_at,
            101
        );
    }
}
