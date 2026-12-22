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
//! - refusals are not logged (no I/O for unauthenticated input);
//! - on reload every start line's signature must recover to this notary's
//!   address (a log of another key, or an edited line, refuses to start);
//! - readers (the admission pre-check, the feed) use an index behind an
//!   `RwLock` and never wait for an admission's fsync;
//! - v1.2: every start line carries the drand round, its signature, the
//!   notary's nonce and the derived client random (written in the same line,
//!   under the same fsync, BEFORE the prover hears "ok" and so before the
//!   handshake); on reload the client random must re-derive (v1.1 lines
//!   without these fields still load);
//! - an admission whose preamble was read more than
//!   [`super::ADMIT_DEADLINE`] ago is refused under the lock, without
//!   writing (the prover may have given up waiting).
//!
//! - v1.3: before the notary signs a witness request for a label it appends
//!   (and fsyncs) an `attempt` line with the request's `startedAt`, taken as
//!   `max(clock, last attempt for the label + 1)` ([`SessionLog::attempt`]).
//!   So its attempts for a label carry strictly increasing `startedAt`
//!   across clock steps and restarts, and an earlier attempt can never look
//!   later than the start (which would be recount evidence against it). This
//!   holds per process: one notary key must run in ONE process with ONE log
//!   (two processes on one key, each with its own log, can interleave
//!   `startedAt` and make an honest failed attempt look like a recount).
//!
//! Back it up like a key; never restore an older copy.

use super::step::{
    GuardAdmitted, StepRequest, StepStart, MAX_STEPS_PER_SLOT, STEP_ALREADY_ADMITTED,
    STEP_NOT_STARTED, STEP_PREV_NOT_ATTESTED, STEP_SKIPPED, STEP_TOO_LATE, STEP_TOO_MANY,
    STEP_WRONG_HOST, STEP_WRONG_PREV,
};
use super::{
    hex0x, parse_address, parse_signature, recover, SessionLabel, SessionSigner, SessionStart,
};
use super::{SessionEntropy, StartedSession, VerifiedBeacon, ALREADY_STARTED};
use super::{WitnessAck, WitnessedStart};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::Instant;

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
#[allow(clippy::large_enum_variant)] // one line at a time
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
        /// v1.2 (absent in v1.1 lines).
        #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
        entropy: Option<SessionEntropy>,
        /// v1.3, for an account with a witness policy: the quorum acks and
        /// the notary's SessionStartV3 signature.
        #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
        witnessed: Option<WitnessedStart>,
    },
    /// v1.3: a witness request is about to be signed for this label with this
    /// `startedAt` (the label's high-water mark; written before the request
    /// leaves the notary).
    #[serde(rename = "attempt", rename_all = "camelCase")]
    Attempt {
        chain_id: u64,
        account: String,
        slot: u64,
        started_at: u64,
    },
    /// v1.5: step `step >= 1` of a started slot was admitted.
    #[serde(rename = "step", rename_all = "camelCase")]
    Step {
        #[serde(flatten)]
        start: StepStart,
        peer: String,
    },
    /// v1.5: the attestation the notary signed for step `step` of a slot
    /// (0 = the v1.3 session), by its hash (`prevAttestation` of the next).
    #[serde(rename = "attested", rename_all = "camelCase")]
    Attested {
        chain_id: u64,
        account: String,
        slot: u64,
        step: u32,
        attestation: String,
    },
}

/// Why a step was not admitted (v1.5). Nothing is written.
#[derive(Debug)]
pub enum StepError {
    /// Refused; the text goes to the prover.
    Refused(String),
    /// Logging or signing failed.
    Internal(anyhow::Error),
}

impl std::fmt::Display for StepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StepError::Refused(s) => write!(f, "{s}"),
            StepError::Internal(e) => write!(f, "session log: {e:#}"),
        }
    }
}

fn parse_b32(s: &str) -> Result<[u8; 32]> {
    let v = hex::decode(s.trim_start_matches("0x")).context("hex")?;
    v.try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("expected 32 bytes, got {}", v.len()))
}

/// What an admission brings besides the label: the verified drand round and
/// the nonce (drawn before the lock), and the deadline for inserting.
#[derive(Clone, Debug)]
pub struct AdmitInput {
    pub beacon: VerifiedBeacon,
    pub nonce: [u8; 32],
    /// Refuse (without writing) if the lock is taken after this instant.
    pub deadline: Option<Instant>,
    /// Refuse (without writing) if `startedAt` (taken under the lock) is
    /// more than this many seconds after the beacon's round time: the round
    /// age is checked when the round is fetched and again here, so a slow
    /// admission cannot stretch it by up to the deadline.
    pub max_round_age: Option<u64>,
    /// v1.3: the witness acks the admission collected (for this nonce,
    /// round and the startedAt the clock returns); `Some` makes the start a
    /// witnessed one (SessionStartV3 signed over them).
    pub witnesses: Option<Vec<WitnessAck>>,
}

/// Why an admission was not granted.
#[derive(Debug)]
pub enum AdmitError {
    /// The label was already started.
    AlreadyStarted { started_at: u64 },
    /// The admission took too long (past [`AdmitInput::deadline`], or the
    /// round older than [`AdmitInput::max_round_age`] at `startedAt`);
    /// nothing was admitted.
    TooLate,
    /// Logging or signing failed; nothing was admitted.
    Internal(anyhow::Error),
    /// v1.3: the notary's clock is more than the allowed lead behind the
    /// label's last attempt (`mark`): the next `startedAt` would be too far
    /// ahead of the clock for the witnesses. Nothing written; retry later.
    ClockBehind { mark: u64, now: u64 },
}

impl AdmitError {
    /// Text sent to the prover.
    pub fn reply_text(&self) -> String {
        match self {
            AdmitError::AlreadyStarted { .. } => ALREADY_STARTED.into(),
            AdmitError::TooLate => super::admission::TOO_LATE.into(),
            AdmitError::Internal(_) => "notary session log unavailable".into(),
            AdmitError::ClockBehind { .. } => CLOCK_BEHIND.into(),
        }
    }
}

/// Refusal text when the notary's clock is behind the label's last attempt.
pub const CLOCK_BEHIND: &str =
    "notary clock is behind its last witness request for this slot, retry later";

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
    entropy: Option<SessionEntropy>,
    witnessed: Option<WitnessedStart>,
}

type LabelKey = (u64, [u8; 20], u64);

/// The in-memory index of admitted starts.
#[derive(Default)]
struct Index {
    records: Vec<Record>,
    by_label: HashMap<(u64, [u8; 20], u64), usize>,
    by_account: HashMap<(u64, [u8; 20]), Vec<usize>>,
    /// v1.3: the latest attempt's `startedAt` per label not (yet) started.
    attempts: HashMap<(u64, [u8; 20], u64), u64>,
    /// v1.5: admitted steps `1..` per label, in order.
    steps: HashMap<LabelKey, Vec<StepStart>>,
    /// v1.5: hash of the attestation signed for `(label, step)`.
    attested: HashMap<(LabelKey, u32), [u8; 32]>,
}

impl Index {
    fn attempt(&mut self, l: &SessionLabel, started_at: u64) {
        let m = self.attempts.entry(l.key()).or_insert(started_at);
        *m = (*m).max(started_at);
    }

    fn insert(&mut self, rec: Record) {
        let l = rec.started.label;
        // A started label is refused before any further attempt.
        self.attempts.remove(&l.key());
        let i = self.records.len();
        self.by_label.insert(l.key(), i);
        self.by_account
            .entry((l.chain_id, l.account))
            .or_default()
            .push(i);
        self.records.push(rec);
    }
}

/// The durable side: serialises admissions (check-and-insert).
struct Writer {
    store: Box<dyn LogStore>,
    /// Durable length of the log (end of the last fsync'ed line).
    len: u64,
    /// Set after an fsync failure: refuse everything until restart.
    poisoned: bool,
}

impl Writer {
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

/// Most starts one feed query returns.
pub const FEED_MAX_LIMIT: usize = 1000;

/// Append-only JSON-lines log of admitted session starts, indexed in memory.
pub struct SessionLog {
    path: PathBuf,
    /// The notary's Ethereum address (the signer of every record).
    notary: [u8; 20],
    /// Held for a whole admission (check, sign, append, fsync, insert).
    writer: Mutex<Writer>,
    /// Read by everyone; written only briefly, after the fsync.
    index: RwLock<Index>,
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
        let writer = Writer {
            store,
            len: text.len() as u64,
            poisoned: false,
        };
        let mut index = Index::default();
        for (i, line) in text.split_terminator('\n').enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let at = || format!("{}:{}", path.display(), i + 1);
            let (chain_id, account, slot, host, started_at, signature, entropy, witnessed) =
                match serde_json::from_str(line)
                    .with_context(|| format!("{}: malformed session log line", at()))?
                {
                    LogLine::Attempt {
                        chain_id,
                        account,
                        slot,
                        started_at,
                    } => {
                        let label = SessionLabel {
                            chain_id,
                            account: parse_address(&account).with_context(at)?,
                            slot,
                        };
                        if index.by_label.contains_key(&label.key()) {
                            bail!("{}: attempt for {label} after its start", at());
                        }
                        index.attempt(&label, started_at);
                        continue;
                    }
                    LogLine::Step { start, .. } => {
                        let key = start.label.key();
                        let first = index
                            .by_label
                            .get(&key)
                            .map(|&i| &index.records[i])
                            .with_context(|| format!("{}: step of a slot never started", at()))?;
                        let first = SessionStart {
                            started: first.started,
                            signature: hex0x(&first.signature),
                            notary: hex0x(&notary),
                            entropy: first.entropy,
                            witnessed: first.witnessed.clone(),
                        };
                        let n = index.steps.get(&key).map_or(0, Vec::len) as u32;
                        if start.step != n + 1 {
                            bail!("{}: step {} after {n} step(s)", at(), start.step);
                        }
                        if index.attested.get(&(key, start.step - 1))
                            != Some(&start.prev_attestation)
                        {
                            bail!(
                                "{}: step {} does not chain to the attested step",
                                at(),
                                start.step
                            );
                        }
                        start
                            .check_against(&first)
                            .with_context(|| format!("{}: edited step line?", at()))?;
                        index.steps.entry(key).or_default().push(start);
                        continue;
                    }
                    LogLine::Attested {
                        chain_id,
                        account,
                        slot,
                        step,
                        attestation,
                    } => {
                        let label = SessionLabel {
                            chain_id,
                            account: parse_address(&account).with_context(at)?,
                            slot,
                        };
                        let key = label.key();
                        let admitted = index.by_label.contains_key(&key)
                            && (step == 0
                                || index.steps.get(&key).map_or(0, Vec::len) >= step as usize);
                        if !admitted {
                            bail!(
                                "{}: attestation for step {step} of {label}, never admitted",
                                at()
                            );
                        }
                        let h = parse_b32(&attestation).with_context(at)?;
                        if index.attested.insert((key, step), h).is_some() {
                            bail!("{}: second attestation for step {step} of {label}", at());
                        }
                        continue;
                    }
                    LogLine::Start {
                        chain_id,
                        account,
                        slot,
                        host,
                        started_at,
                        signature,
                        entropy,
                        witnessed,
                        ..
                    } => (
                        chain_id, account, slot, host, started_at, signature, entropy, witnessed,
                    ),
                };
            let label = SessionLabel {
                chain_id,
                account: parse_address(&account).with_context(at)?,
                slot,
            };
            if index.by_label.contains_key(&label.key()) {
                bail!("{}: second start for {label}", at());
            }
            let started = StartedSession {
                label,
                host: parse_address(&host).with_context(at)?,
                started_at,
            };
            let signature = parse_signature(&signature).with_context(at)?;
            // Only this notary's own, unedited starts: a log of another key
            // (or a hand-edited line) would make it serve starts nobody can
            // use on-chain, or forget slots it did start.
            let signer = recover(&started.digest(), &signature)
                .with_context(|| format!("{}: start signature", at()))?;
            if signer != notary {
                bail!(
                    "{}: start for {label} is signed by {}, not this notary {} \
                     (wrong --signing-key for this log, or an edited line)",
                    at(),
                    hex0x(&signer),
                    hex0x(&notary)
                );
            }
            if let Some(e) = &entropy {
                e.check(&started)
                    .with_context(|| format!("{}: edited line?", at()))?;
            }
            if let Some(w) = &witnessed {
                let e = entropy
                    .as_ref()
                    .with_context(|| format!("{}: witnessed start without entropy", at()))?;
                w.check(&started, e, &notary)
                    .with_context(|| format!("{}: witnessed start", at()))?;
            }
            index.insert(Record {
                started,
                signature,
                entropy,
                witnessed,
            });
        }
        Ok(Self {
            path: path.to_path_buf(),
            notary,
            writer: Mutex::new(writer),
            index: RwLock::new(index),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Index> {
        self.index.read().unwrap_or_else(|p| p.into_inner())
    }

    pub fn len(&self) -> usize {
        self.read().records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// When `label` was started, if it was.
    pub fn started_at(&self, label: &SessionLabel) -> Option<u64> {
        let g = self.read();
        g.by_label
            .get(&label.key())
            .map(|&i| g.records[i].started.started_at)
    }

    fn to_start(&self, r: &Record) -> SessionStart {
        SessionStart {
            started: r.started,
            signature: hex0x(&r.signature),
            notary: hex0x(&self.notary),
            entropy: r.entropy,
            witnessed: r.witnessed.clone(),
        }
    }

    /// v1.3: the `startedAt` of the latest witness request attempt for
    /// `label` (not started yet), if any.
    pub fn last_attempt(&self, label: &SessionLabel) -> Option<u64> {
        self.read().attempts.get(&label.key()).copied()
    }

    /// v1.3: fix the `startedAt` of a new witness request attempt for `label`:
    /// `max(clock(), last attempt + 1)`, appended and fsync'ed as an
    /// `attempt` line BEFORE the request is signed, so the label's attempts
    /// carry strictly increasing `startedAt` across clock steps and restarts.
    /// Refuses (writing nothing) a started label, and a `startedAt` more
    /// than `max_lead` seconds ahead of the clock (the witnesses would refuse
    /// it). Blocking (fsync); call off the async runtime.
    ///
    /// By design, a forward clock jump followed by a correction blocks the
    /// label: an attempt made during the jump leaves a high-water mark ahead
    /// of real time, and every later attempt must start after it, so the
    /// label is refused ([`AdmitError::ClockBehind`]) until real time
    /// catches up with `mark - max_lead`. There is no override (lowering the
    /// mark would let one label carry two attempts with the same
    /// `startedAt`); a `ClockBehind` refusal means the notary's clock
    /// stepped and is an operator alert (fix NTP; the label clears itself).
    pub fn attempt(
        &self,
        label: &SessionLabel,
        clock: impl FnOnce() -> u64,
        max_lead: u64,
    ) -> std::result::Result<u64, AdmitError> {
        let mut w = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(t) = self.started_at(label) {
            return Err(AdmitError::AlreadyStarted { started_at: t });
        }
        let now = clock();
        let t = match self.last_attempt(label) {
            Some(m) => now.max(m.saturating_add(1)),
            None => now,
        };
        if t > now.saturating_add(max_lead) {
            return Err(AdmitError::ClockBehind { mark: t - 1, now });
        }
        let line = LogLine::Attempt {
            chain_id: label.chain_id,
            account: hex0x(&label.account),
            slot: label.slot,
            started_at: t,
        };
        let mut b = serde_json::to_vec(&line).map_err(|e| AdmitError::Internal(e.into()))?;
        b.push(b'\n');
        w.append(&b).map_err(AdmitError::Internal)?;
        self.index
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .attempt(label, t);
        Ok(t)
    }

    /// The signed start of `label` (feed).
    pub fn get(&self, label: &SessionLabel) -> Option<SessionStart> {
        let g = self.read();
        g.by_label
            .get(&label.key())
            .map(|&i| self.to_start(&g.records[i]))
    }

    /// v1.5: the admitted steps `1..` of `label`, in order.
    pub fn steps(&self, label: &SessionLabel) -> Vec<StepStart> {
        self.read()
            .steps
            .get(&label.key())
            .cloned()
            .unwrap_or_default()
    }

    /// v1.5: the hash of the attestation signed for `step` of `label`.
    pub fn attestation(&self, label: &SessionLabel, step: u32) -> Option<[u8; 32]> {
        self.read().attested.get(&(label.key(), step)).copied()
    }

    /// v1.5: atomically check-and-insert step `req.step >= 1` of a started
    /// slot (the request's signature and expiry are the caller's): the
    /// slot's start must be logged, its host must be the request's, steps
    /// `1..s-1` admitted and `s` not, and `prevAttestation` the logged hash
    /// of step `s-1`'s attestation. Signs the `StepStart`, appends and
    /// fsyncs it, then returns it with the slot's start. Blocking (fsync).
    pub fn admit_step(
        &self,
        req: &StepRequest,
        peer: &str,
        signer: &SessionSigner,
        clock: impl FnOnce() -> u64,
    ) -> std::result::Result<GuardAdmitted, StepError> {
        self.admit_step_within(req, peer, signer, clock, None)
    }

    /// As [`Self::admit_step`], refusing (writing nothing) a step admitted
    /// more than `max_gap` seconds after the previous one: `admittedAt(s) -
    /// admittedAt(s-1) <= max_gap`, with `admittedAt(0)` the slot's
    /// `startedAt` (audit B10). Both times are in the attestations
    /// (`guard.step.v1`, `guard.session.v2`), so an attester can check the
    /// same bound. A refused step can never be admitted later: the slot ends.
    pub fn admit_step_within(
        &self,
        req: &StepRequest,
        peer: &str,
        signer: &SessionSigner,
        clock: impl FnOnce() -> u64,
        max_gap: Option<u64>,
    ) -> std::result::Result<GuardAdmitted, StepError> {
        let refuse = |s: String| Err(StepError::Refused(s));
        let mut w = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        let label = req.label();
        let Some(start) = self.get(&label) else {
            return refuse(STEP_NOT_STARTED.into());
        };
        if start.started.host != req.host {
            return refuse(STEP_WRONG_HOST.into());
        }
        let n = self.steps(&label).len() as u32;
        if req.step == 0 || req.step <= n {
            return refuse(format!("{STEP_ALREADY_ADMITTED} (step {})", req.step));
        }
        if req.step > n + 1 {
            return refuse(format!(
                "{STEP_SKIPPED}: the next step of {label} is {}",
                n + 1
            ));
        }
        if req.step >= MAX_STEPS_PER_SLOT {
            return refuse(format!("{STEP_TOO_MANY} (at most {MAX_STEPS_PER_SLOT})"));
        }
        match self.attestation(&label, req.step - 1) {
            None => return refuse(format!("{STEP_PREV_NOT_ATTESTED} (step {})", req.step - 1)),
            Some(h) if h != req.prev_attestation => {
                return refuse(format!(
                    "{STEP_WRONG_PREV}: step {} was attested as {}",
                    req.step - 1,
                    hex0x(&h)
                ))
            }
            Some(_) => {}
        }
        let cr0 = match start.checked_entropy() {
            Ok(e) => e.client_random,
            Err(e) => return Err(StepError::Internal(e)),
        };
        let admitted_at = clock();
        if let Some(max) = max_gap {
            let prev_at = match req.step {
                1 => start.started.started_at,
                s => self.steps(&label)[s as usize - 2].admitted_at,
            };
            let gap = admitted_at.saturating_sub(prev_at);
            if gap > max {
                return refuse(format!(
                    "{STEP_TOO_LATE}: {gap} s after step {} (at most {max} s)",
                    req.step - 1
                ));
            }
        }
        let mut step = StepStart {
            label,
            step: req.step,
            prev_attestation: req.prev_attestation,
            client_random: super::step::derive_step_client_random(
                &cr0,
                req.step,
                &req.prev_attestation,
            ),
            admitted_at,
            host: req.host,
            signature: String::new(),
        };
        step.signature = hex0x(
            &signer
                .sign_digest(&step.digest())
                .map_err(StepError::Internal)?,
        );
        let line = LogLine::Step {
            start: step.clone(),
            peer: peer.into(),
        };
        let mut b = serde_json::to_vec(&line).map_err(|e| StepError::Internal(e.into()))?;
        b.push(b'\n');
        w.append(&b).map_err(StepError::Internal)?;
        self.index
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .steps
            .entry(label.key())
            .or_default()
            .push(step.clone());
        Ok(GuardAdmitted {
            start,
            step: Some(step),
        })
    }

    /// v1.5: log (fsync) the hash of the attestation signed for `step` of
    /// `label` (before it is sent). A second one for the same step is
    /// refused (the notary signs at most one attestation per step).
    pub fn record_attestation(
        &self,
        label: &SessionLabel,
        step: u32,
        hash: &[u8; 32],
    ) -> Result<()> {
        let mut w = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        if self.started_at(label).is_none() || (step > 0 && self.steps(label).len() < step as usize)
        {
            bail!("attestation for step {step} of {label}, which was never admitted");
        }
        if let Some(h) = self.attestation(label, step) {
            bail!(
                "step {step} of {label} was already attested as {}",
                hex0x(&h)
            );
        }
        let line = LogLine::Attested {
            chain_id: label.chain_id,
            account: hex0x(&label.account),
            slot: label.slot,
            step,
            attestation: hex0x(hash),
        };
        let mut b = serde_json::to_vec(&line)?;
        b.push(b'\n');
        w.append(&b)?;
        self.index
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .attested
            .insert((label.key(), step), *hash);
        Ok(())
    }

    /// The signed starts of `(chainId, account)`, in admission order (newest
    /// last), at most `limit` (capped at [`FEED_MAX_LIMIT`]) (feed):
    /// - `from_slot = None`: the NEWEST `limit` starts (what a watcher wants
    ///   first);
    /// - `from_slot = Some(s)`: the oldest `limit` starts with slot >= s
    ///   (page forward with s = last slot + 1).
    pub fn starts_for(
        &self,
        chain_id: u64,
        account: &[u8; 20],
        from_slot: Option<u64>,
        limit: usize,
    ) -> Vec<SessionStart> {
        let limit = limit.min(FEED_MAX_LIMIT);
        let g = self.read();
        let Some(ix) = g.by_account.get(&(chain_id, *account)) else {
            return Vec::new();
        };
        match from_slot {
            None => ix[ix.len().saturating_sub(limit)..]
                .iter()
                .map(|&i| self.to_start(&g.records[i]))
                .collect(),
            Some(from) => ix
                .iter()
                .map(|&i| &g.records[i])
                .filter(|r| r.started.label.slot >= from)
                .take(limit)
                .map(|r| self.to_start(r))
                .collect(),
        }
    }

    /// Atomically check-and-insert `label` for `host`: take `startedAt` from
    /// `clock` under the lock, derive the client random from `input`, sign,
    /// append, fsync, then return the start. Blocking (fsync); call off the
    /// async runtime. A refusal writes nothing.
    pub fn admit(
        &self,
        label: &SessionLabel,
        host: &[u8; 20],
        peer: &str,
        signer: &SessionSigner,
        clock: impl FnOnce() -> u64,
        input: &AdmitInput,
    ) -> std::result::Result<SessionStart, AdmitError> {
        let mut w = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        if input.deadline.is_some_and(|d| Instant::now() > d) {
            return Err(AdmitError::TooLate);
        }
        // Only admissions write the index, and they hold `writer`: this read
        // cannot go stale before the insert below.
        if let Some(t) = self.started_at(label) {
            return Err(AdmitError::AlreadyStarted { started_at: t });
        }
        let now = clock();
        if input
            .max_round_age
            .is_some_and(|max| now.saturating_sub(input.beacon.round_time) > max)
        {
            return Err(AdmitError::TooLate);
        }
        let started = StartedSession {
            label: *label,
            host: *host,
            started_at: now,
        };
        let signature = signer.sign_start(&started).map_err(AdmitError::Internal)?;
        let entropy = SessionEntropy::new(&input.beacon, input.nonce, &started);
        let witnessed = match &input.witnesses {
            None => None,
            Some(acks) => Some(
                WitnessedStart::sign(signer, &started, &entropy, acks.clone())
                    .map_err(AdmitError::Internal)?,
            ),
        };
        let line = LogLine::Start {
            chain_id: label.chain_id,
            account: hex0x(&label.account),
            slot: label.slot,
            host: hex0x(host),
            started_at: now,
            peer: peer.into(),
            signature: hex0x(&signature),
            entropy: Some(entropy),
            witnessed: witnessed.clone(),
        };
        let mut b = serde_json::to_vec(&line).map_err(|e| AdmitError::Internal(e.into()))?;
        b.push(b'\n');
        w.append(&b).map_err(AdmitError::Internal)?;
        let rec = Record {
            started,
            signature,
            entropy: Some(entropy),
            witnessed,
        };
        let start = self.to_start(&rec);
        self.index
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(rec);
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

    /// A fixed beacon (local test chain, round 7) and nonce.
    pub(crate) fn input() -> AdmitInput {
        let local = super::super::LocalBeacon::new(
            &super::super::drand::LOCAL_TEST_SECRET,
            1_766_000_000,
            3,
        )
        .unwrap();
        AdmitInput {
            beacon: local
                .beacon(7)
                .verify(&local.info.verifier().unwrap())
                .unwrap(),
            nonce: [0x6e; 32],
            deadline: None,
            max_round_age: None,
            witnesses: None,
        }
    }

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
                    log.admit(
                        &vector_label(),
                        &HOST,
                        &format!("p{i}"),
                        &s,
                        || 100,
                        &input(),
                    )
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
            let st = log
                .admit(&vector_label(), &HOST, "p1", &s, || 100, &input())
                .unwrap();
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
            log.admit(&vector_label(), &HOST, "p2", &s, || 101, &input()),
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
        assert!(log.admit(&other, &HOST, "p3", &s, || 102, &input()).is_ok());
        drop(log);
        let log = SessionLog::open(&path, s.address).unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log.started_at(&other), Some(102));
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
        drop(log);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn reload_refuses_starts_not_signed_by_this_notary() {
        let s = signer();
        let store = FaultyStore::default();
        let log = SessionLog::from_parts(Path::new("mem"), s.address, Box::new(store.clone()), "")
            .unwrap();
        log.admit(&vector_label(), &HOST, "p", &s, || 100, &input())
            .unwrap();
        let text = String::from_utf8(store.bytes.lock().unwrap().clone()).unwrap();
        // Same log, this notary: fine.
        SessionLog::from_parts(Path::new("mem"), s.address, Box::new(store.clone()), &text)
            .unwrap();
        // Another notary key for this log.
        let other = SessionSigner::new(&[0x11; 32]).unwrap();
        let e = SessionLog::from_parts(
            Path::new("mem"),
            other.address,
            Box::new(store.clone()),
            &text,
        )
        .err()
        .unwrap();
        assert!(format!("{e:#}").contains("not this notary"), "{e:#}");
        // An edited line (startedAt changed): the signature no longer matches.
        let edited = text.replace(r#""startedAt":100"#, r#""startedAt":101"#);
        assert_ne!(edited, text);
        assert!(
            SessionLog::from_parts(Path::new("mem"), s.address, Box::new(store), &edited).is_err()
        );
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
        log.admit(&label(1), &HOST, "p", &s, || 100, &input())
            .unwrap();
        let good = store.bytes.lock().unwrap().clone();

        // Partial write, then an error: cut back, nothing admitted.
        *store.fail_append_after.lock().unwrap() = Some(17);
        assert!(matches!(
            log.admit(&label(2), &HOST, "p", &s, || 101, &input()),
            Err(AdmitError::Internal(_))
        ));
        assert_eq!(*store.bytes.lock().unwrap(), good);
        assert_eq!(log.started_at(&label(2)), None);
        // The failure was transient: the slot can still be admitted.
        log.admit(&label(2), &HOST, "p", &s, || 102, &input())
            .unwrap();
        let good = store.bytes.lock().unwrap().clone();

        // fsync fails: cut back, and every later admission is refused.
        *store.fail_sync.lock().unwrap() = true;
        assert!(log
            .admit(&label(3), &HOST, "p", &s, || 103, &input())
            .is_err());
        assert_eq!(*store.bytes.lock().unwrap(), good);
        *store.fail_sync.lock().unwrap() = false;
        let e = log
            .admit(&label(4), &HOST, "p", &s, || 104, &input())
            .unwrap_err();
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
            log.admit(&l, &HOST, "p", &s, || 100 + slot, &input())
                .unwrap();
        }
        let acct = vector_label().account;
        let slots = |from, limit| {
            log.starts_for(31337, &acct, from, limit)
                .iter()
                .map(|s| s.started.label.slot)
                .collect::<Vec<_>>()
        };
        let all = log.starts_for(31337, &acct, Some(0), usize::MAX);
        assert_eq!(slots(Some(0), usize::MAX), [3, 1, 2], "newest last");
        assert_eq!(slots(Some(2), usize::MAX), [3, 2], "fromSlot");
        assert_eq!(slots(Some(0), 2), [3, 1], "fromSlot pages forward");
        assert_eq!(slots(Some(4), 10), Vec::<u64>::new());
        // No fromSlot: the NEWEST `limit` starts, still newest last.
        assert_eq!(slots(None, 2), [1, 2], "default: newest");
        assert_eq!(slots(None, 10), [3, 1, 2]);
        assert!(all
            .iter()
            .all(|st| st.recover_signer().unwrap() == s.address));
        assert!(all.iter().all(|st| st.checked_entropy().is_ok()));
        assert!(log.starts_for(1, &acct, None, 10).is_empty());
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

    #[test]
    fn entropy_is_logged_checked_on_reload_and_deadline_enforced() {
        let s = signer();
        let store = FaultyStore::default();
        let log = SessionLog::from_parts(Path::new("mem"), s.address, Box::new(store.clone()), "")
            .unwrap();
        // Past the deadline: refused under the lock, nothing written.
        let late = AdmitInput {
            deadline: Some(Instant::now() - std::time::Duration::from_millis(1)),
            ..input()
        };
        assert!(matches!(
            log.admit(&vector_label(), &HOST, "p", &s, || 100, &late),
            Err(AdmitError::TooLate)
        ));
        assert!(store.bytes.lock().unwrap().is_empty());
        // The round is older than max_round_age when startedAt is taken
        // (under the lock): refused, nothing written; at exactly the bound
        // it is admitted (below).
        let rt = input().beacon.round_time;
        let stale = AdmitInput {
            max_round_age: Some(6),
            ..input()
        };
        assert!(matches!(
            log.admit(&vector_label(), &HOST, "p", &s, || rt + 7, &stale),
            Err(AdmitError::TooLate)
        ));
        assert!(store.bytes.lock().unwrap().is_empty());
        assert!(log.is_empty());
        let st = log
            .admit(&vector_label(), &HOST, "p", &s, || rt + 6, &stale)
            .unwrap();
        assert_eq!(st.started.started_at, rt + 6);
        store.bytes.lock().unwrap().clear();
        let log = SessionLog::from_parts(Path::new("mem"), s.address, Box::new(store.clone()), "")
            .unwrap();
        let st = log
            .admit(&vector_label(), &HOST, "p", &s, || 100, &input())
            .unwrap();
        let e = st.checked_entropy().unwrap();
        assert_eq!(e.drand_round, 7);
        assert_eq!(e.nonce, [0x6e; 32]);
        let text = String::from_utf8(store.bytes.lock().unwrap().clone()).unwrap();
        let again =
            SessionLog::from_parts(Path::new("mem"), s.address, Box::new(store.clone()), &text)
                .unwrap();
        assert_eq!(again.get(&vector_label()).unwrap(), st);
        // An edited client random (or nonce) no longer re-derives: refused.
        let cr = hex0x(&e.client_random);
        let edited = text.replace(&cr[..10], "0xdeadbeef");
        assert_ne!(edited, text);
        let err = SessionLog::from_parts(
            Path::new("mem"),
            s.address,
            Box::new(store.clone()),
            &edited,
        )
        .err()
        .unwrap();
        assert!(format!("{err:#}").contains("clientRandom"), "{err:#}");
        // A v1.1 line (no entropy) still loads; its start has no entropy.
        let v: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
        let mut o = v.as_object().unwrap().clone();
        for k in ["drandRound", "drandSignature", "nonce", "clientRandom"] {
            o.remove(k).unwrap();
        }
        let v11 = format!("{}\n", serde_json::to_string(&o).unwrap());
        let old =
            SessionLog::from_parts(Path::new("mem"), s.address, Box::new(store), &v11).unwrap();
        assert!(old.get(&vector_label()).unwrap().entropy.is_none());
    }

    fn step_req(step: u32, prev: [u8; 32], host: [u8; 20]) -> StepRequest {
        let l = vector_label();
        StepRequest {
            chain_id: l.chain_id,
            account: l.account,
            slot: l.slot,
            step,
            prev_attestation: prev,
            host,
            expiry: 0,
            signature: String::new(),
        }
    }

    fn refused(r: std::result::Result<GuardAdmitted, StepError>) -> String {
        match r {
            Err(StepError::Refused(s)) => s,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// Audit B10: step `s` is refused (writing nothing) more than `max_gap`
    /// seconds after step `s-1`'s admission (step 0: `startedAt`); a later
    /// attempt is later still, so the slot cannot go on.
    #[test]
    fn step_gap_is_bounded() {
        let path = tmp_log("step-gap");
        let s = signer();
        let label = vector_label();
        let (h0, h1) = ([0xa0; 32], [0xa1; 32]);
        let log = SessionLog::open(&path, s.address).unwrap();
        log.admit(&label, &HOST, "p", &s, || 100, &input()).unwrap();
        log.record_attestation(&label, 0, &h0).unwrap();
        let len = std::fs::metadata(&path).unwrap().len();
        let e = refused(log.admit_step_within(&step_req(1, h0, HOST), "p", &s, || 131, Some(30)));
        assert!(
            e.contains(STEP_TOO_LATE) && e.contains("31 s after step 0"),
            "{e}"
        );
        assert_eq!(std::fs::metadata(&path).unwrap().len(), len);
        let a = log
            .admit_step_within(&step_req(1, h0, HOST), "p", &s, || 130, Some(30))
            .unwrap();
        assert_eq!(a.step.unwrap().admitted_at, 130);
        log.record_attestation(&label, 1, &h1).unwrap();
        // Measured from step 1's admission, not from startedAt.
        let e = refused(log.admit_step_within(&step_req(2, h1, HOST), "p", &s, || 161, Some(30)));
        assert!(e.contains("31 s after step 1"), "{e}");
        // A clock behind the previous admission is a gap of 0.
        log.admit_step_within(&step_req(2, h1, HOST), "p", &s, || 120, Some(30))
            .unwrap();
        // No bound: `admit_step`.
        log.record_attestation(&label, 2, &[0xa2; 32]).unwrap();
        log.admit_step(&step_req(3, [0xa2; 32], HOST), "p", &s, || 10_000)
            .unwrap();
        std::fs::remove_file(&path).ok();
    }

    /// Session label v1.5: steps chain to the previous step's attestation,
    /// in order, once each; every refusal writes nothing; the log reloads
    /// them and refuses the same way after a restart.
    #[test]
    fn steps_chain_once_in_order() {
        let path = tmp_log("steps");
        let s = signer();
        let label = vector_label();
        let (h0, h1) = ([0xa0; 32], [0xa1; 32]);
        {
            let log = SessionLog::open(&path, s.address).unwrap();
            // Nothing started yet.
            let e = refused(log.admit_step(&step_req(1, h0, HOST), "p", &s, || 5));
            assert!(e.contains(STEP_NOT_STARTED), "{e}");
            let start = log.admit(&label, &HOST, "p", &s, || 100, &input()).unwrap();
            // Step 0 is not attested yet.
            let e = refused(log.admit_step(&step_req(1, h0, HOST), "p", &s, || 101));
            assert!(e.contains(STEP_PREV_NOT_ATTESTED), "{e}");
            log.record_attestation(&label, 0, &h0).unwrap();
            // A second attestation for step 0 is refused.
            assert!(log.record_attestation(&label, 0, &[1; 32]).is_err());
            // Not yet admitted steps cannot be attested.
            assert!(log.record_attestation(&label, 1, &h1).is_err());
            let len = std::fs::metadata(&path).unwrap().len();
            for (req, want) in [
                (step_req(1, [0xbb; 32], HOST), STEP_WRONG_PREV),
                (step_req(1, h0, [0x22; 20]), STEP_WRONG_HOST),
                (step_req(2, h0, HOST), STEP_SKIPPED),
                (step_req(0, h0, HOST), STEP_ALREADY_ADMITTED),
                (step_req(MAX_STEPS_PER_SLOT + 5, h0, HOST), STEP_SKIPPED),
            ] {
                let e = refused(log.admit_step(&req, "p", &s, || 102));
                assert!(e.contains(want), "{want}: {e}");
            }
            // Refusals write nothing.
            assert_eq!(std::fs::metadata(&path).unwrap().len(), len);
            let a = log
                .admit_step(&step_req(1, h0, HOST), "p", &s, || 103)
                .unwrap();
            let st = a.step.clone().unwrap();
            assert_eq!(a.start, start);
            assert_eq!(st.admitted_at, 103);
            st.check_against(&start).unwrap();
            assert_eq!(
                st.client_random,
                super::super::step::derive_step_client_random(
                    &start.entropy.unwrap().client_random,
                    1,
                    &h0
                )
            );
            assert_eq!(a.client_random().unwrap(), st.client_random);
            assert_eq!(a.extensions(110).unwrap().len(), 2);
            // Re-admission of step 1 is refused, before and after its attestation.
            let e = refused(log.admit_step(&step_req(1, h0, HOST), "p", &s, || 104));
            assert!(e.contains(STEP_ALREADY_ADMITTED), "{e}");
            log.record_attestation(&label, 1, &h1).unwrap();
            let e = refused(log.admit_step(&step_req(1, h0, HOST), "p", &s, || 105));
            assert!(e.contains(STEP_ALREADY_ADMITTED), "{e}");
            assert_eq!(log.steps(&label), vec![st]);
        }
        // Reloaded: steps and attestations survive a restart.
        let log = SessionLog::open(&path, s.address).unwrap();
        assert_eq!(log.steps(&label).len(), 1);
        assert_eq!(log.attestation(&label, 0), Some(h0));
        assert_eq!(log.attestation(&label, 1), Some(h1));
        let e = refused(log.admit_step(&step_req(1, h0, HOST), "p", &s, || 106));
        assert!(e.contains(STEP_ALREADY_ADMITTED), "{e}");
        let e = refused(log.admit_step(&step_req(2, h0, HOST), "p", &s, || 106));
        assert!(e.contains(STEP_WRONG_PREV), "{e}");
        log.admit_step(&step_req(2, h1, HOST), "p", &s, || 107)
            .unwrap();
        drop(log);
        // An edited step line (its client random) refuses to load.
        let text = std::fs::read_to_string(&path).unwrap();
        let line = text
            .lines()
            .find(|l| l.contains("\"kind\":\"step\""))
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let cr = v["clientRandom"].as_str().unwrap().to_string();
        let edited = text.replace(&cr, &hex0x(&[0x77; 32]));
        let err = SessionLog::from_parts(
            Path::new("mem"),
            s.address,
            Box::new(FileStore(std::fs::File::open(&path).unwrap())),
            &edited,
        )
        .err()
        .unwrap();
        assert!(format!("{err:#}").contains("edited step line"), "{err:#}");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn steps_are_capped_per_slot() {
        let path = tmp_log("steps-cap");
        let s = signer();
        let label = vector_label();
        let log = SessionLog::open(&path, s.address).unwrap();
        log.admit(&label, &HOST, "p", &s, || 100, &input()).unwrap();
        let mut prev = [0u8; 32];
        log.record_attestation(&label, 0, &prev).unwrap();
        for step in 1..MAX_STEPS_PER_SLOT {
            log.admit_step(&step_req(step, prev, HOST), "p", &s, || 101)
                .unwrap();
            prev = [step as u8; 32];
            log.record_attestation(&label, step, &prev).unwrap();
        }
        let e = refused(log.admit_step(&step_req(MAX_STEPS_PER_SLOT, prev, HOST), "p", &s, || 102));
        assert!(e.contains(STEP_TOO_MANY), "{e}");
        std::fs::remove_file(&path).ok();
    }
}
