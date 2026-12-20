//! GUARD session label v1.3: the witness coalition (spec v1.3 N-T,
//! guard `docs/session-witness-spec.md`).
//!
//! An account may name a set of witnesses W (`n <= 8`) and a threshold `k`
//! with `2k > n` (`witnessPolicy()`). Each witness keeps a PUBLIC, fsync'ed,
//! append-only counter per label `(chainId, account, slot)`: how many
//! distinct session requests for that label it has seen. Before the notary
//! admits a session for such an account it fixes `startedAt`, the drand
//! round and its nonce, asks every witness in parallel ([`WitnessClient`])
//! and admits only with `k` acks whose `count == 1` (each witness's first
//! request for the label). Every ack is an EIP-712 `SessionWitness` that
//! binds the label, host, notary, startedAt, drandRound, nonce, the witness's
//! share and its count; the notary's `SessionStartV3` commits to the acks
//! (`witnessDigest`). The acks fix every value the notary could vary, so a
//! second start for the label needs new acks, which count 2 at every witness
//! that saw the first: with `2k > n`, a second quorum needs a witness to sign
//! `count == 1` twice (witness equivocation). All of it is signatures: the
//! account verifies it on chain (`verifySessionStart`), the attester off chain.
//! Nothing is injected into the TLSNotary protocol: client_random stays v1.2's.
//!
//! A witness never refuses to count a request that passes its checks (host
//! signature, the account's policy names this notary and host and lists this
//! witness, not paused, `slot == nextSlot`, a verified drand round, startedAt
//! within [`WITNESS_MAX_SKEW`] of its clock): the counter is the evidence.
//! Repeating an identical request (same host, notary, startedAt, round and
//! nonce) returns the same ack and counts nothing (a notary's network retry).

use super::chain::ChainView;
use super::drand::ChainInfo;
use super::{
    addr_hex, hex0x, hex_bytes, keccak256, parse_signature, recover, unix_now, SessionEntropy,
    SessionLabel, SessionRequest, SessionSigner, StartedSession, MAX_EXPIRY_AHEAD,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

pub const SESSION_WITNESS_TYPE: &str = "SessionWitness(uint256 chainId,address account,uint64 slot,address host,address notary,uint64 startedAt,uint64 drandRound,bytes32 nonce,bytes32 share,uint32 count,uint64 witnessedAt)";
pub const SESSION_START_V3_TYPE: &str = "SessionStartV3(uint256 chainId,address account,uint64 slot,address host,uint64 startedAt,uint64 drandRound,bytes32 nonce,bytes32 witnessDigest)";
/// A witness refuses (without counting) a request whose startedAt is more
/// than this many seconds from its clock; the account treats a counted
/// request witnessed later than `startedAt + WITNESS_MAX_SKEW` as made after
/// the admission (`reportWitnessRecount`). Same constant on chain.
pub const WITNESS_MAX_SKEW: u64 = 15;
/// Largest witness set (on chain: `MAX_WITNESSES`).
pub const MAX_WITNESSES: usize = 8;
pub const SHARE_TAG: &[u8] = b"GUARD-WITNESS-SHARE-v1";
pub const SECRET_TAG: &[u8] = b"GUARD-WITNESS-SECRET-v1";
/// Domain tag of the v1.3 tool seed.
pub const TOOL_SEED_TAG: &[u8] = b"GUARD-TOOL-SEED-v2";
/// Refusal text when the notary did not get `k` acks with count 1.
pub const NO_QUORUM: &str = "no witness quorum";
/// How long the notary waits for the witnesses (all in parallel).
pub const DEFAULT_WITNESS_TIMEOUT: Duration = Duration::from_secs(3);
/// Request body cap of the witness endpoint.
pub const MAX_REQUEST_BYTES: usize = 4096;
/// Most acks one feed query returns.
pub const WITNESS_FEED_MAX: usize = 1000;

fn u64_word(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn addr_word(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

fn eip712(label: &SessionLabel, struct_hash: &[u8; 32]) -> [u8; 32] {
    let mut b = Vec::with_capacity(66);
    b.extend_from_slice(&[0x19, 0x01]);
    b.extend_from_slice(&label.domain_separator());
    b.extend_from_slice(struct_hash);
    keccak256(&b)
}

/// `witnessPolicy()` of a GuardAccount (`threshold == 0`: none).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WitnessPolicy {
    pub witnesses: Vec<[u8; 20]>,
    pub threshold: u8,
}

impl WitnessPolicy {
    pub fn enabled(&self) -> bool {
        self.threshold > 0
    }

    pub fn contains(&self, w: &[u8; 20]) -> bool {
        self.witnesses.contains(w)
    }
}

/// `abi.decode(data, (address[], uint8))` of `witnessPolicy()`.
pub fn decode_witness_policy(b: &[u8]) -> Result<WitnessPolicy> {
    let word = |i: usize| -> Result<&[u8]> {
        b.get(i * 32..(i + 1) * 32)
            .with_context(|| format!("witnessPolicy(): no word {i}"))
    };
    let small = |w: &[u8], bits: usize| -> Result<u64> {
        if w[..32 - bits / 8].iter().any(|&x| x != 0) {
            bail!("witnessPolicy(): value exceeds {bits} bits");
        }
        let mut v = [0u8; 8];
        v[8 - bits / 8..].copy_from_slice(&w[32 - bits / 8..]);
        Ok(u64::from_be_bytes(v))
    };
    let off = small(word(0)?, 64)? as usize;
    let threshold = small(word(1)?, 8)? as u8;
    if !off.is_multiple_of(32) || off < 64 {
        bail!("witnessPolicy(): bad array offset {off}");
    }
    let base = off / 32;
    let n = small(word(base)?, 64)? as usize;
    if n > MAX_WITNESSES {
        bail!("witnessPolicy(): {n} witnesses (max {MAX_WITNESSES})");
    }
    let mut witnesses = Vec::with_capacity(n);
    for i in 0..n {
        let w = word(base + 1 + i)?;
        if w[..12].iter().any(|&x| x != 0) {
            bail!("witnessPolicy(): word {} is not an address", base + 1 + i);
        }
        witnesses.push(w[12..].try_into().unwrap());
    }
    Ok(WitnessPolicy {
        witnesses,
        threshold,
    })
}

/// What the notary sends a witness (`POST /v1/witness`): the host-signed
/// request and the values the notary fixed for this admission attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WitnessRequest {
    pub request: SessionRequest,
    #[serde(with = "addr_hex")]
    pub notary: [u8; 20],
    pub started_at: u64,
    pub drand_round: u64,
    #[serde(with = "hex_bytes")]
    pub drand_signature: [u8; 48],
    #[serde(with = "hex_bytes")]
    pub nonce: [u8; 32],
}

/// A witness-signed `SessionWitness`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessAck {
    #[serde(with = "addr_hex")]
    pub witness: [u8; 20],
    #[serde(flatten)]
    pub label: SessionLabel,
    #[serde(with = "addr_hex")]
    pub host: [u8; 20],
    #[serde(with = "addr_hex")]
    pub notary: [u8; 20],
    pub started_at: u64,
    pub drand_round: u64,
    #[serde(with = "hex_bytes")]
    pub nonce: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub share: [u8; 32],
    pub count: u32,
    pub witnessed_at: u64,
    /// `0x` hex `r || s || v`.
    pub signature: String,
}

impl WitnessAck {
    /// EIP-712 digest of the ack (what the witness signs).
    pub fn digest(&self) -> [u8; 32] {
        let mut s = Vec::with_capacity(12 * 32);
        s.extend_from_slice(&keccak256(SESSION_WITNESS_TYPE.as_bytes()));
        s.extend_from_slice(&u64_word(self.label.chain_id));
        s.extend_from_slice(&addr_word(&self.label.account));
        s.extend_from_slice(&u64_word(self.label.slot));
        s.extend_from_slice(&addr_word(&self.host));
        s.extend_from_slice(&addr_word(&self.notary));
        s.extend_from_slice(&u64_word(self.started_at));
        s.extend_from_slice(&u64_word(self.drand_round));
        s.extend_from_slice(&self.nonce);
        s.extend_from_slice(&self.share);
        s.extend_from_slice(&u64_word(self.count as u64));
        s.extend_from_slice(&u64_word(self.witnessed_at));
        eip712(&self.label, &keccak256(&s))
    }

    /// Fails unless the signature recovers to `witness`.
    pub fn verify_signature(&self) -> Result<()> {
        let signer = recover(&self.digest(), &parse_signature(&self.signature)?)?;
        if signer != self.witness {
            bail!(
                "ack signed by {}, not witness {}",
                hex0x(&signer),
                hex0x(&self.witness)
            );
        }
        Ok(())
    }

    /// Whether this ack answers `req` (label, host, notary, startedAt, round, nonce).
    pub fn answers(&self, req: &WitnessRequest) -> bool {
        self.label == req.request.label()
            && self.host == req.request.host
            && self.notary == req.notary
            && self.started_at == req.started_at
            && self.drand_round == req.drand_round
            && self.nonce == req.nonce
    }

    /// A quorum ack for `start` / `entropy` by `notary`: answers them with count 1.
    pub fn check_for(
        &self,
        start: &StartedSession,
        drand_round: u64,
        nonce: &[u8; 32],
        notary: &[u8; 20],
    ) -> Result<()> {
        if self.label != start.label
            || self.host != start.host
            || &self.notary != notary
            || self.started_at != start.started_at
            || self.drand_round != drand_round
            || &self.nonce != nonce
        {
            bail!(
                "ack of witness {} is for another start (label/host/notary/startedAt/round/nonce)",
                hex0x(&self.witness)
            );
        }
        if self.count != 1 {
            bail!(
                "witness {} counted {} requests for {} (a quorum ack must have count 1)",
                hex0x(&self.witness),
                self.count,
                self.label
            );
        }
        self.verify_signature()
    }
}

/// `keccak256(d_1 || ... || d_m)` over the acks' EIP-712 digests; the acks
/// must be in strictly ascending witness address order.
pub fn witness_digest(acks: &[WitnessAck]) -> Result<[u8; 32]> {
    let mut b = Vec::with_capacity(32 * acks.len());
    for (i, a) in acks.iter().enumerate() {
        if i > 0 && acks[i - 1].witness >= a.witness {
            bail!("acks must be in strictly ascending witness order");
        }
        b.extend_from_slice(&a.digest());
    }
    Ok(keccak256(&b))
}

/// EIP-712 digest of `SessionStartV3`.
pub fn start_v3_digest(
    started: &StartedSession,
    drand_round: u64,
    nonce: &[u8; 32],
    witness_digest: &[u8; 32],
) -> [u8; 32] {
    let mut s = Vec::with_capacity(9 * 32);
    s.extend_from_slice(&keccak256(SESSION_START_V3_TYPE.as_bytes()));
    s.extend_from_slice(&started.abi_encode());
    s.extend_from_slice(&u64_word(drand_round));
    s.extend_from_slice(nonce);
    s.extend_from_slice(witness_digest);
    eip712(&started.label, &keccak256(&s))
}

/// `sha256("GUARD-TOOL-SEED-v2" || drandSignature || nonce || share_1 || ... ||
/// share_m)` (acks in ascending witness order): the randomness the agent's
/// local deterministic tools may use (v1.3 replaces v1.2 L's seed). Neither
/// the notary nor the host knows it before the witnesses answered, and they
/// cannot ask again (the second request counts 2).
pub fn tool_seed(drand_signature: &[u8; 48], nonce: &[u8; 32], acks: &[WitnessAck]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TOOL_SEED_TAG);
    h.update(drand_signature);
    h.update(nonce);
    for a in acks {
        h.update(a.share);
    }
    h.finalize().into()
}

/// A witness's share secret, derived from its signing key:
/// `keccak256("GUARD-WITNESS-SECRET-v1" || secret key)`.
pub fn share_secret(secret_key: &[u8; 32]) -> [u8; 32] {
    let mut b = SECRET_TAG.to_vec();
    b.extend_from_slice(secret_key);
    keccak256(&b)
}

/// The witness's committed entropy for a label:
/// `keccak256(abi.encode(keccak256("GUARD-WITNESS-SHARE-v1"), secret, chainId, account, slot))`.
/// Deterministic per label, so asking again cannot change it (no grinding).
pub fn share(secret: &[u8; 32], label: &SessionLabel) -> [u8; 32] {
    let mut b = Vec::with_capacity(5 * 32);
    b.extend_from_slice(&keccak256(SHARE_TAG));
    b.extend_from_slice(secret);
    b.extend_from_slice(&u64_word(label.chain_id));
    b.extend_from_slice(&addr_word(&label.account));
    b.extend_from_slice(&u64_word(label.slot));
    keccak256(&b)
}

/// The v1.3 part of a notary's start (log line, feed, GRD1 reply, the
/// prover's SessionStart file): the quorum acks, their digest and the
/// notary's `SessionStartV3` signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessedStart {
    pub witnesses: Vec<WitnessAck>,
    #[serde(with = "hex_bytes")]
    pub witness_digest: [u8; 32],
    /// `0x` hex `r || s || v` over `SessionStartV3`.
    pub signature_v3: String,
}

impl WitnessedStart {
    /// The notary's side: sign `SessionStartV3` over `acks` (sorted here).
    pub fn sign(
        signer: &SessionSigner,
        started: &StartedSession,
        entropy: &SessionEntropy,
        mut acks: Vec<WitnessAck>,
    ) -> Result<Self> {
        acks.sort_by_key(|a| a.witness);
        let wd = witness_digest(&acks)?;
        let sig = signer.sign_digest(&start_v3_digest(
            started,
            entropy.drand_round,
            &entropy.nonce,
            &wd,
        ))?;
        Ok(Self {
            witnesses: acks,
            witness_digest: wd,
            signature_v3: hex0x(&sig),
        })
    }

    /// The v3 digest of this start.
    pub fn start_digest(&self, started: &StartedSession, entropy: &SessionEntropy) -> [u8; 32] {
        start_v3_digest(
            started,
            entropy.drand_round,
            &entropy.nonce,
            &self.witness_digest,
        )
    }

    /// Everything that needs no chain: the v3 signature is `notary`'s, every
    /// ack is a count-1 ack for this start signed by its witness, sorted, and
    /// `witnessDigest` is theirs. Returns the number of acks. (Membership in
    /// the account's witness set and the threshold need `witnessPolicy()`.)
    pub fn check(
        &self,
        started: &StartedSession,
        entropy: &SessionEntropy,
        notary: &[u8; 20],
    ) -> Result<usize> {
        let signer = recover(
            &self.start_digest(started, entropy),
            &parse_signature(&self.signature_v3)?,
        )
        .context("SessionStartV3 signature")?;
        if &signer != notary {
            bail!(
                "SessionStartV3 signed by {}, not the notary {}",
                hex0x(&signer),
                hex0x(notary)
            );
        }
        for a in &self.witnesses {
            a.check_for(started, entropy.drand_round, &entropy.nonce, notary)?;
        }
        let wd = witness_digest(&self.witnesses)?;
        if wd != self.witness_digest {
            bail!(
                "witnessDigest {} is not the digest {} of the acks",
                hex0x(&self.witness_digest),
                hex0x(&wd)
            );
        }
        Ok(self.witnesses.len())
    }

    /// [`Self::check`] plus the account's policy: at least `k` acks, all
    /// from the witness set.
    pub fn check_policy(
        &self,
        started: &StartedSession,
        entropy: &SessionEntropy,
        notary: &[u8; 20],
        policy: &WitnessPolicy,
    ) -> Result<()> {
        let m = self.check(started, entropy, notary)?;
        for a in &self.witnesses {
            if !policy.contains(&a.witness) {
                bail!("{} is not in the account's witness set", hex0x(&a.witness));
            }
        }
        if m < policy.threshold as usize {
            bail!(
                "{m} witness acks, the account requires {}",
                policy.threshold
            );
        }
        Ok(())
    }

    /// The tool seed of this start.
    pub fn tool_seed(&self, entropy: &SessionEntropy) -> [u8; 32] {
        tool_seed(&entropy.drand_signature, &entropy.nonce, &self.witnesses)
    }
}

// ================================================================ witness log

/// One fsync'ed JSON line per counted request.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum WitnessLine {
    #[serde(rename = "ack")]
    Ack(WitnessAck),
}

#[derive(Default)]
struct WitnessIndex {
    acks: Vec<WitnessAck>,
    by_label: HashMap<(u64, [u8; 20], u64), Vec<usize>>,
    by_account: HashMap<(u64, [u8; 20]), Vec<usize>>,
}

impl WitnessIndex {
    fn insert(&mut self, a: WitnessAck) {
        let i = self.acks.len();
        let l = a.label;
        self.by_label.entry(l.key()).or_default().push(i);
        self.by_account
            .entry((l.chain_id, l.account))
            .or_default()
            .push(i);
        self.acks.push(a);
    }

    fn count(&self, l: &SessionLabel) -> usize {
        self.by_label.get(&l.key()).map_or(0, Vec::len)
    }
}

struct WitnessWriter {
    file: File,
    len: u64,
    poisoned: bool,
}

/// The witness's append-only log of counted requests (SAFETY-CRITICAL like
/// the notary's session log: a rolled-back log lets a label count 1 twice,
/// which is witness equivocation, provable against the witness). One process
/// per log (`flock`); reloaded and signature-checked on start.
pub struct WitnessLog {
    path: PathBuf,
    witness: [u8; 20],
    writer: Mutex<WitnessWriter>,
    index: RwLock<WitnessIndex>,
}

impl WitnessLog {
    pub fn open(path: &Path, witness: [u8; 20]) -> Result<Self> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening witness log {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => bail!(
                "witness log {} is locked by another process (one witness per log)",
                path.display()
            ),
            Err(TryLockError::Error(e)) => {
                return Err(e).with_context(|| format!("locking {}", path.display()))
            }
        }
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        let keep = text.rfind('\n').map_or(0, |i| i + 1);
        if keep < text.len() {
            tracing::warn!(
                "witness log {}: dropping an unterminated last line",
                path.display()
            );
            file.set_len(keep as u64)?;
            file.sync_data()?;
        }
        file.seek(SeekFrom::End(0))?;
        let mut index = WitnessIndex::default();
        for (i, line) in text[..keep].split_terminator('\n').enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let at = format!("{}:{}", path.display(), i + 1);
            let WitnessLine::Ack(a) =
                serde_json::from_str(line).with_context(|| format!("{at}: malformed line"))?;
            if a.witness != witness {
                bail!("{at}: ack by {}, not this witness", hex0x(&a.witness));
            }
            a.verify_signature().with_context(|| at.clone())?;
            if a.count as usize != index.count(&a.label) + 1 {
                bail!("{at}: count {} out of sequence for {}", a.count, a.label);
            }
            index.insert(a);
        }
        Ok(Self {
            path: path.to_path_buf(),
            witness,
            writer: Mutex::new(WitnessWriter {
                file,
                len: keep as u64,
                poisoned: false,
            }),
            index: RwLock::new(index),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, WitnessIndex> {
        self.index.read().unwrap_or_else(|p| p.into_inner())
    }

    pub fn len(&self) -> usize {
        self.read().acks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Requests counted for `label`.
    pub fn count(&self, label: &SessionLabel) -> usize {
        self.read().count(label)
    }

    /// The acks for `label`, newest first.
    pub fn acks_for(&self, label: &SessionLabel) -> Vec<WitnessAck> {
        let g = self.read();
        g.by_label
            .get(&label.key())
            .map(|ix| ix.iter().rev().map(|&i| g.acks[i].clone()).collect())
            .unwrap_or_default()
    }

    /// The newest `limit` acks of `(chainId, account)`, newest first.
    pub fn recent(&self, chain_id: u64, account: &[u8; 20], limit: usize) -> Vec<WitnessAck> {
        let g = self.read();
        g.by_account
            .get(&(chain_id, *account))
            .map(|ix| {
                ix.iter()
                    .rev()
                    .take(limit.min(WITNESS_FEED_MAX))
                    .map(|&i| g.acks[i].clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Count `req` and sign its ack (or return the ack of an identical
    /// earlier request, counting nothing). Blocking (fsync).
    pub fn record(
        &self,
        req: &WitnessRequest,
        signer: &SessionSigner,
        secret: &[u8; 32],
        now: u64,
    ) -> Result<WitnessAck> {
        let mut w = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        if w.poisoned {
            bail!("witness log disabled after an fsync failure; restart the witness");
        }
        let label = req.request.label();
        if let Some(a) = self.acks_for(&label).into_iter().find(|a| a.answers(req)) {
            return Ok(a);
        }
        let count = u32::try_from(self.count(&label) + 1).context("counter overflow")?;
        let mut ack = WitnessAck {
            witness: self.witness,
            label,
            host: req.request.host,
            notary: req.notary,
            started_at: req.started_at,
            drand_round: req.drand_round,
            nonce: req.nonce,
            share: share(secret, &label),
            count,
            witnessed_at: now,
            signature: String::new(),
        };
        ack.signature = hex0x(&signer.sign_digest(&ack.digest())?);
        let mut line = serde_json::to_vec(&WitnessLine::Ack(ack.clone()))?;
        line.push(b'\n');
        let before = w.len;
        let res = w.file.write_all(&line).and_then(|_| w.file.sync_data());
        if let Err(e) = res {
            w.poisoned = true;
            let _ = w.file.set_len(before);
            return Err(e).context("appending to the witness log (stopped until restart)");
        }
        w.len = before + line.len() as u64;
        self.index
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(ack.clone());
        Ok(ack)
    }
}

// ================================================================ witness service

/// A witness: checks requests like the notary's admission does (without the
/// log pre-check: it never refuses to count a valid request), counts and signs.
pub struct Witness {
    pub log: Arc<WitnessLog>,
    pub signer: Arc<SessionSigner>,
    secret: [u8; 32],
    pub chain: Arc<dyn ChainView>,
    pub chain_id: u64,
    pub drand: ChainInfo,
    /// Refuse a round older than this at startedAt (seconds).
    pub max_round_age: u64,
    clock: fn() -> u64,
}

impl Witness {
    pub fn new(
        log: Arc<WitnessLog>,
        signer: Arc<SessionSigner>,
        secret: [u8; 32],
        chain: Arc<dyn ChainView>,
        chain_id: u64,
        drand: ChainInfo,
    ) -> Self {
        let max_round_age = super::drand::default_max_beacon_age(&drand).as_secs();
        Self {
            log,
            signer,
            secret,
            chain,
            chain_id,
            drand,
            max_round_age,
            clock: unix_now,
        }
    }

    pub fn with_max_round_age(mut self, secs: u64) -> Self {
        self.max_round_age = secs;
        self
    }

    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    /// Check `req`; on success count it and return the signed ack. A refusal
    /// counts nothing.
    pub async fn handle(&self, req: &WitnessRequest) -> Result<WitnessAck> {
        let now = (self.clock)();
        let r = &req.request;
        if r.chain_id != self.chain_id {
            bail!(
                "chainId {} is not the witness's chain {}",
                r.chain_id,
                self.chain_id
            );
        }
        if r.expiry < now || r.expiry > now + MAX_EXPIRY_AHEAD {
            bail!(
                "SessionRequest expiry {} outside [now, now + {MAX_EXPIRY_AHEAD}]",
                r.expiry
            );
        }
        r.verify_signature()
            .map_err(|e| anyhow!("bad SessionRequest signature: {e:#}"))?;
        if req.started_at.abs_diff(now) > WITNESS_MAX_SKEW {
            bail!(
                "startedAt {} is more than {WITNESS_MAX_SKEW} s from the witness's clock {now}",
                req.started_at
            );
        }
        let v = self.drand.verifier()?;
        v.verify(req.drand_round, &req.drand_signature)
            .map_err(|e| anyhow!("drand round {}: {e:#}", req.drand_round))?;
        let rt = v.round_time(req.drand_round);
        if rt > req.started_at + WITNESS_MAX_SKEW
            || req.started_at.saturating_sub(rt) > self.max_round_age
        {
            bail!(
                "drand round {} (time {rt}) is not fresh at startedAt {}",
                req.drand_round,
                req.started_at
            );
        }
        let block = self.chain.block_number().await?;
        let (policy, wpolicy, slot) = tokio::try_join!(
            self.chain.session_policy(&r.account, block),
            self.chain.witness_policy(&r.account, block),
            self.chain.slot_state(&r.account, block),
        )?;
        let policy =
            policy.with_context(|| format!("{} is not a GuardAccount", hex0x(&r.account)))?;
        if policy.session_notary != req.notary {
            bail!(
                "notary {} is not the account's sessionNotary {}",
                hex0x(&req.notary),
                hex0x(&policy.session_notary)
            );
        }
        if policy.session_host != r.host {
            bail!("host {} is not the account's sessionHost", hex0x(&r.host));
        }
        let wpolicy = wpolicy.unwrap_or_default();
        if !wpolicy.enabled() || !wpolicy.contains(&self.signer.address) {
            bail!(
                "this witness {} is not in the account's witness set",
                hex0x(&self.signer.address)
            );
        }
        if slot.paused {
            bail!("account is paused");
        }
        if slot.next_slot != r.slot {
            bail!(
                "slot {} is not the account's nextSlot {}",
                r.slot,
                slot.next_slot
            );
        }
        let (log, signer, secret, req2) = (
            self.log.clone(),
            self.signer.clone(),
            self.secret,
            req.clone(),
        );
        tokio::task::spawn_blocking(move || log.record(&req2, &signer, &secret, now))
            .await
            .map_err(|e| anyhow!("witness log task: {e}"))?
    }
}

/// `POST /v1/witness` answer.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessReply {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ack: Option<WitnessAck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ================================================================ notary side

/// The notary's connections to the witnesses it knows (`--witness ADDR=URL`).
pub struct WitnessClient {
    endpoints: HashMap<[u8; 20], String>,
    http: reqwest::Client,
    timeout: Duration,
}

impl WitnessClient {
    pub fn new(endpoints: HashMap<[u8; 20], String>, timeout: Duration) -> Result<Self> {
        Ok(Self {
            endpoints,
            http: reqwest::Client::builder()
                .no_proxy()
                .timeout(timeout)
                .build()
                .context("building the witness client")?,
            timeout,
        })
    }

    /// Parse `0xADDR=URL`.
    pub fn parse_endpoint(s: &str) -> Result<([u8; 20], String)> {
        let (a, u) = s
            .split_once('=')
            .with_context(|| format!("--witness '{s}': expected 0xADDRESS=URL"))?;
        Ok((
            super::parse_address(a)?,
            u.trim_end_matches('/').to_string(),
        ))
    }

    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    async fn ask(&self, url: &str, req: &WitnessRequest) -> Result<WitnessAck> {
        let r: WitnessReply = self
            .http
            .post(format!("{url}/v1/witness"))
            .json(req)
            .send()
            .await?
            .json()
            .await?;
        match (r.ok, r.ack) {
            (true, Some(a)) => Ok(a),
            _ => bail!("{}", r.error.unwrap_or_else(|| "refused".into())),
        }
    }

    /// Ask every witness of `policy` in parallel; return as soon as `k`
    /// valid count-1 acks for `req` are in (sorted by witness), or an error
    /// listing what each witness answered once that is impossible or the
    /// timeout passed.
    pub async fn collect(
        &self,
        policy: &WitnessPolicy,
        req: &WitnessRequest,
    ) -> std::result::Result<Vec<WitnessAck>, String> {
        use futures::stream::{FuturesUnordered, StreamExt};
        let k = policy.threshold as usize;
        let mut notes = Vec::new();
        let mut pending = FuturesUnordered::new();
        for w in &policy.witnesses {
            match self.endpoints.get(w) {
                Some(url) => {
                    let w = *w;
                    pending.push(async move { (w, self.ask(url, req).await) });
                }
                None => notes.push(format!("{}: no endpoint configured", hex0x(w))),
            }
        }
        let mut acks: Vec<WitnessAck> = Vec::new();
        let deadline = tokio::time::Instant::now() + self.timeout;
        while acks.len() < k && !pending.is_empty() {
            if acks.len() + pending.len() < k {
                break;
            }
            let next = tokio::time::timeout_at(deadline, pending.next()).await;
            let Ok(Some((w, res))) = next else {
                notes.push(format!("timed out after {} ms", self.timeout.as_millis()));
                break;
            };
            match res {
                Ok(a) if a.witness == w && a.answers(req) => match a.verify_signature() {
                    Ok(()) if a.count == 1 => acks.push(a),
                    Ok(()) => notes.push(format!("{}: count {}", hex0x(&w), a.count)),
                    Err(e) => notes.push(format!("{}: {e:#}", hex0x(&w))),
                },
                Ok(_) => notes.push(format!("{}: ack for another request", hex0x(&w))),
                Err(e) => notes.push(format!("{}: {e:#}", hex0x(&w))),
            }
        }
        if acks.len() >= k {
            acks.sort_by_key(|a| a.witness);
            return Ok(acks);
        }
        Err(format!(
            "{NO_QUORUM}: {} of {k} acks with count 1 ({})",
            acks.len(),
            notes.join("; ")
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::tests::{vector_label, HOST_KEY, NOTARY_KEY};
    use super::*;

    pub(crate) const W_KEYS: [[u8; 32]; 3] = [[0x57; 32], [0x58; 32], [0x59; 32]];

    pub(crate) fn witnesses() -> Vec<SessionSigner> {
        let mut v: Vec<SessionSigner> = W_KEYS
            .iter()
            .map(|k| SessionSigner::new(k).unwrap())
            .collect();
        v.sort_by_key(|a| a.address);
        v
    }

    fn key_of(s: &SessionSigner) -> [u8; 32] {
        *W_KEYS
            .iter()
            .find(|k| SessionSigner::new(k).unwrap().address == s.address)
            .unwrap()
    }

    pub(crate) fn sign_ack(w: &SessionSigner, mut a: WitnessAck) -> WitnessAck {
        a.witness = w.address;
        a.signature = hex0x(&w.sign_digest(&a.digest()).unwrap());
        a
    }

    /// Spec v1.3 test vectors (guard docs/session-witness-spec.md; equal in
    /// guard test/SessionWitness.t.sol and guard-attester `witness` tests).
    #[test]
    fn v1_3_test_vectors() {
        let label = vector_label();
        let host = SessionSigner::new(&HOST_KEY).unwrap();
        let notary = SessionSigner::new(&NOTARY_KEY).unwrap();
        let started = StartedSession {
            label,
            host: host.address,
            started_at: 1_766_000_000,
        };
        let nonce = [0x6e; 32];
        let ws = witnesses();
        let acks: Vec<WitnessAck> = ws[..2]
            .iter()
            .map(|w| {
                sign_ack(
                    w,
                    WitnessAck {
                        witness: w.address,
                        label,
                        host: host.address,
                        notary: notary.address,
                        started_at: 1_766_000_000,
                        drand_round: 101,
                        nonce,
                        share: share(&share_secret(&key_of(w)), &label),
                        count: 1,
                        witnessed_at: 1_766_000_001,
                        signature: String::new(),
                    },
                )
            })
            .collect();
        for (w, a) in ws.iter().zip(&acks) {
            println!(
                "witness {} share {} ack digest {} sig {}",
                hex0x(&w.address),
                hex0x(&a.share),
                hex0x(&a.digest()),
                a.signature
            );
        }
        let wd = witness_digest(&acks).unwrap();
        let sd = start_v3_digest(&started, 101, &nonce, &wd);
        let ssig = notary.sign_digest(&sd).unwrap();
        println!("witnessDigest {}", hex0x(&wd));
        println!("SessionStartV3 digest {} sig {}", hex0x(&sd), hex0x(&ssig));
        assert_eq!(
            ws.iter().map(|w| hex0x(&w.address)).collect::<Vec<_>>(),
            [
                "0x3792a991e81f467ed89a2f7e60fb31b80df71908",
                "0x43516a6b55098d9c416a8f1d7096625c2b7b426c",
                "0x8b75db8a458f25a728dcbc237c10e89cea11d176"
            ]
        );
        assert_eq!(
            hex0x(&keccak256(SESSION_WITNESS_TYPE.as_bytes())),
            "0x970ced8c7eae6f0d87544d849f7ab6b64f7020d29ba6c5e725fbab9172cff88d"
        );
        assert_eq!(
            hex0x(&keccak256(SESSION_START_V3_TYPE.as_bytes())),
            "0x3ea9d98ed31f225aeee95274773c6b81b63792cdb046d3ef42da35e48ffe5c7f"
        );
        assert_eq!(
            hex0x(&acks[0].share),
            "0x6d2b1e0f2a0862eb8c29d12919f47482d6700558caa0fdab19502a48567d8505"
        );
        assert_eq!(
            hex0x(&acks[0].digest()),
            "0xf336d4e72c075abb119d55d2eb0138d399fb03294a2e5011b9793c6c80caa61a"
        );
        assert_eq!(acks[0].signature, "0x7289ee6aaa35207ec1feeebe58ebcc1d8a39589c397acb4776cad273d30fac6e715216ce9799e98935dd04b82c457da44cd2cc702751b6324e064aa7ef95b0781b");
        assert_eq!(
            hex0x(&wd),
            "0x4d804e9d56bbe2f56b9613bd0c2504233bec77105205db67fb547909c34978f5"
        );
        assert_eq!(
            hex0x(&sd),
            "0x3c74c319f864ab6b6f15006bbd524d80c7fdb5cdbd3c857777a4be6774355e7a"
        );
        assert_eq!(hex0x(&ssig), "0xce13f83ef06e1e1bc64063f95523c10211f53a37f7d3e6dd665ffd0eb396cbce1f9db23b7c0557f10f14f85d49379a590fc2675fa608e34e4341df6ec225daee1c");

        // The local test beacon's round 101 (v1.2 vectors) gives the tool seed.
        let local = super::super::LocalBeacon::new(
            &super::super::drand::LOCAL_TEST_SECRET,
            1_765_999_700,
            3,
        )
        .unwrap();
        let b = local.latest_at(1_766_000_000).unwrap();
        let v = b.verify(&local.info.verifier().unwrap()).unwrap();
        let entropy = SessionEntropy::new(&v, nonce, &started);
        let seed = tool_seed(&entropy.drand_signature, &nonce, &acks);
        println!(
            "drand round 101 sig {} tool seed {}",
            hex0x(&entropy.drand_signature),
            hex0x(&seed)
        );
        assert_eq!(hex0x(&seed), PINNED_TOOL_SEED);

        // The whole bundle checks, against a 2-of-3 policy too.
        let wsd = WitnessedStart::sign(&notary, &started, &entropy, acks.clone()).unwrap();
        assert_eq!(wsd.witness_digest, wd);
        assert_eq!(wsd.signature_v3, hex0x(&ssig));
        let policy = WitnessPolicy {
            witnesses: ws.iter().map(|w| w.address).collect(),
            threshold: 2,
        };
        wsd.check_policy(&started, &entropy, &notary.address, &policy)
            .unwrap();
        let strict = WitnessPolicy {
            threshold: 3,
            ..policy.clone()
        };
        assert!(wsd
            .check_policy(&started, &entropy, &notary.address, &strict)
            .is_err());
        // A count-2 ack, a re-ordered set, another notary: refused.
        let mut bad = wsd.clone();
        bad.witnesses[1] = sign_ack(
            &ws[1],
            WitnessAck {
                count: 2,
                ..acks[1].clone()
            },
        );
        assert!(bad.check(&started, &entropy, &notary.address).is_err());
        let mut bad = wsd.clone();
        bad.witnesses.swap(0, 1);
        assert!(bad.check(&started, &entropy, &notary.address).is_err());
        assert!(wsd.check(&started, &entropy, &host.address).is_err());
        // JSON round trip (camelCase, flattened label).
        let j = serde_json::to_string(&wsd).unwrap();
        assert!(j.contains(r#""witnessDigest":"0x4d80"#) && j.contains(r#""chainId":31337"#));
        assert_eq!(serde_json::from_str::<WitnessedStart>(&j).unwrap(), wsd);
    }

    const PINNED_TOOL_SEED: &str =
        "0x21050783b49dcb9dff30469e799ad4c3e194acba1d7b79911baa1a59b4e020fc";

    #[test]
    fn decode_witness_policy_abi() {
        let mut b = Vec::new();
        b.extend_from_slice(&u64_word(64));
        b.extend_from_slice(&u64_word(2));
        b.extend_from_slice(&u64_word(3));
        for i in 1..=3u8 {
            b.extend_from_slice(&addr_word(&[i; 20]));
        }
        let p = decode_witness_policy(&b).unwrap();
        assert_eq!(p.threshold, 2);
        assert_eq!(p.witnesses, vec![[1; 20], [2; 20], [3; 20]]);
        assert!(decode_witness_policy(&b[..5 * 32]).is_err());
        let mut big = b.clone();
        big[63] = 0;
        big[62] = 1; // threshold 256
        assert!(decode_witness_policy(&big).is_err());
        // Disabled: empty array.
        let mut e = Vec::new();
        e.extend_from_slice(&u64_word(64));
        e.extend_from_slice(&u64_word(0));
        e.extend_from_slice(&u64_word(0));
        assert!(!decode_witness_policy(&e).unwrap().enabled());
    }

    fn tmp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "guard-witness-{name}-{}-{}.jsonl",
            std::process::id(),
            unix_now()
        ))
    }

    pub(crate) fn request(
        slot: u64,
        started_at: u64,
        round: u64,
        nonce: [u8; 32],
    ) -> WitnessRequest {
        let host = SessionSigner::new(&HOST_KEY).unwrap();
        let mut label = vector_label();
        label.slot = slot;
        WitnessRequest {
            request: host.sign_request(&label, started_at + 120).unwrap(),
            notary: SessionSigner::new(&NOTARY_KEY).unwrap().address,
            started_at,
            drand_round: round,
            drand_signature: [0; 48],
            nonce,
        }
    }

    #[test]
    fn log_counts_replays_and_reloads() {
        let path = tmp("log");
        let w = &witnesses()[0];
        let secret = share_secret(&key_of(w));
        let log = WitnessLog::open(&path, w.address).unwrap();
        let r1 = request(7, 100, 5, [1; 32]);
        let a1 = log.record(&r1, w, &secret, 101).unwrap();
        assert_eq!(a1.count, 1);
        a1.verify_signature().unwrap();
        // Identical request: same ack, nothing counted.
        assert_eq!(log.record(&r1, w, &secret, 102).unwrap(), a1);
        // Another request for the label (other nonce): count 2, same share.
        let a2 = log
            .record(&request(7, 100, 5, [2; 32]), w, &secret, 103)
            .unwrap();
        assert_eq!((a2.count, a2.share), (2, a1.share));
        // Another label: count 1.
        assert_eq!(
            log.record(&request(8, 100, 5, [1; 32]), w, &secret, 104)
                .unwrap()
                .count,
            1
        );
        assert_eq!(
            log.acks_for(&r1.request.label()),
            vec![a2.clone(), a1.clone()]
        );
        assert_eq!(log.recent(31337, &r1.request.account, 10).len(), 3);
        // Locked against a second process; reloads after.
        assert!(WitnessLog::open(&path, w.address).is_err());
        drop(log);
        let log = WitnessLog::open(&path, w.address).unwrap();
        assert_eq!(log.count(&r1.request.label()), 2);
        assert_eq!(log.record(&r1, w, &secret, 105).unwrap(), a1);
        drop(log);
        // Another witness's key refuses this log.
        assert!(WitnessLog::open(&path, witnesses()[1].address).is_err());
        // An edited line (count changed) refuses to load.
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replacen("\"count\":2", "\"count\":1", 1)).unwrap();
        assert!(WitnessLog::open(&path, w.address).is_err());
        std::fs::remove_file(&path).ok();
    }
}
