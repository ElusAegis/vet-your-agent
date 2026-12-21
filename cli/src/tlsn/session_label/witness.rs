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
//! Only the account's notary can make a witness count: every request carries
//! the notary's EIP-712 `WitnessRequest` signature over the label, host,
//! notary, startedAt, drandRound and nonce, checked against the account's
//! `sessionNotary`. So a counted request, and any recount, is the notary's
//! (attributable); a replayer or a lone witness cannot produce one. A
//! witness never refuses to count a request that passes its checks (notary
//! and host signatures, the account's policy names this notary and host and
//! lists this witness, not paused, `slot == nextSlot`, a verified drand
//! round, startedAt within [`WITNESS_MAX_SKEW`] of its clock) until the
//! label has [`MAX_COUNTS_PER_LABEL`] counts: the counter is the evidence.
//! Repeating an identical notary-signed request (same host, notary,
//! startedAt, round and nonce) returns the same ack and counts nothing (a
//! notary's network retry, or a replay).
//!
//! Signatures are checked as ECDSA only (EOA notaries and witnesses): the
//! account accepts ERC-1271 contract signers on chain, these off-chain
//! checks do not.

use super::chain::{ChainView, SessionPolicy};
use super::drand::ChainInfo;
use super::{
    addr_hex, hex0x, hex_bytes, keccak256, parse_signature, recover, unix_now, SessionEntropy,
    SessionLabel, SessionRequest, SessionSigner, StartedSession, MAX_EXPIRY_AHEAD,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

pub const SESSION_WITNESS_TYPE: &str = "SessionWitness(uint256 chainId,address account,uint64 slot,address host,address notary,uint64 startedAt,uint64 drandRound,bytes32 nonce,bytes32 share,uint32 count,uint64 witnessedAt)";
pub const WITNESS_REQUEST_TYPE: &str = "WitnessRequest(uint256 chainId,address account,uint64 slot,address host,address notary,uint64 startedAt,uint64 drandRound,bytes32 nonce)";
pub const SESSION_START_V3_TYPE: &str = "SessionStartV3(uint256 chainId,address account,uint64 slot,address host,uint64 startedAt,uint64 drandRound,bytes32 nonce,bytes32 witnessDigest)";
/// A witness refuses (without counting) a request whose startedAt is more
/// than this many seconds from its clock. Same constant on chain.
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
/// A witness counts at most this many requests per label and refuses
/// (without counting) beyond: count 2 is already evidence, and the cap
/// bounds the log and the per-label feed.
pub const MAX_COUNTS_PER_LABEL: u32 = 16;
/// Reply body cap when the notary reads a witness's answer.
pub const MAX_REPLY_BYTES: usize = 8 * 1024;
/// How long a witness trusts its cached `sessionPolicy()` / `witnessPolicy()`
/// of an account for its pre-filter (the count itself is decided on a live
/// read at one block).
pub const WITNESS_POLICY_TTL: Duration = Duration::from_secs(3);
/// Policy reads a witness makes at once for its pre-filter (only requests
/// signed by an allowed notary cause them); when all are busy a request
/// waits up to [`WITNESS_SLOT_WAIT`] for one, then a stale cached policy is
/// used, or the request refused.
pub const WITNESS_POLICY_CONCURRENCY: usize = 16;
/// How long a request waits for a busy read (or request) slot before the
/// witness falls back or answers "busy".
pub const WITNESS_SLOT_WAIT: Duration = Duration::from_millis(500);
/// Policy cache entries kept at most, in each of the two maps (positive:
/// accounts that list this witness or that it has counted for; negative:
/// the rest). A full negative map is cleared; it never evicts a positive
/// entry.
pub const WITNESS_POLICY_CACHE_MAX: usize = 10_000;

/// How long after `max(startedAt, witnessedAt)` feeds withhold the
/// notary's request signature: `2 * WITNESS_MAX_SKEW`, so a witness whose
/// clock lags the feed's by up to [`WITNESS_MAX_SKEW`] (and still accepts
/// startedAt up to [`WITNESS_MAX_SKEW`] behind its own clock) can no longer
/// count the request when its signature appears.
pub const FEED_WITHHOLD_SECS: u64 = 2 * WITNESS_MAX_SKEW;

/// Whether a counted request is still replayable: until
/// `max(startedAt, witnessedAt) + 2 * WITNESS_MAX_SKEW`
/// ([`FEED_WITHHOLD_SECS`]) a witness (with a clock within
/// [`WITNESS_MAX_SKEW`] of this one) may still accept it, so feeds withhold
/// the notary's request signature until then (a failed attempt's request,
/// replayed by a feed reader to the witnesses the notary missed, would burn
/// their count 1).
pub fn replayable(a: &WitnessAck, now: u64) -> bool {
    now <= a.started_at.max(a.witnessed_at) + FEED_WITHHOLD_SECS
}

/// `a` as a feed shows it at `now`: the request signature withheld while
/// the request is [`replayable`].
pub fn for_feed(mut a: WitnessAck, now: u64) -> WitnessAck {
    if replayable(&a, now) {
        a.request_signature.clear();
    }
    a
}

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

/// EIP-712 digest of the notary-signed `WitnessRequest`.
pub fn witness_request_digest(
    label: &SessionLabel,
    host: &[u8; 20],
    notary: &[u8; 20],
    started_at: u64,
    drand_round: u64,
    nonce: &[u8; 32],
) -> [u8; 32] {
    let mut s = Vec::with_capacity(9 * 32);
    s.extend_from_slice(&keccak256(WITNESS_REQUEST_TYPE.as_bytes()));
    s.extend_from_slice(&u64_word(label.chain_id));
    s.extend_from_slice(&addr_word(&label.account));
    s.extend_from_slice(&u64_word(label.slot));
    s.extend_from_slice(&addr_word(host));
    s.extend_from_slice(&addr_word(notary));
    s.extend_from_slice(&u64_word(started_at));
    s.extend_from_slice(&u64_word(drand_round));
    s.extend_from_slice(nonce);
    eip712(label, &keccak256(&s))
}

/// What the notary sends a witness (`POST /v1/witness`): the host-signed
/// request, the values the notary fixed for this admission attempt, and the
/// notary's signature over them (`WitnessRequest`).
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
    /// `0x` hex `r || s || v` of `notary` over [`Self::digest`].
    pub notary_signature: String,
}

impl WitnessRequest {
    /// Build and sign (the notary's side).
    pub fn sign(
        signer: &SessionSigner,
        request: SessionRequest,
        started_at: u64,
        drand_round: u64,
        drand_signature: [u8; 48],
        nonce: [u8; 32],
    ) -> Result<Self> {
        let mut r = Self {
            request,
            notary: signer.address,
            started_at,
            drand_round,
            drand_signature,
            nonce,
            notary_signature: String::new(),
        };
        r.notary_signature = hex0x(&signer.sign_digest(&r.digest())?);
        Ok(r)
    }

    /// EIP-712 digest of the `WitnessRequest` (what the notary signs).
    pub fn digest(&self) -> [u8; 32] {
        witness_request_digest(
            &self.request.label(),
            &self.request.host,
            &self.notary,
            self.started_at,
            self.drand_round,
            &self.nonce,
        )
    }

    /// Fails unless `notary_signature` recovers to `notary`.
    pub fn verify_notary_signature(&self) -> Result<()> {
        let signer = recover(&self.digest(), &parse_signature(&self.notary_signature)?)?;
        if signer != self.notary {
            bail!(
                "witness request signed by {}, not the notary {}",
                hex0x(&signer),
                hex0x(&self.notary)
            );
        }
        Ok(())
    }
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
    /// The notary's `WitnessRequest` signature of the request this ack
    /// answers (not part of the ack's digest): feeds carry it so that a
    /// recount is provably the notary's (`reportWitnessRecount`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_signature: String,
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

    /// Whether `request_signature` is `notary`'s over the request this ack
    /// answers (and the ack names that notary).
    pub fn notary_signed(&self, notary: &[u8; 20]) -> bool {
        &self.notary == notary
            && parse_signature(&self.request_signature)
                .and_then(|sig| {
                    recover(
                        &witness_request_digest(
                            &self.label,
                            &self.host,
                            &self.notary,
                            self.started_at,
                            self.drand_round,
                            &self.nonce,
                        ),
                        &sig,
                    )
                })
                .is_ok_and(|s| &s == notary)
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
/// local deterministic tools may use (v1.3 replaces v1.2 L's seed). With an
/// honest notary and one honest quorum witness nobody knows it before the
/// witnesses answered. It is unpredictable, not unbiasable: a colluding
/// witness can choose its share (the derivation is not verifiable, not a
/// VRF) and the notary chooses the ack subset when more than k answer.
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
/// An honest witness's share is deterministic per label (asking again gives
/// the same share); nobody can verify that (not a VRF).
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

/// What makes two requests identical (an identical request gets the same
/// ack): the label and every value the notary signed.
type RequestKey = ((u64, [u8; 20], u64), [u8; 20], [u8; 20], u64, u64, [u8; 32]);

fn request_key(a: &WitnessAck) -> RequestKey {
    (
        a.label.key(),
        a.host,
        a.notary,
        a.started_at,
        a.drand_round,
        a.nonce,
    )
}

#[derive(Default)]
struct WitnessIndex {
    acks: Vec<WitnessAck>,
    by_label: HashMap<(u64, [u8; 20], u64), Vec<usize>>,
    by_account: HashMap<(u64, [u8; 20]), Vec<usize>>,
    by_request: HashMap<RequestKey, usize>,
}

impl WitnessIndex {
    fn insert(&mut self, a: WitnessAck) {
        let i = self.acks.len();
        let l = a.label;
        self.by_request.insert(request_key(&a), i);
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
        // Streamed line by line (the log is not held as text in memory).
        let mut index = WitnessIndex::default();
        let mut keep = 0u64;
        let mut reader = BufReader::new(&file);
        let mut buf = Vec::new();
        for i in 0usize.. {
            buf.clear();
            let n = reader.read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            if buf.last() != Some(&b'\n') {
                tracing::warn!(
                    "witness log {}: dropping an unterminated last line",
                    path.display()
                );
                break;
            }
            keep += n as u64;
            let line = std::str::from_utf8(&buf).context("witness log is not UTF-8")?;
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
        drop(reader);
        if file.metadata()?.len() > keep {
            file.set_len(keep)?;
            file.sync_data()?;
        }
        file.seek(SeekFrom::End(0))?;
        Ok(Self {
            path: path.to_path_buf(),
            witness,
            writer: Mutex::new(WitnessWriter {
                file,
                len: keep,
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

    /// Whether any request of `(chainId, account)` was counted.
    pub fn has_account(&self, chain_id: u64, account: &[u8; 20]) -> bool {
        self.read().by_account.contains_key(&(chain_id, *account))
    }

    /// Requests counted for `label`.
    pub fn count(&self, label: &SessionLabel) -> usize {
        self.read().count(label)
    }

    /// The acks for `label`, newest first (as logged, request signatures
    /// included).
    pub fn acks_for(&self, label: &SessionLabel) -> Vec<WitnessAck> {
        let g = self.read();
        g.by_label
            .get(&label.key())
            .map(|ix| ix.iter().rev().map(|&i| g.acks[i].clone()).collect())
            .unwrap_or_default()
    }

    /// The feed of `label` at `now`, newest first: [`Self::acks_for`] with
    /// the request signature of every still [`replayable`] request withheld.
    pub fn feed_for(&self, label: &SessionLabel, now: u64) -> Vec<WitnessAck> {
        self.acks_for(label)
            .into_iter()
            .map(|a| for_feed(a, now))
            .collect()
    }

    /// The newest `limit` acks of `(chainId, account)` as the feed shows them
    /// at `now` (see [`Self::feed_for`]), newest first.
    pub fn recent(
        &self,
        chain_id: u64,
        account: &[u8; 20],
        limit: usize,
        now: u64,
    ) -> Vec<WitnessAck> {
        let g = self.read();
        g.by_account
            .get(&(chain_id, *account))
            .map(|ix| {
                ix.iter()
                    .rev()
                    .take(limit.min(WITNESS_FEED_MAX))
                    .map(|&i| for_feed(g.acks[i].clone(), now))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The ack of a request identical to `req` (same label and every value
    /// the notary signed), if it was counted.
    pub fn counted(&self, req: &WitnessRequest) -> Option<WitnessAck> {
        let key = (
            req.request.label().key(),
            req.request.host,
            req.notary,
            req.started_at,
            req.drand_round,
            req.nonce,
        );
        let g = self.read();
        g.by_request.get(&key).map(|&i| g.acks[i].clone())
    }

    /// Count `req` and sign its ack (or return the ack of an identical
    /// earlier request, counting nothing). Refuses (counting nothing) once
    /// the label has [`MAX_COUNTS_PER_LABEL`] counts. O(1) in the log size
    /// besides the fsync. The caller has checked `req` (signatures, chain).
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
        let key = (
            label.key(),
            req.request.host,
            req.notary,
            req.started_at,
            req.drand_round,
            req.nonce,
        );
        let counted = {
            let g = self.read();
            if let Some(&i) = g.by_request.get(&key) {
                return Ok(g.acks[i].clone());
            }
            g.count(&label)
        };
        if counted >= MAX_COUNTS_PER_LABEL as usize {
            bail!(
                "{label} already has {counted} counted requests (the most a witness counts per label); not counting more"
            );
        }
        let count = counted as u32 + 1;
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
            request_signature: req.notary_signature.clone(),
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
    /// The notaries this witness serves (`None`: any). Checked right after
    /// the ECDSA recovery, before any RPC.
    notaries: Option<HashSet<[u8; 20]>>,
    /// Pre-filter cache.
    policies: Mutex<PolicyCache>,
    policy_ttl: Duration,
    /// Session label v1.4: the log of counted host-signed requests (None:
    /// v4 requests are refused).
    pub log_v4: Option<Arc<super::client_acks::ClientAckLog>>,
    /// Pre-filter policy reads in flight.
    policy_slots: Semaphore,
    slot_wait: Duration,
}

type CachedPolicy = (Instant, Option<SessionPolicy>, Option<WitnessPolicy>);

/// The pre-filter's policy cache: account -> (read at, sessionPolicy,
/// witnessPolicy), in two maps so that junk accounts (negative entries)
/// never evict the accounts this witness serves (positive entries: the
/// account's witness set lists this witness, or the log has counts for it).
struct PolicyCache {
    positive: HashMap<[u8; 20], CachedPolicy>,
    negative: HashMap<[u8; 20], CachedPolicy>,
    max: usize,
}

impl PolicyCache {
    fn new(max: usize) -> Self {
        Self {
            positive: HashMap::new(),
            negative: HashMap::new(),
            max: max.max(1),
        }
    }

    fn get(&self, account: &[u8; 20]) -> Option<CachedPolicy> {
        self.positive
            .get(account)
            .or_else(|| self.negative.get(account))
            .cloned()
    }

    fn insert(&mut self, account: [u8; 20], positive: bool, v: CachedPolicy) {
        if positive {
            self.negative.remove(&account);
            if self.positive.len() >= self.max && !self.positive.contains_key(&account) {
                // Only accounts that list this witness get here: drop the
                // oldest (rare; O(n)). With `--any-notary` (testing or an
                // open service) anyone can deploy such accounts, so served
                // accounts can churn here; with `--notary` only theirs can.
                if let Some(k) = self
                    .positive
                    .iter()
                    .min_by_key(|(_, (at, _, _))| *at)
                    .map(|(k, _)| *k)
                {
                    self.positive.remove(&k);
                }
            }
            self.positive.insert(account, v);
        } else {
            self.positive.remove(&account);
            if self.negative.len() >= self.max && !self.negative.contains_key(&account) {
                // Amortised O(1): one clear per `max` new junk accounts.
                self.negative.clear();
            }
            self.negative.insert(account, v);
        }
    }
}

/// What [`Witness::precheck`] found.
pub enum Precheck {
    /// An identical request was counted: its ack (nothing to do).
    Counted(Box<WitnessAck>),
    /// Signed by the account's notary and host (cached policy), this witness
    /// in the set: worth the drand check and the live reads
    /// ([`Witness::count`]).
    Candidate,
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
            notaries: None,
            policies: Mutex::new(PolicyCache::new(WITNESS_POLICY_CACHE_MAX)),
            policy_ttl: WITNESS_POLICY_TTL,
            log_v4: None,
            policy_slots: Semaphore::new(WITNESS_POLICY_CONCURRENCY),
            slot_wait: WITNESS_SLOT_WAIT,
        }
    }

    /// Serve only requests signed by one of `notaries` (guard-witness
    /// `--notary`); anything else is refused after the ECDSA recovery,
    /// before any RPC. Without it, any notary (`--any-notary`).
    pub fn with_notaries(mut self, notaries: impl IntoIterator<Item = [u8; 20]>) -> Self {
        self.notaries = Some(notaries.into_iter().collect());
        self
    }

    /// Keep at most `max` entries in each policy cache map.
    pub fn with_policy_cache_max(mut self, max: usize) -> Self {
        self.policies = Mutex::new(PolicyCache::new(max));
        self
    }

    /// Wait up to `d` for a busy policy-read slot (default
    /// [`WITNESS_SLOT_WAIT`]).
    pub fn with_slot_wait(mut self, d: Duration) -> Self {
        self.slot_wait = d;
        self
    }

    /// Cache policies for the pre-filter for `ttl` (zero: read every time).
    pub fn with_policy_ttl(mut self, ttl: Duration) -> Self {
        self.policy_ttl = ttl;
        self
    }

    pub fn with_max_round_age(mut self, secs: u64) -> Self {
        self.max_round_age = secs;
        self
    }

    /// Serve session label v1.4 (host-signed requests) with this log.
    pub fn with_log_v4(mut self, log: Arc<super::client_acks::ClientAckLog>) -> Self {
        self.log_v4 = Some(log);
        self
    }

    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    /// Check `req`; on success count it and return the signed ack. A refusal
    /// counts nothing. [`Self::precheck`], then [`Self::count`].
    pub async fn handle(&self, req: &WitnessRequest) -> Result<WitnessAck> {
        match self.precheck(req).await? {
            Precheck::Counted(a) => Ok(*a),
            Precheck::Candidate => self.count(req).await,
        }
    }

    /// The cheap checks, in order: chain, expiry, the host's and the
    /// notary's ECDSA signatures, the notary on this witness's allowlist
    /// ([`Self::with_notaries`]), startedAt within [`WITNESS_MAX_SKEW`]; an
    /// identical request already counted is answered from the log; then the
    /// account's CACHED policy ([`WITNESS_POLICY_TTL`]) must name this
    /// notary and host and list this witness. A request signed by any other
    /// key is refused here, before the drand (BLS) check and the slot reads,
    /// at the cost of at most one policy read per account per TTL (bounded:
    /// [`WITNESS_POLICY_CONCURRENCY`] in flight; when all are busy a request
    /// waits up to [`WITNESS_SLOT_WAIT`], then a stale cached policy is
    /// used, else the request is refused). A notary not on the allowlist
    /// causes no RPC at all. The cache only
    /// filters: [`Self::count`] decides on a live read. A root that changes
    /// its notary, host or witness set is refused here for up to the TTL.
    pub async fn precheck(&self, req: &WitnessRequest) -> Result<Precheck> {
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
        // Only the notary can make a witness count (checked against the
        // account's sessionNotary below): a replayed host request, or one
        // re-wrapped by anyone else, is refused here.
        req.verify_notary_signature()
            .map_err(|e| anyhow!("bad notary signature: {e:#}"))?;
        if let Some(allowed) = &self.notaries {
            if !allowed.contains(&req.notary) {
                bail!(
                    "notary {} is not one this witness serves (--notary)",
                    hex0x(&req.notary)
                );
            }
        }
        if req.started_at.abs_diff(now) > WITNESS_MAX_SKEW {
            bail!(
                "startedAt {} is more than {WITNESS_MAX_SKEW} s from the witness's clock {now}",
                req.started_at
            );
        }
        if let Some(a) = self.log.counted(req) {
            return Ok(Precheck::Counted(Box::new(a)));
        }
        let (policy, wpolicy) = self.cached_policy(r.chain_id, &r.account).await?;
        Self::check_policy(&self.signer.address, req, policy, wpolicy)?;
        Ok(Precheck::Candidate)
    }

    fn check_policy(
        me: &[u8; 20],
        req: &WitnessRequest,
        policy: Option<SessionPolicy>,
        wpolicy: Option<WitnessPolicy>,
    ) -> Result<()> {
        let r = &req.request;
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
        if !wpolicy.enabled() || !wpolicy.contains(me) {
            bail!(
                "this witness {} is not in the account's witness set",
                hex0x(me)
            );
        }
        Ok(())
    }

    /// The account's policies for the pre-filter: cached if fresh; else read
    /// (one block number, two eth_calls) once a read slot is free (waiting
    /// up to the slot wait); else the stale cached value; else refused.
    async fn cached_policy(
        &self,
        chain_id: u64,
        account: &[u8; 20],
    ) -> Result<(Option<SessionPolicy>, Option<WitnessPolicy>)> {
        let cached = self
            .policies
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(account);
        if let Some((at, p, w)) = &cached {
            if at.elapsed() < self.policy_ttl {
                return Ok((*p, w.clone()));
            }
        }
        let permit = match self.policy_slots.try_acquire() {
            Ok(p) => Some(p),
            Err(_) => tokio::time::timeout(self.slot_wait, self.policy_slots.acquire())
                .await
                .ok()
                .and_then(|r| r.ok()),
        };
        let Some(_permit) = permit else {
            return match cached {
                Some((_, p, w)) => Ok((p, w)),
                None => bail!("witness busy (policy reads), retry"),
            };
        };
        let block = self.chain.block_number().await?;
        let (p, w) = tokio::try_join!(
            self.chain.session_policy(account, block),
            self.chain.witness_policy(account, block),
        )?;
        if !self.policy_ttl.is_zero() {
            let me = &self.signer.address;
            let positive = w.as_ref().is_some_and(|w| w.enabled() && w.contains(me))
                || self.log.has_account(chain_id, account);
            self.policies
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(*account, positive, (Instant::now(), p, w.clone()));
        }
        Ok((p, w))
    }

    /// The expensive part, for a request that passed [`Self::precheck`]: the
    /// drand round (BLS) and, at one block, sessionPolicy(), witnessPolicy(),
    /// paused() and nextSlot(); then count and sign.
    pub async fn count(&self, req: &WitnessRequest) -> Result<WitnessAck> {
        let now = (self.clock)();
        let r = &req.request;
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
        Self::check_policy(&self.signer.address, req, policy, wpolicy)?;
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

impl Witness {
    /// Session label v1.4 (guard `docs/session-witness-v4.md`): check a
    /// host-signed `WitnessRequestV4`, count it per label and sign the ack.
    /// Cheap checks first (chain, the host's ECDSA signature, this witness
    /// among the targets); an identical request already counted is answered
    /// from the log (at any time); issuedAt within [`WITNESS_MAX_SKEW`]; then the CACHED
    /// policy (sessionHost, witness set) pre-filters; then the drand round
    /// (BLS, fresh at issuedAt) and, at one block, sessionPolicy(),
    /// witnessPolicy(), ackMode() == 1, paused() and nextSlot() decide.
    pub async fn handle_v4(
        &self,
        req: &super::client_acks::ClientAckRequest,
    ) -> Result<super::client_acks::ClientAck> {
        use super::client_acks::ACK_MODE_CLIENT;
        let log = self
            .log_v4
            .as_ref()
            .context("this witness does not serve session label v1.4 (no --log-v4)")?;
        let now = (self.clock)();
        let me = self.signer.address;
        if req.chain_id != self.chain_id {
            bail!(
                "chainId {} is not the witness's chain {}",
                req.chain_id,
                self.chain_id
            );
        }
        req.verify()
            .map_err(|e| anyhow!("bad WitnessRequestV4: {e:#}"))?;
        if !req.targets.contains(&me) {
            bail!(
                "this witness {} is not among the request's targets",
                hex0x(&me)
            );
        }
        // An identical request already counted gets its original ack at any
        // time (it counts nothing): a host that crashed after sending can
        // recover its acks. Only the host and the targets know the request
        // before the feeds publish it.
        if let Some(a) = log.counted(req) {
            return Ok(a);
        }
        if req.issued_at.abs_diff(now) > WITNESS_MAX_SKEW {
            bail!(
                "issuedAt {} is more than {WITNESS_MAX_SKEW} s from the witness's clock {now}",
                req.issued_at
            );
        }
        let check = |p: Option<SessionPolicy>, w: Option<WitnessPolicy>| -> Result<()> {
            let p = p.with_context(|| format!("{} is not a GuardAccount", hex0x(&req.account)))?;
            if p.session_host != req.host {
                bail!("host {} is not the account's sessionHost", hex0x(&req.host));
            }
            let w = w.unwrap_or_default();
            if !w.enabled() || !w.contains(&me) {
                bail!(
                    "this witness {} is not in the account's witness set",
                    hex0x(&me)
                );
            }
            if req.targets.len() < w.threshold as usize {
                bail!(
                    "{} targets, the account's threshold is {}",
                    req.targets.len(),
                    w.threshold
                );
            }
            if let Some(t) = req.targets.iter().find(|t| !w.contains(t)) {
                bail!("target {} is not in the account's witness set", hex0x(t));
            }
            Ok(())
        };
        let (p, w) = self.cached_policy(req.chain_id, &req.account).await?;
        check(p, w)?;
        let v = self.drand.verifier()?;
        v.verify(req.drand_round, &req.drand_signature)
            .map_err(|e| anyhow!("drand round {}: {e:#}", req.drand_round))?;
        let rt = v.round_time(req.drand_round);
        if rt > req.issued_at + WITNESS_MAX_SKEW
            || req.issued_at.saturating_sub(rt) > self.max_round_age
        {
            bail!(
                "drand round {} (time {rt}) is not fresh at issuedAt {}",
                req.drand_round,
                req.issued_at
            );
        }
        let block = self.chain.block_number().await?;
        let (p, w, slot, mode) = tokio::try_join!(
            self.chain.session_policy(&req.account, block),
            self.chain.witness_policy(&req.account, block),
            self.chain.slot_state(&req.account, block),
            self.chain.ack_mode(&req.account, block),
        )?;
        check(p, w)?;
        if mode != ACK_MODE_CLIENT {
            bail!("the account's ackMode() is {mode}, not client-bound acks ({ACK_MODE_CLIENT})");
        }
        if slot.paused {
            bail!("account is paused");
        }
        if slot.next_slot != req.slot {
            bail!(
                "slot {} is not the account's nextSlot {}",
                req.slot,
                slot.next_slot
            );
        }
        let (log, signer, secret, req2) =
            (log.clone(), self.signer.clone(), self.secret, req.clone());
        tokio::task::spawn_blocking(move || log.record(&req2, &signer, &secret, now))
            .await
            .map_err(|e| anyhow!("v4 witness log task: {e}"))?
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
        let mut resp = self
            .http
            .post(format!("{url}/v1/witness"))
            .json(req)
            .send()
            .await?;
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_REPLY_BYTES {
                bail!("witness reply larger than {MAX_REPLY_BYTES} bytes");
            }
        }
        let r: WitnessReply = serde_json::from_slice(&body).context("witness reply")?;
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
                        request_signature: String::new(),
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
        // The notary-signed WitnessRequest the acks answer.
        let rq = witness_request_digest(
            &label,
            &host.address,
            &notary.address,
            1_766_000_000,
            101,
            &nonce,
        );
        assert_eq!(
            hex0x(&rq),
            "0x2be0a76a2fda5cabb952f26f164eaf4e20e7a3eb77837c6b410a73b86ea66759"
        );
        assert_eq!(hex0x(&notary.sign_digest(&rq).unwrap()), "0x3a80c88a3d9762f35288d0879255d7bf01d7b5bfa522ba3f364a0641bd0c241d3993abd6b6e7de13c9b24988101037cbc2941d380fca08a29af81774d21adc601c");
        let mut signed = acks[0].clone();
        assert!(!signed.notary_signed(&notary.address));
        signed.request_signature = hex0x(&notary.sign_digest(&rq).unwrap());
        assert!(signed.notary_signed(&notary.address) && !signed.notary_signed(&host.address));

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
        WitnessRequest::sign(
            &SessionSigner::new(&NOTARY_KEY).unwrap(),
            host.sign_request(&label, started_at + 120).unwrap(),
            started_at,
            round,
            [0; 48],
            nonce,
        )
        .unwrap()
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
        assert_eq!(log.recent(31337, &r1.request.account, 10, 1000).len(), 3);
        // Locked against a second process; reloads after.
        assert!(WitnessLog::open(&path, w.address).is_err());
        drop(log);
        let log = WitnessLog::open(&path, w.address).unwrap();
        assert_eq!(log.count(&r1.request.label()), 2);
        assert_eq!(log.record(&r1, w, &secret, 105).unwrap(), a1);
        drop(log);
        // Another witness's key refuses this log.
        assert!(WitnessLog::open(&path, witnesses()[1].address).is_err());
        // An unterminated last line (a crash mid-append) is dropped on load.
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"{\"kind\":\"ack\"").unwrap();
        drop(f);
        let log = WitnessLog::open(&path, w.address).unwrap();
        assert_eq!(log.len(), 3);
        drop(log);
        // An edited line (count changed) refuses to load.
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replacen("\"count\":2", "\"count\":1", 1)).unwrap();
        assert!(WitnessLog::open(&path, w.address).is_err());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn log_caps_counts_per_label_and_keeps_the_notary_signature() {
        let path = tmp("cap");
        let w = &witnesses()[0];
        let secret = share_secret(&key_of(w));
        let notary = SessionSigner::new(&NOTARY_KEY).unwrap();
        let log = WitnessLog::open(&path, w.address).unwrap();
        for i in 1..=MAX_COUNTS_PER_LABEL {
            let r = request(7, 100 + i as u64, 5, [i as u8; 32]);
            let a = log.record(&r, w, &secret, 101).unwrap();
            assert_eq!(a.count, i);
            assert!(a.notary_signed(&notary.address));
        }
        let more = request(7, 200, 5, [0xee; 32]);
        let e = log.record(&more, w, &secret, 201).unwrap_err();
        assert!(format!("{e:#}").contains("not counting more"), "{e:#}");
        assert_eq!(
            log.count(&more.request.label()),
            MAX_COUNTS_PER_LABEL as usize
        );
        // A replay of a counted request still gets its ack; other labels count.
        assert_eq!(
            log.record(&request(7, 101, 5, [1; 32]), w, &secret, 300)
                .unwrap()
                .count,
            1
        );
        assert_eq!(
            log.record(&request(8, 101, 5, [1; 32]), w, &secret, 300)
                .unwrap()
                .count,
            1
        );
        drop(log);
        std::fs::remove_file(&path).ok();
    }

    /// L1: a feed withholds the notary's request signature while the request
    /// could still be counted somewhere (a failed attempt's request replayed
    /// to the witnesses the notary missed would burn their count 1).
    #[test]
    fn feed_withholds_fresh_acks_request_signature() {
        let path = tmp("feed");
        let w = &witnesses()[0];
        let secret = share_secret(&key_of(w));
        let log = WitnessLog::open(&path, w.address).unwrap();
        let r = request(7, 100, 5, [1; 32]);
        let a = log.record(&r, w, &secret, 103).unwrap();
        assert!(!a.request_signature.is_empty());
        let label = r.request.label();
        // Until max(startedAt, witnessedAt) + 2 * skew = 133: withheld (a
        // witness lagging this clock by up to the skew still accepts it).
        for now in [103, 110, 118, 133] {
            let f = log.feed_for(&label, now);
            assert_eq!(f.len(), 1);
            assert!(f[0].request_signature.is_empty(), "{now}");
            f[0].verify_signature().unwrap();
            assert!(log.recent(31337, &label.account, 10, now)[0]
                .request_signature
                .is_empty());
        }
        // After: shown (the request can no longer be counted).
        assert_eq!(log.feed_for(&label, 134)[0], a);
        assert_eq!(log.recent(31337, &label.account, 10, 134)[0], a);
        // A notary clock ahead of the witness: startedAt bounds it.
        let ahead = request(8, 130, 5, [2; 32]);
        let b = log.record(&ahead, w, &secret, 120).unwrap();
        assert!(replayable(&b, 160) && !replayable(&b, 161));
        drop(log);
        std::fs::remove_file(&path).ok();
    }

    /// M2: a request signed by any key but the account's notary is refused
    /// on the cached policy: no drand (BLS) check, no slot reads, and one
    /// policy read per account per TTL however many arrive; a replay of a
    /// counted request is answered from the log without RPC.
    #[tokio::test]
    async fn junk_key_requests_are_refused_before_rpc_and_bls() {
        use super::super::admission::tests::MockChain;
        use super::super::AccountState;
        const NOW: u64 = 1_766_000_000;
        let path = tmp("junk");
        let w = Arc::new(witnesses().swap_remove(0));
        let notary = SessionSigner::new(&NOTARY_KEY).unwrap();
        let host = SessionSigner::new(&HOST_KEY).unwrap();
        let chain = Arc::new(MockChain::default());
        *chain.state.lock().unwrap() = AccountState {
            session_notary: notary.address,
            session_host: host.address,
            next_slot: 7,
            ..Default::default()
        };
        *chain.witnesses.lock().unwrap() = Some(WitnessPolicy {
            witnesses: witnesses().iter().map(|s| s.address).collect(),
            threshold: 2,
        });
        let local =
            super::super::LocalBeacon::new(&super::super::drand::LOCAL_TEST_SECRET, NOW - 300, 3)
                .unwrap();
        let log = Arc::new(WitnessLog::open(&path, w.address).unwrap());
        let wit = Witness::new(
            log.clone(),
            w.clone(),
            share_secret(&key_of(&w)),
            chain.clone(),
            31337,
            local.info.clone(),
        )
        .with_clock(|| NOW);
        // Junk keys (a fresh one each time), garbage drand signature: refused
        // on the notary, never reaching drand or the slot reads.
        for i in 0..20u8 {
            let junk = SessionSigner::new(&[0x30 + i; 32]).unwrap();
            let r = WitnessRequest::sign(
                &junk,
                host.sign_request(&vector_label(), NOW + 120).unwrap(),
                NOW,
                100,
                [0; 48],
                [i; 32],
            )
            .unwrap();
            let e = wit.handle(&r).await.unwrap_err();
            assert!(format!("{e:#}").contains("sessionNotary"), "{e:#}");
        }
        // One block number and one sessionPolicy() for all 20; no slot state.
        assert_eq!(chain.calls(), [1, 1, 0]);
        assert!(log.is_empty());
        // The notary's request: drand is checked (garbage refused) before the
        // slot reads.
        let bad_round = request(7, NOW, 100, [1; 32]);
        let e = wit.handle(&bad_round).await.unwrap_err();
        assert!(format!("{e:#}").contains("drand round"), "{e:#}");
        assert_eq!(chain.calls(), [1, 1, 0]);
        // A good one is counted (live reads at one block).
        let b = local
            .latest_at(NOW)
            .unwrap()
            .verify(&local.info.verifier().unwrap())
            .unwrap();
        let good = WitnessRequest::sign(
            &notary,
            host.sign_request(&vector_label(), NOW + 120).unwrap(),
            NOW,
            b.round,
            b.signature,
            [2; 32],
        )
        .unwrap();
        let a = wit.handle(&good).await.unwrap();
        assert_eq!(a.count, 1);
        let after = chain.calls();
        assert_eq!(after[2], 1);
        // Its replay: the same ack, no RPC.
        assert_eq!(wit.handle(&good).await.unwrap(), a);
        assert_eq!(chain.calls(), after);
        drop(wit);
        drop(log);
        std::fs::remove_file(&path).ok();
    }

    const MOCK_NOW: u64 = 1_766_000_000;

    /// A witness (the first of [`witnesses`]) over a mock chain whose account
    /// names the test notary and host and lists the three witnesses.
    fn mock_witness(
        name: &str,
    ) -> (
        Arc<super::super::admission::tests::MockChain>,
        Witness,
        PathBuf,
    ) {
        use super::super::admission::tests::MockChain;
        use super::super::AccountState;
        let path = tmp(name);
        let w = Arc::new(witnesses().swap_remove(0));
        let chain = Arc::new(MockChain::default());
        *chain.state.lock().unwrap() = AccountState {
            session_notary: SessionSigner::new(&NOTARY_KEY).unwrap().address,
            session_host: SessionSigner::new(&HOST_KEY).unwrap().address,
            next_slot: 7,
            ..Default::default()
        };
        *chain.witnesses.lock().unwrap() = Some(WitnessPolicy {
            witnesses: witnesses().iter().map(|s| s.address).collect(),
            threshold: 2,
        });
        let local = super::super::LocalBeacon::new(
            &super::super::drand::LOCAL_TEST_SECRET,
            MOCK_NOW - 300,
            3,
        )
        .unwrap();
        let log = Arc::new(WitnessLog::open(&path, w.address).unwrap());
        let wit = Witness::new(
            log,
            w.clone(),
            share_secret(&key_of(&w)),
            chain.clone(),
            31337,
            local.info.clone(),
        )
        .with_clock(|| MOCK_NOW);
        (chain, wit, path)
    }

    /// v1.4: a counted request is answered with its original ack at any
    /// time (a host that crashed can recover its acks), a new one only
    /// within the skew; the feed shows a signed notice, not the ack, while
    /// the request is replayable.
    #[tokio::test]
    async fn v4_replay_returns_the_original_ack_after_the_skew() {
        use super::super::client_acks::{ClientAckLog, ClientAckRequest};
        fn later() -> u64 {
            MOCK_NOW + 100
        }
        let (chain, wit, path) = mock_witness("v4replay");
        *chain.ack_mode.lock().unwrap() = 1;
        let me = wit.signer.clone();
        let v4path = path.with_extension("v4.jsonl");
        std::fs::remove_file(&v4path).ok();
        let log = Arc::new(ClientAckLog::open(&v4path, me.address).unwrap());
        let wit = wit.with_log_v4(log.clone());
        let local = super::super::LocalBeacon::new(
            &super::super::drand::LOCAL_TEST_SECRET,
            MOCK_NOW - 300,
            3,
        )
        .unwrap();
        let b = local
            .latest_at(MOCK_NOW)
            .unwrap()
            .verify(&local.info.verifier().unwrap())
            .unwrap();
        let mut targets: Vec<[u8; 20]> = witnesses().iter().map(|s| s.address).collect();
        targets.sort();
        let host = SessionSigner::new(&HOST_KEY).unwrap();
        let sign = |nonce: u8, at: u64| {
            ClientAckRequest::sign(
                &host,
                &vector_label(),
                b.round,
                b.signature,
                [nonce; 32],
                targets.clone(),
                at,
            )
            .unwrap()
        };
        let r = sign(1, MOCK_NOW);
        let a = wit.handle_v4(&r).await.unwrap();
        assert_eq!(a.count, 1);
        let f = log.feed_for(&vector_label(), MOCK_NOW + 1, &me).unwrap();
        assert!(f.acks.is_empty() && f.notices.len() == 1);
        // Later (past the skew), over the same log.
        let (chain2, wit2, path2) = mock_witness("v4replay2");
        *chain2.ack_mode.lock().unwrap() = 1;
        let wit2 = wit2.with_log_v4(log.clone()).with_clock(later);
        assert_eq!(wit2.handle_v4(&r).await.unwrap(), a);
        let e = wit2.handle_v4(&sign(2, MOCK_NOW)).await.unwrap_err();
        assert!(format!("{e:#}").contains("issuedAt"), "{e:#}");
        assert_eq!(log.count(&vector_label()), 1);
        drop((wit, wit2, log));
        for p in [path, path2, v4path] {
            std::fs::remove_file(p).ok();
        }
    }

    /// The test notary's request for `account` (slot 7, junk drand).
    fn request_for(account: [u8; 20], nonce: u8) -> WitnessRequest {
        let host = SessionSigner::new(&HOST_KEY).unwrap();
        let mut label = vector_label();
        label.account = account;
        WitnessRequest::sign(
            &SessionSigner::new(&NOTARY_KEY).unwrap(),
            host.sign_request(&label, MOCK_NOW + 120).unwrap(),
            MOCK_NOW,
            100,
            [0; 48],
            [nonce; 32],
        )
        .unwrap()
    }

    /// N1(a): with a notary allowlist, a request signed by any other key
    /// (junk host and notary keys, random accounts) is refused right after
    /// the ECDSA recovery: no RPC at all, nothing cached.
    #[tokio::test]
    async fn notary_allowlist_refuses_before_any_rpc() {
        let (chain, wit, path) = mock_witness("allowlist");
        let notary = SessionSigner::new(&NOTARY_KEY).unwrap();
        let wit = wit.with_notaries([notary.address]);
        for i in 0..20u8 {
            let junk = SessionSigner::new(&[0x30 + i; 32]).unwrap();
            let host = SessionSigner::new(&[0x60 + i; 32]).unwrap();
            let mut label = vector_label();
            label.account = [i; 20];
            let r = WitnessRequest::sign(
                &junk,
                host.sign_request(&label, MOCK_NOW + 120).unwrap(),
                MOCK_NOW,
                100,
                [0; 48],
                [i; 32],
            )
            .unwrap();
            let e = wit.precheck(&r).await.err().unwrap();
            assert!(format!("{e:#}").contains("--notary"), "{e:#}");
        }
        assert_eq!(chain.calls(), [0, 0, 0]);
        {
            let c = wit.policies.lock().unwrap();
            assert!(c.positive.is_empty() && c.negative.is_empty());
        }
        // The allowed notary passes the pre-filter (one policy read).
        assert!(matches!(
            wit.precheck(&request(7, MOCK_NOW, 100, [1; 32])).await,
            Ok(Precheck::Candidate)
        ));
        assert_eq!(chain.calls(), [1, 1, 0]);
        drop(wit);
        std::fs::remove_file(&path).ok();
    }

    /// N1(b): accounts that list this witness are cached apart from the
    /// rest: a flood of other accounts fills and clears the negative map but
    /// never evicts them.
    #[tokio::test]
    async fn junk_accounts_never_evict_served_accounts() {
        let (chain, wit, path) = mock_witness("poscache");
        let honest = vector_label().account;
        *chain.witness_accounts.lock().unwrap() = Some(vec![honest]);
        let wit = wit
            .with_policy_cache_max(4)
            .with_policy_ttl(Duration::from_secs(3600));
        assert!(matches!(
            wit.precheck(&request(7, MOCK_NOW, 100, [1; 32])).await,
            Ok(Precheck::Candidate)
        ));
        for i in 0..20u8 {
            let e = wit.precheck(&request_for([0x40 + i; 20], i)).await.err();
            assert!(format!("{:#}", e.unwrap()).contains("witness set"));
        }
        {
            let c = wit.policies.lock().unwrap();
            assert_eq!(c.positive.len(), 1);
            assert!(c.negative.len() <= 4);
        }
        // The served account is still cached: no new read.
        let before = chain.calls();
        assert!(matches!(
            wit.precheck(&request(7, MOCK_NOW, 100, [2; 32])).await,
            Ok(Precheck::Candidate)
        ));
        assert_eq!(chain.calls(), before);
        drop(wit);
        std::fs::remove_file(&path).ok();
    }

    /// N1(c): a request waits (up to the slot wait) for a busy policy-read
    /// slot instead of being refused at once. Margins are wide so the test
    /// does not depend on scheduling: with a wait far longer than all the
    /// reads every request gets a slot; without waiting, reads that hold
    /// their slot far longer than spawning takes leave exactly the slots'
    /// worth admitted.
    #[tokio::test]
    async fn busy_policy_reads_wait_for_a_slot() {
        let n = 2 * WITNESS_POLICY_CONCURRENCY;
        let run = |wait: Duration, delay: Duration| async move {
            let (chain, wit, path) = mock_witness(&format!("slots{}", wait.as_millis()));
            *chain.delay.lock().unwrap() = delay;
            let wit = Arc::new(wit.with_policy_ttl(Duration::ZERO).with_slot_wait(wait));
            let r = request(7, MOCK_NOW, 100, [1; 32]);
            let mut tasks = Vec::new();
            for _ in 0..n {
                let (wit, r) = (wit.clone(), r.clone());
                tasks.push(tokio::spawn(async move { wit.precheck(&r).await.is_ok() }));
            }
            let mut ok = 0;
            for t in tasks {
                ok += t.await.unwrap() as usize;
            }
            drop(wit);
            std::fs::remove_file(&path).ok();
            ok
        };
        // Two rounds of short reads, a wait 100x longer: all admitted.
        assert_eq!(
            run(Duration::from_secs(10), Duration::from_millis(50)).await,
            n
        );
        // Without waiting, reads held for 1 s: the requests beyond the slots
        // are refused.
        assert_eq!(
            run(Duration::ZERO, Duration::from_secs(1)).await,
            WITNESS_POLICY_CONCURRENCY
        );
    }

    #[test]
    fn request_needs_the_notary_signature() {
        let r = request(7, 100, 5, [1; 32]);
        r.verify_notary_signature().unwrap();
        // The host's request re-wrapped by someone else (a replayer): refused.
        let other = SessionSigner::new(&[0x77; 32]).unwrap();
        let mut forged = WitnessRequest::sign(
            &other,
            r.request.clone(),
            r.started_at + 40,
            r.drand_round,
            r.drand_signature,
            [9; 32],
        )
        .unwrap();
        forged.notary = r.notary;
        assert!(forged.verify_notary_signature().is_err());
        // Any change to a signed value breaks it.
        let mut later = r.clone();
        later.started_at += 40;
        assert!(later.verify_notary_signature().is_err());
        let j = serde_json::to_string(&r).unwrap();
        assert!(j.contains("\"notarySignature\":\"0x"));
        assert_eq!(serde_json::from_str::<WitnessRequest>(&j).unwrap(), r);
    }
}
