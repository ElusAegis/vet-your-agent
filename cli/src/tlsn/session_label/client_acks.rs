//! GUARD session label v1.4: client-bound witness acks (guard
//! `docs/session-witness-v4.md`).
//!
//! The HOST (the prover) asks the witnesses itself, with a host-signed
//! EIP-712 `WitnessRequestV4` that names the drand round it uses, a fresh
//! 32-byte `attemptNonce`, the exact set of witnesses it asks (`targets`,
//! `|targets| >= k`) and its clock (`issuedAt`). Each target counts the
//! request per label like a v1.3 witness and signs a `SessionWitnessV4` ack.
//! The prover then derives the TLS client random from the round and ALL the
//! targets' acks:
//!
//! ```text
//! ackDigest     = keccak256(d_1 || ... || d_m)      d_i: EIP-712 digest of ack i, ascending witnesses
//! client_random = sha256("GUARD-TLS-CR-v4" || u64_be(drandRound) || drandSignature (48 B) || ackDigest
//!                        || abi.encode(chainId, account, slot, host))
//! ```
//!
//! The server signs client_random in its ServerKeyExchange (TLS 1.2), so the
//! ack set is fixed before any request byte is sent and cannot be swapped
//! afterwards. The notary runs plain TLSNotary (the prover sets the client
//! random through the vendored patch; the notary's only optional policy is
//! its replay cache, `crate::tlsn::replay`). Nobody but the host ever holds
//! the acks before the handshake, so nobody else can choose among them, and
//! the host cannot either: the set is exactly `targets`, all with one
//! `attemptNonce` and `count == 1`.

use super::drand::ChainInfo;
use super::witness::{share, WitnessPolicy, MAX_COUNTS_PER_LABEL, MAX_WITNESSES, WITNESS_MAX_SKEW};
use super::{
    addr_hex, hex0x, hex_bytes, keccak256, parse_address, parse_signature, recover, SessionLabel,
    SessionSigner,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::Duration;

pub const WITNESS_REQUEST_V4_TYPE: &str = "WitnessRequestV4(uint256 chainId,address account,uint64 slot,address host,uint64 drandRound,bytes32 attemptNonce,address[] targets,uint64 issuedAt)";
pub const SESSION_WITNESS_V4_TYPE: &str = "SessionWitnessV4(uint256 chainId,address account,uint64 slot,address host,uint64 drandRound,bytes32 attemptNonce,bytes32 targets,uint64 issuedAt,bytes32 share,uint32 count,uint64 witnessedAt)";
pub const ABANDON_SLOT_TYPE: &str =
    "AbandonSlot(uint256 chainId,address account,uint64 slot,address host)";
/// Domain tag of the v1.4 client random.
pub const CLIENT_RANDOM_V4_DOMAIN: &[u8] = b"GUARD-TLS-CR-v4";
/// Refusal prefix when the host did not get an ack from every target.
pub const NO_ACK_QUORUM: &str = "no client ack quorum";
/// Feeds withhold the host's request signature this long after
/// `max(issuedAt, witnessedAt)` (as v1.3: no witness within the skew still
/// accepts the request when it appears).
pub const FEED_WITHHOLD_SECS: u64 = 2 * WITNESS_MAX_SKEW;
/// How long the host waits for its targets.
pub const DEFAULT_ACK_TIMEOUT: Duration = Duration::from_secs(3);
/// File name prefix of the prover's saved ack bundle.
pub const BUNDLE_PREFIX: &str = "client-acks";
/// `ackMode()` of an account that uses v1.4.
pub const ACK_MODE_CLIENT: u8 = 1;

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

/// EIP-712 `address[]` encoding: `keccak256(word(t_1) || ... || word(t_m))`
/// (Solidity `keccak256(abi.encodePacked(targets))`).
pub fn targets_hash(targets: &[[u8; 20]]) -> [u8; 32] {
    let mut b = Vec::with_capacity(32 * targets.len());
    for t in targets {
        b.extend_from_slice(&addr_word(t));
    }
    keccak256(&b)
}

/// Fails unless `targets` is strictly ascending, non-empty and at most
/// [`MAX_WITNESSES`].
pub fn check_targets(targets: &[[u8; 20]]) -> Result<()> {
    if targets.is_empty() || targets.len() > MAX_WITNESSES {
        bail!("targets: {} witnesses (1..={MAX_WITNESSES})", targets.len());
    }
    if targets.windows(2).any(|w| w[0] >= w[1]) {
        bail!("targets must be strictly ascending");
    }
    Ok(())
}

mod addr_vec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[[u8; 20]], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(|a| super::hex0x(a)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 20]>, D::Error> {
        let v = Vec::<String>::deserialize(d)?;
        v.iter()
            .map(|s| super::parse_address(s).map_err(serde::de::Error::custom))
            .collect()
    }
}

/// The host's signed request (what a target counts, `POST /v1/witness/v4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientAckRequest {
    pub chain_id: u64,
    #[serde(with = "addr_hex")]
    pub account: [u8; 20],
    pub slot: u64,
    #[serde(with = "addr_hex")]
    pub host: [u8; 20],
    pub drand_round: u64,
    #[serde(with = "hex_bytes")]
    pub drand_signature: [u8; 48],
    #[serde(with = "hex_bytes")]
    pub attempt_nonce: [u8; 32],
    #[serde(with = "addr_vec")]
    pub targets: Vec<[u8; 20]>,
    pub issued_at: u64,
    /// `0x` hex `r || s || v` of `host` over [`Self::digest`].
    pub signature: String,
}

/// EIP-712 digest of `WitnessRequestV4`.
pub fn request_v4_digest(
    label: &SessionLabel,
    host: &[u8; 20],
    drand_round: u64,
    attempt_nonce: &[u8; 32],
    targets: &[u8; 32],
    issued_at: u64,
) -> [u8; 32] {
    let mut s = Vec::with_capacity(9 * 32);
    s.extend_from_slice(&keccak256(WITNESS_REQUEST_V4_TYPE.as_bytes()));
    s.extend_from_slice(&u64_word(label.chain_id));
    s.extend_from_slice(&addr_word(&label.account));
    s.extend_from_slice(&u64_word(label.slot));
    s.extend_from_slice(&addr_word(host));
    s.extend_from_slice(&u64_word(drand_round));
    s.extend_from_slice(attempt_nonce);
    s.extend_from_slice(targets);
    s.extend_from_slice(&u64_word(issued_at));
    eip712(label, &keccak256(&s))
}

impl ClientAckRequest {
    /// Build and sign (the host's side). `targets` is sorted here.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        host: &SessionSigner,
        label: &SessionLabel,
        drand_round: u64,
        drand_signature: [u8; 48],
        attempt_nonce: [u8; 32],
        mut targets: Vec<[u8; 20]>,
        issued_at: u64,
    ) -> Result<Self> {
        targets.sort();
        check_targets(&targets)?;
        let mut r = Self {
            chain_id: label.chain_id,
            account: label.account,
            slot: label.slot,
            host: host.address,
            drand_round,
            drand_signature,
            attempt_nonce,
            targets,
            issued_at,
            signature: String::new(),
        };
        r.signature = hex0x(&host.sign_digest(&r.digest())?);
        Ok(r)
    }

    pub fn label(&self) -> SessionLabel {
        SessionLabel {
            chain_id: self.chain_id,
            account: self.account,
            slot: self.slot,
        }
    }

    pub fn targets_hash(&self) -> [u8; 32] {
        targets_hash(&self.targets)
    }

    pub fn digest(&self) -> [u8; 32] {
        request_v4_digest(
            &self.label(),
            &self.host,
            self.drand_round,
            &self.attempt_nonce,
            &self.targets_hash(),
            self.issued_at,
        )
    }

    /// Fails unless the signature recovers to `host` and `targets` is well
    /// formed.
    pub fn verify(&self) -> Result<()> {
        check_targets(&self.targets)?;
        let signer = recover(&self.digest(), &parse_signature(&self.signature)?)?;
        if signer != self.host {
            bail!(
                "WitnessRequestV4 signed by {}, not host {}",
                hex0x(&signer),
                hex0x(&self.host)
            );
        }
        Ok(())
    }
}

/// A witness-signed `SessionWitnessV4`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientAck {
    #[serde(with = "addr_hex")]
    pub witness: [u8; 20],
    #[serde(flatten)]
    pub label: SessionLabel,
    #[serde(with = "addr_hex")]
    pub host: [u8; 20],
    pub drand_round: u64,
    #[serde(with = "hex_bytes")]
    pub attempt_nonce: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub targets: [u8; 32],
    pub issued_at: u64,
    #[serde(with = "hex_bytes")]
    pub share: [u8; 32],
    pub count: u32,
    pub witnessed_at: u64,
    /// `0x` hex `r || s || v`.
    pub signature: String,
    /// The host's `WitnessRequestV4` signature (not part of the ack's
    /// digest): feeds carry it, once the request can no longer be replayed,
    /// so a second attempt is provably the host's (`reportHostRecount`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host_signature: String,
}

impl ClientAck {
    pub fn digest(&self) -> [u8; 32] {
        let mut s = Vec::with_capacity(12 * 32);
        s.extend_from_slice(&keccak256(SESSION_WITNESS_V4_TYPE.as_bytes()));
        s.extend_from_slice(&u64_word(self.label.chain_id));
        s.extend_from_slice(&addr_word(&self.label.account));
        s.extend_from_slice(&u64_word(self.label.slot));
        s.extend_from_slice(&addr_word(&self.host));
        s.extend_from_slice(&u64_word(self.drand_round));
        s.extend_from_slice(&self.attempt_nonce);
        s.extend_from_slice(&self.targets);
        s.extend_from_slice(&u64_word(self.issued_at));
        s.extend_from_slice(&self.share);
        s.extend_from_slice(&u64_word(self.count as u64));
        s.extend_from_slice(&u64_word(self.witnessed_at));
        eip712(&self.label, &keccak256(&s))
    }

    pub fn verify_signature(&self) -> Result<()> {
        let signer = recover(&self.digest(), &parse_signature(&self.signature)?)?;
        if signer != self.witness {
            bail!(
                "v4 ack signed by {}, not witness {}",
                hex0x(&signer),
                hex0x(&self.witness)
            );
        }
        Ok(())
    }

    /// The digest of the request this ack answers.
    pub fn request_digest(&self) -> [u8; 32] {
        request_v4_digest(
            &self.label,
            &self.host,
            self.drand_round,
            &self.attempt_nonce,
            &self.targets,
            self.issued_at,
        )
    }

    /// Whether `host_signature` is `host`'s over the request this ack
    /// answers (and the ack names that host).
    pub fn host_signed(&self, host: &[u8; 20]) -> bool {
        &self.host == host
            && parse_signature(&self.host_signature)
                .and_then(|sig| recover(&self.request_digest(), &sig))
                .is_ok_and(|s| &s == host)
    }

    /// Whether this ack answers `req`.
    pub fn answers(&self, req: &ClientAckRequest) -> bool {
        self.label == req.label()
            && self.host == req.host
            && self.drand_round == req.drand_round
            && self.attempt_nonce == req.attempt_nonce
            && self.targets == req.targets_hash()
            && self.issued_at == req.issued_at
    }

    /// Whether the request is still replayable at `now` (feeds withhold the
    /// host's signature until then).
    pub fn replayable(&self, now: u64) -> bool {
        now <= self.issued_at.max(self.witnessed_at) + FEED_WITHHOLD_SECS
    }

    /// As a feed shows it at `now`.
    pub fn for_feed(mut self, now: u64) -> Self {
        if self.replayable(now) {
            self.host_signature.clear();
        }
        self
    }
}

/// `keccak256(d_1 || ... || d_m)` over acks in strictly ascending witness order.
pub fn ack_digest(acks: &[ClientAck]) -> Result<[u8; 32]> {
    let mut b = Vec::with_capacity(32 * acks.len());
    for (i, a) in acks.iter().enumerate() {
        if i > 0 && acks[i - 1].witness >= a.witness {
            bail!("acks must be in strictly ascending witness order");
        }
        b.extend_from_slice(&a.digest());
    }
    Ok(keccak256(&b))
}

/// The v1.4 TLS client random (module docs).
pub fn client_random_v4(
    label: &SessionLabel,
    host: &[u8; 20],
    drand_round: u64,
    drand_signature: &[u8; 48],
    ack_digest: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CLIENT_RANDOM_V4_DOMAIN);
    h.update(drand_round.to_be_bytes());
    h.update(drand_signature);
    h.update(ack_digest);
    h.update(u64_word(label.chain_id));
    h.update(addr_word(&label.account));
    h.update(u64_word(label.slot));
    h.update(addr_word(host));
    h.finalize().into()
}

/// EIP-712 digest of the host's `AbandonSlot` (on chain: `abandonSlot`).
pub fn abandon_digest(label: &SessionLabel, host: &[u8; 20]) -> [u8; 32] {
    let mut s = Vec::with_capacity(5 * 32);
    s.extend_from_slice(&keccak256(ABANDON_SLOT_TYPE.as_bytes()));
    s.extend_from_slice(&u64_word(label.chain_id));
    s.extend_from_slice(&addr_word(&label.account));
    s.extend_from_slice(&u64_word(label.slot));
    s.extend_from_slice(&addr_word(host));
    eip712(label, &keccak256(&s))
}

/// What the prover saves before the handshake and the attester checks
/// (`client-acks-<chainId>-<account>-<slot>.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientAckBundle {
    pub version: String,
    pub request: ClientAckRequest,
    /// Every target's ack, ascending.
    pub acks: Vec<ClientAck>,
    #[serde(with = "hex_bytes")]
    pub ack_digest: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub client_random: [u8; 32],
}

pub const BUNDLE_VERSION: &str = "guard.client-acks.v1";

impl ClientAckBundle {
    /// From a request and the targets' acks (sorted here); checks them.
    pub fn new(request: ClientAckRequest, mut acks: Vec<ClientAck>) -> Result<Self> {
        acks.sort_by_key(|a| a.witness);
        let ad = ack_digest(&acks)?;
        let cr = client_random_v4(
            &request.label(),
            &request.host,
            request.drand_round,
            &request.drand_signature,
            &ad,
        );
        let b = Self {
            version: BUNDLE_VERSION.into(),
            request,
            acks,
            ack_digest: ad,
            client_random: cr,
        };
        b.check_self()?;
        Ok(b)
    }

    pub fn file_name(label: &SessionLabel) -> String {
        format!(
            "{BUNDLE_PREFIX}-{}-{}-{}.json",
            label.chain_id,
            hex0x(&label.account),
            label.slot
        )
    }

    /// Everything that needs no chain and no drand: the host's signature;
    /// exactly one ack per target (same order), each answering the request
    /// with count 1 and a valid witness signature; the digest and client
    /// random recompute.
    pub fn check_self(&self) -> Result<()> {
        let r = &self.request;
        r.verify()?;
        if self.acks.len() != r.targets.len() {
            bail!(
                "{} acks for {} targets: every target's ack is used, none left out",
                self.acks.len(),
                r.targets.len()
            );
        }
        for (a, t) in self.acks.iter().zip(&r.targets) {
            if &a.witness != t {
                bail!(
                    "ack of {} where target {} was expected",
                    hex0x(&a.witness),
                    hex0x(t)
                );
            }
            if !a.answers(r) {
                bail!("ack of {} answers another request", hex0x(&a.witness));
            }
            if a.count != 1 {
                bail!(
                    "witness {} counted {} requests for {} (needs count 1)",
                    hex0x(&a.witness),
                    a.count,
                    r.label()
                );
            }
            a.verify_signature()?;
        }
        let ad = ack_digest(&self.acks)?;
        if ad != self.ack_digest {
            bail!("ackDigest {} != {}", hex0x(&self.ack_digest), hex0x(&ad));
        }
        let cr = client_random_v4(&r.label(), &r.host, r.drand_round, &r.drand_signature, &ad);
        if cr != self.client_random {
            bail!(
                "clientRandom {} is not the v4 derivation {}",
                hex0x(&self.client_random),
                hex0x(&cr)
            );
        }
        Ok(())
    }

    /// [`Self::check_self`] plus the account's witness policy: targets in
    /// the set, at least `k` of them.
    pub fn check_policy(&self, policy: &WitnessPolicy) -> Result<()> {
        self.check_self()?;
        if !policy.enabled() {
            bail!("the account has no witness policy");
        }
        if self.request.targets.len() < policy.threshold as usize {
            bail!(
                "{} targets, the account needs {}",
                self.request.targets.len(),
                policy.threshold
            );
        }
        for t in &self.request.targets {
            if !policy.contains(t) {
                bail!("target {} is not in the account's witness set", hex0x(t));
            }
        }
        Ok(())
    }

    /// Check the drand round; returns its time.
    pub fn verify_drand(&self, chain: &ChainInfo) -> Result<u64> {
        let v = chain.verifier()?;
        v.verify(self.request.drand_round, &self.request.drand_signature)?;
        Ok(v.round_time(self.request.drand_round))
    }

    /// Write into `dir`, fsync'ed (never overwriting: an existing file is
    /// moved aside).
    pub fn save(&self, dir: &Path) -> Result<PathBuf> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let name = Self::file_name(&self.request.label());
        let path = dir.join(&name);
        if path.exists() {
            let ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after 1970")
                .as_nanos();
            std::fs::rename(&path, dir.join(format!("{name}.replaced-{ns}")))?;
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("creating {}", path.display()))?;
        f.write_all(serde_json::to_string_pretty(self)?.as_bytes())?;
        f.sync_all()?;
        if let Ok(d) = File::open(dir) {
            d.sync_all().ok();
        }
        Ok(path)
    }
}

// ================================================================ witness log (v4)

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum Line {
    #[serde(rename = "ackV4")]
    Ack(ClientAck),
}

type LabelKey = (u64, [u8; 20], u64);

#[derive(Default)]
struct Index {
    acks: Vec<ClientAck>,
    by_label: HashMap<LabelKey, Vec<usize>>,
    by_request: HashMap<[u8; 32], usize>,
}

impl Index {
    fn insert(&mut self, a: ClientAck) {
        let i = self.acks.len();
        self.by_request.insert(a.request_digest(), i);
        self.by_label.entry(a.label.key()).or_default().push(i);
        self.acks.push(a);
    }

    fn count(&self, l: &SessionLabel) -> usize {
        self.by_label.get(&l.key()).map_or(0, Vec::len)
    }
}

/// A witness's append-only, fsync'ed log of counted v4 requests
/// (SAFETY-CRITICAL like the v1.3 log; separate file, one process per log).
pub struct ClientAckLog {
    path: PathBuf,
    witness: [u8; 20],
    writer: Mutex<(File, u64, bool)>,
    index: RwLock<Index>,
}

impl ClientAckLog {
    pub fn open(path: &Path, witness: [u8; 20]) -> Result<Self> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening v4 witness log {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                bail!(
                    "v4 witness log {} is locked by another process",
                    path.display()
                )
            }
            Err(TryLockError::Error(e)) => {
                return Err(e).with_context(|| format!("locking {}", path.display()))
            }
        }
        let mut index = Index::default();
        let mut keep = 0u64;
        let mut reader = BufReader::new(&file);
        let mut buf = Vec::new();
        for i in 0usize.. {
            buf.clear();
            let n = reader.read_until(b'\n', &mut buf)?;
            if n == 0 || buf.last() != Some(&b'\n') {
                break;
            }
            keep += n as u64;
            let line = std::str::from_utf8(&buf).context("v4 witness log is not UTF-8")?;
            if line.trim().is_empty() {
                continue;
            }
            let at = format!("{}:{}", path.display(), i + 1);
            let Line::Ack(a) =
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
            writer: Mutex::new((file, keep, false)),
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
        self.read().acks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn count(&self, label: &SessionLabel) -> usize {
        self.read().count(label)
    }

    /// The ack of an identical request (same digest), if counted.
    pub fn counted(&self, req: &ClientAckRequest) -> Option<ClientAck> {
        let g = self.read();
        g.by_request.get(&req.digest()).map(|&i| g.acks[i].clone())
    }

    /// The feed of `label` at `now`, newest first.
    pub fn feed_for(&self, label: &SessionLabel, now: u64) -> Vec<ClientAck> {
        let g = self.read();
        g.by_label
            .get(&label.key())
            .map(|ix| {
                ix.iter()
                    .rev()
                    .map(|&i| g.acks[i].clone().for_feed(now))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Count `req` and sign its ack, or return the ack of an identical
    /// earlier request. The caller has checked `req`.
    pub fn record(
        &self,
        req: &ClientAckRequest,
        signer: &SessionSigner,
        secret: &[u8; 32],
        now: u64,
    ) -> Result<ClientAck> {
        let mut w = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        if w.2 {
            bail!("v4 witness log disabled after an fsync failure; restart the witness");
        }
        let label = req.label();
        let counted = {
            let g = self.read();
            if let Some(&i) = g.by_request.get(&req.digest()) {
                return Ok(g.acks[i].clone());
            }
            g.count(&label)
        };
        if counted >= MAX_COUNTS_PER_LABEL as usize {
            bail!("{label} already has {counted} counted v4 requests; not counting more");
        }
        let mut ack = ClientAck {
            witness: self.witness,
            label,
            host: req.host,
            drand_round: req.drand_round,
            attempt_nonce: req.attempt_nonce,
            targets: req.targets_hash(),
            issued_at: req.issued_at,
            share: share(secret, &label),
            count: counted as u32 + 1,
            witnessed_at: now,
            signature: String::new(),
            host_signature: req.signature.clone(),
        };
        ack.signature = hex0x(&signer.sign_digest(&ack.digest())?);
        let mut line = serde_json::to_vec(&Line::Ack(ack.clone()))?;
        line.push(b'\n');
        let before = w.1;
        if let Err(e) = w.0.write_all(&line).and_then(|_| w.0.sync_data()) {
            w.2 = true;
            let _ = w.0.set_len(before);
            return Err(e).context("appending to the v4 witness log (stopped until restart)");
        }
        w.1 = before + line.len() as u64;
        self.index
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(ack.clone());
        Ok(ack)
    }
}

// ================================================================ host side

/// `POST /v1/witness/v4` answer.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientAckReply {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ack: Option<ClientAck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `GET /v1/witness/v4/<chainId>/<account>/<slot>` answer.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientAckFeed {
    pub acks: Vec<ClientAck>,
}

/// The host's connections to the witnesses (`0xADDR=URL`).
pub struct ClientAckClient {
    pub endpoints: HashMap<[u8; 20], String>,
    http: reqwest::Client,
    timeout: Duration,
}

impl ClientAckClient {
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

    /// Parse `0xADDR=URL` entries.
    pub fn parse_endpoints(list: &[String]) -> Result<HashMap<[u8; 20], String>> {
        list.iter()
            .map(|s| {
                let (a, u) = s
                    .split_once('=')
                    .with_context(|| format!("witness '{s}': expected 0xADDRESS=URL"))?;
                Ok((parse_address(a)?, u.trim_end_matches('/').to_string()))
            })
            .collect()
    }

    /// The `k` lowest-address witnesses of `policy` that have an endpoint and
    /// answer `GET /v1/stats` within the timeout (checked in parallel): the
    /// targets of an attempt. Probing counts nothing.
    pub async fn choose_targets(&self, policy: &WitnessPolicy) -> Result<Vec<[u8; 20]>> {
        let k = policy.threshold as usize;
        let mut live = Vec::new();
        let probes = policy.witnesses.iter().filter_map(|w| {
            self.endpoints.get(w).map(|u| {
                let (w, u) = (*w, u.clone());
                async move {
                    let ok = self
                        .http
                        .get(format!("{u}/v1/stats"))
                        .send()
                        .await
                        .is_ok_and(|r| r.status().is_success());
                    (w, ok)
                }
            })
        });
        for (w, ok) in futures::future::join_all(probes).await {
            if ok {
                live.push(w);
            }
        }
        live.sort();
        if live.len() < k {
            bail!(
                "{NO_ACK_QUORUM}: only {} of the account's witnesses answer (need {k}); nothing was asked",
                live.len()
            );
        }
        live.truncate(k);
        Ok(live)
    }

    async fn ask(&self, url: &str, req: &ClientAckRequest) -> Result<ClientAck> {
        let r: ClientAckReply = self
            .http
            .post(format!("{url}/v1/witness/v4"))
            .json(req)
            .send()
            .await?
            .json()
            .await
            .context("witness reply")?;
        match (r.ok, r.ack) {
            (true, Some(a)) => Ok(a),
            _ => bail!("{}", r.error.unwrap_or_else(|| "refused".into())),
        }
    }

    /// Ask every target in parallel; Ok only with a valid count-1 ack from
    /// EVERY target (ascending). An error lists what each answered: the
    /// attempt is then incomplete and the host must not retry the slot (it
    /// abandons it, see the spec).
    pub async fn collect(&self, req: &ClientAckRequest) -> Result<Vec<ClientAck>> {
        let futs = req.targets.iter().map(|t| {
            let t = *t;
            let url = self.endpoints.get(&t).cloned();
            async move {
                let res = match url {
                    None => Err(anyhow!("no endpoint configured")),
                    Some(u) => tokio::time::timeout(self.timeout, self.ask(&u, req))
                        .await
                        .unwrap_or_else(|_| Err(anyhow!("timed out"))),
                };
                (t, res)
            }
        });
        let mut acks = Vec::new();
        let mut notes = Vec::new();
        for (t, res) in futures::future::join_all(futs).await {
            match res {
                Ok(a) if a.witness == t && a.answers(req) => match a.verify_signature() {
                    Ok(()) if a.count == 1 => acks.push(a),
                    Ok(()) => notes.push(format!("{}: count {}", hex0x(&t), a.count)),
                    Err(e) => notes.push(format!("{}: {e:#}", hex0x(&t))),
                },
                Ok(_) => notes.push(format!("{}: ack for another request", hex0x(&t))),
                Err(e) => notes.push(format!("{}: {e:#}", hex0x(&t))),
            }
        }
        if !notes.is_empty() {
            bail!(
                "{NO_ACK_QUORUM}: {} of {} targets acked with count 1 ({})",
                acks.len(),
                req.targets.len(),
                notes.join("; ")
            );
        }
        acks.sort_by_key(|a| a.witness);
        Ok(acks)
    }

    /// A target's feed for `label` (what an attester and the host read).
    pub async fn feed(&self, witness: &[u8; 20], label: &SessionLabel) -> Result<Vec<ClientAck>> {
        let url = self
            .endpoints
            .get(witness)
            .with_context(|| format!("no endpoint for {}", hex0x(witness)))?;
        let f: ClientAckFeed = self
            .http
            .get(format!(
                "{url}/v1/witness/v4/{}/{}/{}",
                label.chain_id,
                hex0x(&label.account),
                label.slot
            ))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(f.acks)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::tests::{vector_label, HOST_KEY};
    use super::super::witness::share_secret;
    use super::*;

    const W_KEYS: [[u8; 32]; 3] = [[0x57; 32], [0x58; 32], [0x59; 32]];
    const DRAND_SIG: &str = "95809d077645e4e944ca0bab97671ac5301e9d9a2d10e1ed2e26dcb2641b9477db759f740442014396889a35ee724a93";

    fn signers() -> Vec<([u8; 32], SessionSigner)> {
        let mut v: Vec<_> = W_KEYS
            .iter()
            .map(|k| (*k, SessionSigner::new(k).unwrap()))
            .collect();
        v.sort_by_key(|(_, s)| s.address);
        v
    }

    pub(crate) fn vector_bundle() -> ClientAckBundle {
        let label = vector_label();
        let host = SessionSigner::new(&HOST_KEY).unwrap();
        let ws = signers();
        let targets: Vec<[u8; 20]> = ws[..2].iter().map(|(_, s)| s.address).collect();
        let sig: [u8; 48] = hex::decode(DRAND_SIG).unwrap().try_into().unwrap();
        let req =
            ClientAckRequest::sign(&host, &label, 101, sig, [0x6e; 32], targets, 1_766_000_000)
                .unwrap();
        let acks = ws[..2]
            .iter()
            .map(|(k, s)| {
                let mut a = ClientAck {
                    witness: s.address,
                    label,
                    host: host.address,
                    drand_round: 101,
                    attempt_nonce: [0x6e; 32],
                    targets: req.targets_hash(),
                    issued_at: 1_766_000_000,
                    share: share(&share_secret(k), &label),
                    count: 1,
                    witnessed_at: 1_766_000_001,
                    signature: String::new(),
                    host_signature: String::new(),
                };
                a.signature = hex0x(&s.sign_digest(&a.digest()).unwrap());
                a
            })
            .collect();
        ClientAckBundle::new(req, acks).unwrap()
    }

    /// Spec v1.4 test vectors (guard docs/session-witness-v4.md; equal in
    /// guard test/ClientAcks.t.sol and guard-attester `client_acks` tests).
    #[test]
    fn v1_4_test_vectors() {
        let b = vector_bundle();
        let host = SessionSigner::new(&HOST_KEY).unwrap();
        println!(
            "requestTypehash {}",
            hex0x(&keccak256(WITNESS_REQUEST_V4_TYPE.as_bytes()))
        );
        println!(
            "ackTypehash {}",
            hex0x(&keccak256(SESSION_WITNESS_V4_TYPE.as_bytes()))
        );
        println!(
            "abandonTypehash {}",
            hex0x(&keccak256(ABANDON_SLOT_TYPE.as_bytes()))
        );
        println!("targets {}", hex0x(&b.request.targets_hash()));
        println!("request digest {}", hex0x(&b.request.digest()));
        println!("host signature {}", b.request.signature);
        for a in &b.acks {
            println!(
                "ack {} digest {} sig {}",
                hex0x(&a.witness),
                hex0x(&a.digest()),
                a.signature
            );
        }
        println!("ackDigest {}", hex0x(&b.ack_digest));
        println!("clientRandom {}", hex0x(&b.client_random));
        let ad = abandon_digest(&b.request.label(), &host.address);
        println!(
            "abandon digest {} sig {}",
            hex0x(&ad),
            hex0x(&host.sign_digest(&ad).unwrap())
        );
        assert_eq!(hex0x(&b.client_random), VECTOR_CLIENT_RANDOM);
        assert_eq!(hex0x(&b.ack_digest), VECTOR_ACK_DIGEST);
        assert_eq!(hex0x(&b.request.digest()), VECTOR_REQUEST_DIGEST);
        assert_eq!(
            hex0x(&keccak256(WITNESS_REQUEST_V4_TYPE.as_bytes())),
            "0xd2d519c626b78a2e0815850db795198f94dd10286fdfd411449a846abd58945f"
        );
        assert_eq!(
            hex0x(&keccak256(SESSION_WITNESS_V4_TYPE.as_bytes())),
            "0xc957e0e8b3abf11cc89e251fd95f5ce8a8a7546e824f0703ae8d49a9a79a9989"
        );
        assert_eq!(b.request.signature, "0x9b9fde59b16a2d0cae172a08e1562af16a865eddc0551e315e0897d0493ba14d3cf349929466fc6ac2323e38298800a543698b64233a8436791e4301a217e5cc1b");
        assert_eq!(b.acks[0].signature, "0x1bbc6bcc0f86d8812d61d53297e8ded01cd391e2c0d6abfa44be86ab1fda64ce6ff4fd0b31e72275d6926b4eb7b1acf755796a226ddb46535fbdf56944be23f21c");
        assert_eq!(
            hex0x(&ad),
            "0xb6ad48df55d71745afbfafeb6e2a0bd926bf97ba76ac458c31ece0b115141367"
        );
    }

    pub(crate) const VECTOR_CLIENT_RANDOM: &str =
        "0x22641069934a80cca9f010a265547de6a96e139fa31f896a58a4bafb04416712";
    pub(crate) const VECTOR_ACK_DIGEST: &str =
        "0xf4f2112828f81713a4fd1d67a29435748f91cb7c72b98f867772a11640fe20c6";
    pub(crate) const VECTOR_REQUEST_DIGEST: &str =
        "0x37e002360e935b1fd99b6e86b8ac29b5757857690aa9df341b80a53a2b9700e2";

    #[test]
    fn bundle_refuses_tampering() {
        let b = vector_bundle();
        b.check_self().unwrap();
        // Swapping one ack for another witness's (or dropping one) breaks it.
        let mut t = b.clone();
        t.acks.pop();
        assert!(t.check_self().unwrap_err().to_string().contains("acks for"));
        let mut t = b.clone();
        t.acks.swap(0, 1);
        assert!(t.check_self().is_err());
        let mut t = b.clone();
        t.acks[0].share = [0; 32];
        assert!(t.check_self().is_err());
        let mut t = b.clone();
        t.client_random[0] ^= 1;
        assert!(t.check_self().is_err());
        let mut t = b.clone();
        t.request.attempt_nonce = [1; 32];
        assert!(t.check_self().is_err());
    }

    #[test]
    fn log_counts_replays_and_withholds_the_host_signature() {
        let dir = std::env::temp_dir().join(format!("v4log-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("w.jsonl");
        let _ = std::fs::remove_file(&path);
        let b = vector_bundle();
        let (k, s) = &signers()[0];
        let secret = share_secret(k);
        {
            let log = ClientAckLog::open(&path, s.address).unwrap();
            let a = log.record(&b.request, s, &secret, 1_766_000_001).unwrap();
            assert_eq!(a.count, 1);
            assert_eq!(a, b.acks[0].clone().with_host_sig(&b.request.signature));
            // identical request: same ack
            assert_eq!(
                log.record(&b.request, s, &secret, 1_766_000_005).unwrap(),
                a
            );
            // a second attempt counts 2
            let host = SessionSigner::new(&HOST_KEY).unwrap();
            let r2 = ClientAckRequest::sign(
                &host,
                &b.request.label(),
                101,
                b.request.drand_signature,
                [0x6f; 32],
                b.request.targets.clone(),
                1_766_000_002,
            )
            .unwrap();
            assert_eq!(log.record(&r2, s, &secret, 1_766_000_003).unwrap().count, 2);
            let feed = log.feed_for(&b.request.label(), 1_766_000_010);
            assert!(feed.iter().all(|a| a.host_signature.is_empty()));
            let feed = log.feed_for(&b.request.label(), 1_766_000_100);
            assert!(feed.iter().all(|a| a.host_signed(&host.address)));
        }
        let log = ClientAckLog::open(&path, s.address).unwrap();
        assert_eq!(log.count(&b.request.label()), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    impl ClientAck {
        fn with_host_sig(mut self, s: &str) -> Self {
            self.host_signature = s.into();
            self
        }
    }
}
