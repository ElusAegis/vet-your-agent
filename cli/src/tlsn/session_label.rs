//! GUARD session label v1.2 ("first started session counts", with drand and
//! notary entropy in the TLS handshake).
//!
//! A notary run with `--session-log` admits at most one MPC-TLS session per
//! `(chainId, account, slot)`, and only for the account's host. Before the
//! `tlsn::Session` starts, on the same stream:
//!
//! ```text
//! prover -> notary:  b"GRD1" || u32_be(len) ||
//!                    {"chainId":..,"account":"0x..","slot":..,"host":"0x..","expiry":..,"signature":"0x<65>"}
//! notary -> prover:  u32_be(len) || {"ok":true,"startedAt":..,"signature":"0x<r||s||v>",
//!                                     "drandRound":..,"drandSignature":"0x<48>","nonce":"0x<32>",
//!                                     "clientRandom":"0x<32>"}
//!                                 | {"ok":false,"error":"<text>"}   (then the notary closes)
//! ```
//!
//! v1.2 (spec H, I, J): with the label inserted the notary takes the latest
//! drand round R (verified, [`drand`]) and a fresh nonce N and derives
//! `client_random = sha256("GUARD-TLS-CR-v1" || u64_be(R) || sig_R || N ||
//! abi.encode(chainId, account, slot, host, startedAt))` ([`derive_client_random`]),
//! logs and publishes it with the start, and replies with it. The prover uses
//! it as its ClientHello random; the notary (MPC-TLS follower) refuses any
//! other (vendored tlsn patch). The attestation carries a `guard.session.v2`
//! extension ([`SessionExtension`]) with the drand round, nonce and the
//! notary's `finishedAt`.
//!
//! The request is the host's EIP-712 `SessionRequest`. The notary checks it
//! (signature, expiry, and over RPC the account's `sessionPolicy()`,
//! `paused()` and `nextSlot()`, see [`admission`]), then check-and-inserts the
//! label in its fsync'ed log ([`log`]) and replies with its EIP-712
//! `SessionStart` signature (unchanged from v1.1). Starts are published
//! on the notary's HTTP feed (`--session-feed`) so that a withheld start is
//! reportable by anyone.

pub mod admission;
pub mod chain;
pub mod client_acks;
pub mod drand;
pub mod log;
pub mod observe;
pub mod step;
pub mod witness;

pub use admission::{Admission, Refusal};
pub use chain::{AccountState, ChainView, RpcChainView, SessionPolicy, SlotState};
pub use drand::{BeaconSource, ChainInfo, DrandClient, LocalBeacon, VerifiedBeacon};
pub use log::{AdmitError, AdmitInput, FileStore, LogStore, SessionLog, FEED_MAX_LIMIT};
pub use step::{
    attestation_hash, derive_step_client_random, presentation_attestation_hash, GuardAdmitted,
    StepExtension, StepRequest, StepStart, STEP_EXTENSION_ID,
};
pub use witness::{
    Witness, WitnessAck, WitnessClient, WitnessLog, WitnessPolicy, WitnessRequest, WitnessedStart,
};

use anyhow::{anyhow, bail, Context, Result};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tiny_keccak::{Hasher, Keccak};
use tlsn::attestation::Extension;

/// The attesters' default `--max-session-age` (spec v1.2 K): bound on
/// `finishedAt - roundTime(drandRound)`.
pub const DEFAULT_MAX_SESSION_AGE: u64 = 60;
/// Default estimate of one admitted session (admission to the notary's
/// finishedAt) used for [`SessionBudget`]: a co-located (same region) MPC-TLS
/// session takes well under it; cross-continent ones do not fit (~347 MB
/// prover -> notary per session; ~64-65 s measured).
pub const DEFAULT_EXPECTED_SESSION_SECS: u64 = 20;

/// The time budget of an admitted session: the drand round the notary takes
/// may be up to [`drand::DEFAULT_MAX_BEACON_AGE_PERIODS`] periods old, and the
/// attesters refuse a session whose `finishedAt - roundTime` exceeds their
/// `--max-session-age`, so
///
/// ```text
/// round age (<= 2 periods) + session time (estimate) <= max-session-age
/// ```
///
/// must hold *before* the slot is requested: an admitted session burns the
/// slot, and one refused for its age afterwards leaves the host slashable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionBudget {
    /// The attesters' `--max-session-age` (seconds).
    pub max_session_age: u64,
    /// Estimate of one session, admission to finishedAt (seconds).
    pub expected_session_secs: u64,
}

impl Default for SessionBudget {
    fn default() -> Self {
        Self {
            max_session_age: DEFAULT_MAX_SESSION_AGE,
            expected_session_secs: DEFAULT_EXPECTED_SESSION_SECS,
        }
    }
}

impl SessionBudget {
    /// Worst-case age of the notary's round for a chain of `period` seconds
    /// (the notary's default `--drand-max-age-secs`).
    pub fn max_round_age(period: u64) -> u64 {
        drand::DEFAULT_MAX_BEACON_AGE_PERIODS.saturating_mul(period)
    }

    /// Refuse to request a slot when the worst-case round age plus the
    /// expected session time does not fit in `max_session_age`. `period`:
    /// the drand chain's (quicknet's 3 s when no chain is pinned). Assumes
    /// the notary's default `--drand-max-age-secs` (2 periods); see
    /// [`Self::check_round_age`] for a notary that reports its own.
    pub fn check(&self, period: u64) -> Result<()> {
        self.check_round_age(Self::max_round_age(period))
            .map_err(|e| anyhow::anyhow!("{e:#} (2 drand periods of {period} s)"))
    }

    /// As [`Self::check`], with the notary's actual round-age bound
    /// (`drandMaxAgeSecs` on its feed's `/stats`, set with
    /// `--drand-max-age-secs`).
    pub fn check_round_age(&self, round: u64) -> Result<()> {
        let need = round.saturating_add(self.expected_session_secs);
        if need > self.max_session_age {
            bail!(
                "not requesting the slot: drand round age (up to {round} s) + expected session time \
                 ({} s) = {need} s exceeds the attesters' --max-session-age ({} s); the session would \
                 burn the slot and then be refused. Run the notary co-located with the prover (same \
                 region), or set --max-session-age to what the attesters use",
                self.expected_session_secs,
                self.max_session_age
            );
        }
        Ok(())
    }

    /// After admission: whether the actual round age at `started_at` still
    /// leaves the expected session time (a warning only: the slot is burnt
    /// already, and finishing gives the best chance).
    pub fn fits_after_admission(&self, round_time: u64, started_at: u64) -> bool {
        started_at
            .saturating_sub(round_time)
            .saturating_add(self.expected_session_secs)
            <= self.max_session_age
    }
}

/// Preamble magic.
pub const MAGIC: &[u8; 4] = b"GRD1";
/// Maximum preamble JSON length (and of a reply without witnesses).
pub const MAX_LEN: usize = 1024;
/// Maximum reply JSON length (v1.3: up to 8 witness acks of ~800 bytes).
pub const MAX_REPLY_LEN: usize = 16 * 1024;
/// Attestation extension id (v1.2; v1.1's was `guard.session.v1`).
pub const EXTENSION_ID: &[u8] = b"guard.session.v2";
/// Domain tag of the client random derivation.
pub const CLIENT_RANDOM_DOMAIN: &[u8] = b"GUARD-TLS-CR-v1";
/// Refusal text for a second start of the same label.
pub const ALREADY_STARTED: &str = "slot already started";
/// A SessionRequest may expire at most this far in the future (spec v1.1 B).
pub const MAX_EXPIRY_AHEAD: u64 = 300;
/// How long ahead the prover dates its SessionRequest's expiry.
pub const REQUEST_VALIDITY: u64 = 120;
/// How long the prover waits for the notary's GRD1 reply (the notary reads
/// the chain and the beacon before admitting).
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(30);
/// The notary does not insert a label later than this after it has read the
/// preamble (it refuses, "retry", without consuming the slot). The margin to
/// [`REPLY_TIMEOUT`] covers the preamble's transit and the reply's: a prover
/// that gave up waiting can trust that a start not on the feed
/// [`REPLY_TIMEOUT`] after its request never happens.
pub const ADMIT_DEADLINE: Duration = Duration::from_secs(20);

pub const DOMAIN_NAME: &str = "GUARD SessionLog";
pub const DOMAIN_VERSION: &str = "1";
const DOMAIN_TYPE: &str = "EIP712Domain(string name,string version,uint256 chainId)";
const SESSION_REQUEST_TYPE: &str =
    "SessionRequest(uint256 chainId,address account,uint64 slot,address host,uint64 expiry)";
const SESSION_START_TYPE: &str =
    "SessionStart(uint256 chainId,address account,uint64 slot,address host,uint64 startedAt)";

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

pub fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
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

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}

/// `(chainId, account, slot)`; the account serialises as lowercase `0x` hex.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionLabel {
    pub chain_id: u64,
    #[serde(with = "addr_hex")]
    pub account: [u8; 20],
    pub slot: u64,
}

pub(crate) mod addr_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(a: &[u8; 20], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::hex0x(a))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 20], D::Error> {
        let s = String::deserialize(d)?;
        super::parse_address(&s).map_err(serde::de::Error::custom)
    }
}

/// Parse a `0x`-prefixed 20-byte address (any case).
pub fn parse_address(s: &str) -> Result<[u8; 20]> {
    let h = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .with_context(|| format!("address '{s}' must start with 0x"))?;
    if h.len() != 40 {
        bail!("address '{s}' must be 20 bytes");
    }
    let mut a = [0u8; 20];
    hex::decode_to_slice(h, &mut a).with_context(|| format!("invalid address '{s}'"))?;
    Ok(a)
}

/// Parse a `0x` hex 65-byte `r || s || v` signature.
pub fn parse_signature(s: &str) -> Result<[u8; 65]> {
    let b = hex::decode(s.trim_start_matches("0x")).context("signature hex")?;
    b.try_into()
        .map_err(|b: Vec<u8>| anyhow!("signature must be 65 bytes, got {}", b.len()))
}

impl std::str::FromStr for SessionLabel {
    type Err = anyhow::Error;

    /// `<chainId>:<account>:<slot>`.
    fn from_str(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.trim().split(':').collect();
        let [c, a, n] = parts.as_slice() else {
            bail!("expected <chainId>:<account>:<slot>, got '{s}'");
        };
        Ok(Self {
            chain_id: c.parse().context("chainId")?,
            account: parse_address(a)?,
            slot: n.parse().context("slot")?,
        })
    }
}

impl std::fmt::Display for SessionLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.chain_id,
            hex0x(&self.account),
            self.slot
        )
    }
}

impl SessionLabel {
    /// `abi.encode(uint256 chainId, address account, uint64 slot, address host, uint64 x)`:
    /// the struct fields of both `SessionRequest` (x = expiry) and
    /// `SessionStart` (x = startedAt), and the extension value.
    fn words(&self, host: &[u8; 20], x: u64) -> Vec<u8> {
        let mut v = Vec::with_capacity(160);
        v.extend_from_slice(&u64_word(self.chain_id));
        v.extend_from_slice(&addr_word(&self.account));
        v.extend_from_slice(&u64_word(self.slot));
        v.extend_from_slice(&addr_word(host));
        v.extend_from_slice(&u64_word(x));
        v
    }

    pub fn domain_separator(&self) -> [u8; 32] {
        let mut b = Vec::with_capacity(128);
        b.extend_from_slice(&keccak256(DOMAIN_TYPE.as_bytes()));
        b.extend_from_slice(&keccak256(DOMAIN_NAME.as_bytes()));
        b.extend_from_slice(&keccak256(DOMAIN_VERSION.as_bytes()));
        b.extend_from_slice(&u64_word(self.chain_id));
        keccak256(&b)
    }

    fn typed_digest(&self, type_string: &str, host: &[u8; 20], x: u64) -> [u8; 32] {
        let mut s = Vec::with_capacity(192);
        s.extend_from_slice(&keccak256(type_string.as_bytes()));
        s.extend_from_slice(&self.words(host, x));
        let mut b = Vec::with_capacity(66);
        b.extend_from_slice(&[0x19, 0x01]);
        b.extend_from_slice(&self.domain_separator());
        b.extend_from_slice(&keccak256(&s));
        keccak256(&b)
    }

    /// EIP-712 digest of the host's `SessionRequest`.
    pub fn request_digest(&self, host: &[u8; 20], expiry: u64) -> [u8; 32] {
        self.typed_digest(SESSION_REQUEST_TYPE, host, expiry)
    }

    /// EIP-712 digest of the notary's `SessionStart`.
    pub fn start_digest(&self, host: &[u8; 20], started_at: u64) -> [u8; 32] {
        self.typed_digest(SESSION_START_TYPE, host, started_at)
    }

    /// File name under which a prover stores the notary's SessionStart
    /// (`session-start-<chainId>-<account>-<slot>.json`).
    pub fn session_start_file(&self) -> String {
        format!(
            "session-start-{}-{}-{}.json",
            self.chain_id,
            hex0x(&self.account),
            self.slot
        )
    }

    pub(crate) fn key(&self) -> (u64, [u8; 20], u64) {
        (self.chain_id, self.account, self.slot)
    }
}

/// A started session as the notary attests it: the label, the host that
/// requested it and when it started.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartedSession {
    #[serde(flatten)]
    pub label: SessionLabel,
    #[serde(with = "addr_hex")]
    pub host: [u8; 20],
    pub started_at: u64,
}

impl StartedSession {
    /// `abi.encode(uint256 chainId, address account, uint64 slot, address host, uint64 startedAt)`.
    pub fn abi_encode(&self) -> Vec<u8> {
        self.label.words(&self.host, self.started_at)
    }

    /// Decode the 5 ABI words (v1.1's extension value, the head of v2's).
    pub fn abi_decode(v: &[u8]) -> Result<Self> {
        if v.len() != 160 {
            bail!("label value must be 160 bytes, got {}", v.len());
        }
        let word = |i: usize| -> Result<u64> {
            let w = &v[i * 32..(i + 1) * 32];
            if w[..24].iter().any(|&b| b != 0) {
                bail!("label word {i} exceeds 64 bits");
            }
            Ok(u64::from_be_bytes(w[24..].try_into().unwrap()))
        };
        let addr = |i: usize| -> Result<[u8; 20]> {
            let w = &v[i * 32..(i + 1) * 32];
            if w[..12].iter().any(|&b| b != 0) {
                bail!("label word {i} is not an address");
            }
            Ok(w[12..].try_into().unwrap())
        };
        Ok(Self {
            label: SessionLabel {
                chain_id: word(0)?,
                account: addr(1)?,
                slot: word(2)?,
            },
            host: addr(3)?,
            started_at: word(4)?,
        })
    }

    /// EIP-712 `SessionStart` digest.
    pub fn digest(&self) -> [u8; 32] {
        self.label.start_digest(&self.host, self.started_at)
    }
}

impl std::fmt::Display for StartedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} host {} startedAt {}",
            self.label,
            hex0x(&self.host),
            self.started_at
        )
    }
}

pub(crate) mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(b: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::hex0x(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        let s = String::deserialize(d)?;
        let v = hex::decode(s.trim_start_matches("0x")).map_err(serde::de::Error::custom)?;
        v.try_into().map_err(|v: Vec<u8>| {
            serde::de::Error::custom(format!("expected {N} bytes, got {}", v.len()))
        })
    }
}

/// `client_random = sha256("GUARD-TLS-CR-v1" || u64_be(drandRound) ||
/// drandSignature (48 B) || nonce (32 B) || abi.encode(chainId, account, slot,
/// host, startedAt))` (spec v1.2 I).
pub fn derive_client_random(
    drand_round: u64,
    drand_signature: &[u8; 48],
    nonce: &[u8; 32],
    started: &StartedSession,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CLIENT_RANDOM_DOMAIN);
    h.update(drand_round.to_be_bytes());
    h.update(drand_signature);
    h.update(nonce);
    h.update(started.abi_encode());
    h.finalize().into()
}

/// The notary's entropy for one admitted session: the drand round it
/// admitted on, its nonce, and the TLS client random derived from both and
/// the start (log, feed, GRD1 reply, prover's SessionStart file).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionEntropy {
    pub drand_round: u64,
    #[serde(with = "hex_bytes")]
    pub drand_signature: [u8; 48],
    #[serde(with = "hex_bytes")]
    pub nonce: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub client_random: [u8; 32],
}

impl SessionEntropy {
    /// Derive the client random for `started` from `beacon` and `nonce`.
    pub fn new(beacon: &VerifiedBeacon, nonce: [u8; 32], started: &StartedSession) -> Self {
        Self {
            drand_round: beacon.round,
            drand_signature: beacon.signature,
            nonce,
            client_random: derive_client_random(beacon.round, &beacon.signature, &nonce, started),
        }
    }

    /// Fails unless `client_random` is the derivation for `started`.
    pub fn check(&self, started: &StartedSession) -> Result<()> {
        let expected = derive_client_random(
            self.drand_round,
            &self.drand_signature,
            &self.nonce,
            started,
        );
        if expected != self.client_random {
            bail!(
                "clientRandom {} is not the derivation {} from drand round {}, nonce and {started}",
                hex0x(&self.client_random),
                hex0x(&expected),
                self.drand_round
            );
        }
        Ok(())
    }

    /// Check the drand signature under `chain`; returns the round's time.
    pub fn verify_drand(&self, chain: &ChainInfo) -> Result<u64> {
        let v = chain.verifier()?;
        v.verify(self.drand_round, &self.drand_signature)?;
        Ok(v.round_time(self.drand_round))
    }
}

/// The `guard.session.v2` attestation extension (spec v1.2 J):
/// `abi.encode(uint256 chainId, address account, uint64 slot, address host,
/// uint64 startedAt, uint64 finishedAt, uint64 drandRound, bytes32 nonce,
/// bytes drandSignature)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionExtension {
    #[serde(flatten)]
    pub started: StartedSession,
    pub finished_at: u64,
    pub drand_round: u64,
    #[serde(with = "hex_bytes")]
    pub nonce: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub drand_signature: [u8; 48],
}

/// ABI size of a v2 extension value: 9 head words, length word, 48 bytes
/// padded to 64.
const EXT_V2_LEN: usize = 9 * 32 + 32 + 64;

impl SessionExtension {
    pub fn new(started: StartedSession, entropy: &SessionEntropy, finished_at: u64) -> Self {
        Self {
            started,
            finished_at,
            drand_round: entropy.drand_round,
            nonce: entropy.nonce,
            drand_signature: entropy.drand_signature,
        }
    }

    pub fn abi_encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(EXT_V2_LEN);
        v.extend_from_slice(&self.started.abi_encode());
        v.extend_from_slice(&u64_word(self.finished_at));
        v.extend_from_slice(&u64_word(self.drand_round));
        v.extend_from_slice(&self.nonce);
        v.extend_from_slice(&u64_word(9 * 32)); // offset of `bytes drandSignature`
        v.extend_from_slice(&u64_word(48));
        v.extend_from_slice(&self.drand_signature);
        v.extend_from_slice(&[0u8; 16]);
        v
    }

    /// Strict decoding: canonical offset, length 48, zero padding.
    pub fn abi_decode(v: &[u8]) -> Result<Self> {
        if v.len() != EXT_V2_LEN {
            bail!(
                "guard.session.v2 value must be {EXT_V2_LEN} bytes, got {}",
                v.len()
            );
        }
        let started = StartedSession::abi_decode(&v[..160])?;
        let word = |i: usize| -> Result<u64> {
            let w = &v[i * 32..(i + 1) * 32];
            if w[..24].iter().any(|&b| b != 0) {
                bail!("guard.session.v2 word {i} exceeds 64 bits");
            }
            Ok(u64::from_be_bytes(w[24..].try_into().unwrap()))
        };
        if word(8)? != 9 * 32 || word(9)? != 48 {
            bail!("guard.session.v2: drandSignature must be 48 bytes at offset 288");
        }
        if v[368..].iter().any(|&b| b != 0) {
            bail!("guard.session.v2: non-zero padding");
        }
        Ok(Self {
            started,
            finished_at: word(5)?,
            drand_round: word(6)?,
            nonce: v[224..256].try_into().unwrap(),
            drand_signature: v[320..368].try_into().unwrap(),
        })
    }

    /// The attestation extension.
    pub fn extension(&self) -> Extension {
        Extension {
            id: EXTENSION_ID.to_vec(),
            value: self.abi_encode(),
        }
    }

    /// The TLS client random the session must have used.
    pub fn client_random(&self) -> [u8; 32] {
        derive_client_random(
            self.drand_round,
            &self.drand_signature,
            &self.nonce,
            &self.started,
        )
    }
}

/// Ethereum address of a secp256k1 public key (SEC1, compressed or not).
pub fn eth_address(sec1: &[u8]) -> Result<[u8; 20]> {
    let vk = VerifyingKey::from_sec1_bytes(sec1).context("invalid secp256k1 public key")?;
    Ok(vk_address(&vk))
}

fn vk_address(vk: &VerifyingKey) -> [u8; 20] {
    let p = vk.to_encoded_point(false);
    let h = keccak256(&p.as_bytes()[1..]);
    h[12..].try_into().unwrap()
}

/// A secp256k1 key that signs EIP-712 digests (RFC 6979, low-s, `v` = 27/28):
/// the notary's (`SessionStart`) or the host's (`SessionRequest`).
pub struct SessionSigner {
    key: SigningKey,
    pub address: [u8; 20],
}

impl std::fmt::Debug for SessionSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SessionSigner({})", hex0x(&self.address))
    }
}

impl SessionSigner {
    pub fn new(secret: &[u8; 32]) -> Result<Self> {
        let key = SigningKey::from_slice(secret).context("invalid secp256k1 secret key")?;
        let address = vk_address(key.verifying_key());
        Ok(Self { key, address })
    }

    /// From a (`0x`-prefixed or bare) 32-byte hex secret.
    pub fn from_hex(secret: &str) -> Result<Self> {
        let mut k = [0u8; 32];
        hex::decode_to_slice(secret.trim().trim_start_matches("0x"), &mut k)
            .context("secret key must be 32 bytes of hex")?;
        Self::new(&k)
    }

    /// From the hex secret in environment variable `var`.
    pub fn from_env(var: &str) -> Result<Self> {
        let v = std::env::var(var)
            .with_context(|| format!("the host key: set ${var} (32-byte hex secret)"))?;
        Self::from_hex(&v).with_context(|| format!("${var}"))
    }

    /// Compressed SEC1 public key (as in attestations).
    pub fn public_key_sec1(&self) -> Vec<u8> {
        self.key.verifying_key().to_sec1_bytes().to_vec()
    }

    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 65]> {
        let (sig, rec) = self
            .key
            .sign_prehash_recoverable(digest)
            .map_err(|e| anyhow!("signing EIP-712 digest: {e}"))?;
        // k256 returns low-s; normalise defensively and flip v accordingly.
        let (sig, rec) = match sig.normalize_s() {
            Some(n) => (n, RecoveryId::new(!rec.is_y_odd(), rec.is_x_reduced())),
            None => (sig, rec),
        };
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + rec.to_byte();
        Ok(out)
    }

    /// Notary: sign a `SessionStart`.
    pub fn sign_start(&self, s: &StartedSession) -> Result<[u8; 65]> {
        self.sign_digest(&s.digest())
    }

    /// Host: a signed `SessionRequest` for `label`, valid until `expiry`.
    pub fn sign_request(&self, label: &SessionLabel, expiry: u64) -> Result<SessionRequest> {
        let sig = self.sign_digest(&label.request_digest(&self.address, expiry))?;
        Ok(SessionRequest {
            chain_id: label.chain_id,
            account: label.account,
            slot: label.slot,
            host: self.address,
            expiry,
            signature: hex0x(&sig),
        })
    }
}

/// Recover the signer of an EIP-712 digest from `r || s || v` (low-s only,
/// `v` in {27, 28}).
pub fn recover(digest: &[u8; 32], sig: &[u8]) -> Result<[u8; 20]> {
    if sig.len() != 65 {
        bail!("signature must be 65 bytes");
    }
    let s = Signature::from_slice(&sig[..64]).context("invalid signature")?;
    if s.normalize_s().is_some() {
        bail!("signature is not low-s");
    }
    let v = match sig[64] {
        27 | 28 => sig[64] - 27,
        o => bail!("signature v = {o}, expected 27 or 28"),
    };
    let rec = RecoveryId::from_byte(v).expect("0 or 1");
    let vk = VerifyingKey::recover_from_prehash(digest, &s, rec).context("recovering signer")?;
    Ok(vk_address(&vk))
}

/// The host's signed request for a session (the GRD1 preamble body).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionRequest {
    pub chain_id: u64,
    #[serde(with = "addr_hex")]
    pub account: [u8; 20],
    pub slot: u64,
    #[serde(with = "addr_hex")]
    pub host: [u8; 20],
    pub expiry: u64,
    /// `0x` hex `r || s || v` over the EIP-712 `SessionRequest`.
    pub signature: String,
}

impl SessionRequest {
    pub fn label(&self) -> SessionLabel {
        SessionLabel {
            chain_id: self.chain_id,
            account: self.account,
            slot: self.slot,
        }
    }

    pub fn digest(&self) -> [u8; 32] {
        self.label().request_digest(&self.host, self.expiry)
    }

    /// Fails unless the signature is a valid low-s signature by `host`.
    pub fn verify_signature(&self) -> Result<()> {
        let sig = parse_signature(&self.signature)?;
        let signer = recover(&self.digest(), &sig)?;
        if signer != self.host {
            bail!(
                "SessionRequest signed by {}, not host {}",
                hex0x(&signer),
                hex0x(&self.host)
            );
        }
        Ok(())
    }
}

/// A notary-signed `SessionStart`: what the prover keeps, what the feed
/// serves, and what a watcher passes to `reportAbort(slot, startedAt, signature)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStart {
    #[serde(flatten)]
    pub started: StartedSession,
    /// `0x` hex `r || s || v`.
    pub signature: String,
    /// The signer (the notary's Ethereum address).
    pub notary: String,
    /// v1.2: drand round, nonce and client random (not covered by the
    /// EIP-712 signature, which is v1.1's; bound by the derivation and the
    /// attestation's v2 extension).
    #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
    pub entropy: Option<SessionEntropy>,
    /// v1.3 (accounts with a witness policy): the witness quorum and the
    /// notary's `SessionStartV3` signature over it.
    #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
    pub witnessed: Option<WitnessedStart>,
}

impl SessionStart {
    pub fn label(&self) -> SessionLabel {
        self.started.label
    }

    /// Address recovered from the signature.
    pub fn recover_signer(&self) -> Result<[u8; 20]> {
        recover(&self.started.digest(), &parse_signature(&self.signature)?)
    }

    /// The v1.2 entropy, checked against the start.
    pub fn checked_entropy(&self) -> Result<&SessionEntropy> {
        let e = self.entropy.as_ref().with_context(|| {
            format!(
                "the start of {} has no drand round / client random (a v1.1 notary?)",
                self.label()
            )
        })?;
        e.check(&self.started)?;
        Ok(e)
    }

    /// v1.3: the witnessed part checked against the start (notary's v3
    /// signature, acks, digest; not the account's policy). `None` for a
    /// start without witnesses.
    pub fn checked_witnesses(&self) -> Result<Option<&WitnessedStart>> {
        let Some(w) = &self.witnessed else {
            return Ok(None);
        };
        let notary = self.recover_signer()?;
        w.check(&self.started, self.checked_entropy()?, &notary)?;
        Ok(Some(w))
    }

    /// The randomness the agent's local tools may use: v1.3
    /// `sha256("GUARD-TOOL-SEED-v2" || drandSignature || nonce || shares)`
    /// with witnesses, v1.2 L's `sha256("GUARD-TOOL-SEED-v1" || client_random)`
    /// without.
    pub fn tool_seed(&self) -> Result<[u8; 32]> {
        let e = self.checked_entropy()?;
        Ok(match &self.witnessed {
            Some(w) => w.tool_seed(e),
            None => {
                let mut h = Sha256::new();
                h.update(b"GUARD-TOOL-SEED-v1");
                h.update(e.client_random);
                h.finalize().into()
            }
        })
    }

    /// The `guard.session.v2` extension for this start, finished at `finished_at`.
    pub fn extension_at(&self, finished_at: u64) -> Result<SessionExtension> {
        Ok(SessionExtension::new(
            self.started,
            self.checked_entropy()?,
            finished_at,
        ))
    }
}

/// Write `start` into `dir` (see [`SessionLabel::session_start_file`]),
/// fsync'ed: it is what a watcher needs for `reportAbort` if the run dies.
/// An existing file of that name is never overwritten: it is moved aside to
/// `<name>.replaced-<unix ns>` first.
pub fn save_session_start(dir: &Path, start: &SessionStart) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let name = start.label().session_start_file();
    let path = dir.join(&name);
    if path.exists() {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after 1970")
            .as_nanos();
        let aside = dir.join(format!("{name}.replaced-{ns}"));
        std::fs::rename(&path, &aside)
            .with_context(|| format!("moving {} aside", path.display()))?;
        tracing::warn!(
            "an earlier SessionStart for {} was kept as {}",
            start.label(),
            aside.display()
        );
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(serde_json::to_string_pretty(start)?.as_bytes())?;
    f.sync_all()?;
    if let Ok(d) = File::open(dir) {
        d.sync_all().ok();
    }
    Ok(path)
}

// ---------------------------------------------------------------- wire

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Reply {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
    pub entropy: Option<SessionEntropy>,
    #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
    pub witnessed: Option<WitnessedStart>,
}

pub(crate) async fn write_frame<S: AsyncWrite + Unpin>(io: &mut S, json: &[u8]) -> Result<()> {
    let mut b = Vec::with_capacity(4 + json.len());
    b.extend_from_slice(&(json.len() as u32).to_be_bytes());
    b.extend_from_slice(json);
    io.write_all(&b).await?;
    io.flush().await?;
    Ok(())
}

pub(crate) async fn read_frame<S: AsyncRead + Unpin>(io: &mut S) -> Result<Vec<u8>> {
    read_frame_max(io, MAX_LEN).await
}

/// A frame of at most `max` bytes (the notary's reply may carry up to
/// [`MAX_REPLY_LEN`] with v1.3 witness acks).
pub(crate) async fn read_frame_max<S: AsyncRead + Unpin>(
    io: &mut S,
    max: usize,
) -> Result<Vec<u8>> {
    let mut len = [0u8; 4];
    io.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        bail!("frame length {len} exceeds {max}");
    }
    let mut buf = vec![0u8; len];
    io.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Prover side: send the host-signed request and wait (at most
/// [`REPLY_TIMEOUT`]) for the notary's answer. Fails with the notary's error
/// text when refused. The returned [`SessionStart::notary`] is the address
/// recovered from the notary's signature; the caller compares it with the
/// attestation's key.
pub async fn request_session_start<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    request: &SessionRequest,
) -> Result<SessionStart> {
    tokio::time::timeout(REPLY_TIMEOUT, request_session_start_inner(io, request))
        .await
        .map_err(|_| {
            anyhow!(
                "the notary did not answer the GRD1 preamble within {} s",
                REPLY_TIMEOUT.as_secs()
            )
        })?
}

async fn request_session_start_inner<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    request: &SessionRequest,
) -> Result<SessionStart> {
    let label = request.label();
    let json = serde_json::to_vec(request)?;
    let mut b = Vec::with_capacity(8 + json.len());
    b.extend_from_slice(MAGIC);
    b.extend_from_slice(&(json.len() as u32).to_be_bytes());
    b.extend_from_slice(&json);
    io.write_all(&b).await.context("sending GRD1 preamble")?;
    io.flush().await?;
    let reply: Reply = serde_json::from_slice(
        &read_frame_max(io, MAX_REPLY_LEN)
            .await
            .context("reading the notary's GRD1 reply (does it run with --session-log?)")?,
    )
    .context("decoding the notary's GRD1 reply")?;
    if !reply.ok {
        bail!(
            "notary refused GUARD session {label}: {}",
            reply.error.unwrap_or_else(|| "no reason given".into())
        );
    }
    let started_at = reply.started_at.context("GRD1 reply without startedAt")?;
    let signature = reply.signature.context("GRD1 reply without signature")?;
    let entropy = reply.entropy.context(
        "GRD1 reply without drandRound/nonce/clientRandom: the notary speaks session label v1.1, not v1.2",
    )?;
    let started = StartedSession {
        label,
        host: request.host,
        started_at,
    };
    let notary = recover(&started.digest(), &parse_signature(&signature)?)
        .context("the notary's SessionStart signature")?;
    let start = SessionStart {
        started,
        signature,
        notary: hex0x(&notary),
        entropy: Some(entropy),
        witnessed: reply.witnessed,
    };
    start
        .checked_entropy()
        .context("the notary's clientRandom")?;
    start
        .checked_witnesses()
        .context("the notary's witness quorum (session label v1.3)")?;
    Ok(start)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const NOTARY_KEY: [u8; 32] = [0x4e; 32];
    pub(crate) const HOST_KEY: [u8; 32] = [0x48; 32];

    pub(crate) fn vector_label() -> SessionLabel {
        "31337:0x00000000000000000000000000000000000a11ce:7"
            .parse()
            .unwrap()
    }

    #[test]
    fn session_budget() {
        let b = SessionBudget::default();
        // quicknet: 6 s + 20 s <= 60 s.
        b.check(3).unwrap();
        assert_eq!(SessionBudget::max_round_age(3), 6);
        // A cross-continent estimate (~65 s measured) does not fit.
        let slow = SessionBudget {
            expected_session_secs: 65,
            ..b
        };
        let e = format!("{:#}", slow.check(3).unwrap_err());
        assert!(
            e.contains("not requesting the slot") && e.contains("co-located"),
            "{e}"
        );
        // Edge: exactly the budget.
        SessionBudget {
            max_session_age: 26,
            expected_session_secs: 20,
        }
        .check(3)
        .unwrap();
        assert!(SessionBudget {
            max_session_age: 25,
            expected_session_secs: 20,
        }
        .check(3)
        .is_err());
        // A notary run with a larger --drand-max-age-secs (its /stats).
        b.check_round_age(40).unwrap();
        assert!(b.check_round_age(41).is_err());
        // A slow chain eats the budget too (period 30 s: 60 s of round age).
        assert!(b.check(30).is_err());
        assert!(b.fits_after_admission(100, 106));
        assert!(!b.fits_after_admission(100, 141));
    }

    #[test]
    fn local_test_beacon_key_is_recognised() {
        let t = LocalBeacon::new(&drand::LOCAL_TEST_SECRET, 1_766_000_000, 3).unwrap();
        assert!(t.info.is_local_test_beacon());
        assert!(!ChainInfo::quicknet().is_local_test_beacon());
        assert!(!LocalBeacon::new(&[0x45; 32], 1_766_000_000, 3)
            .unwrap()
            .info
            .is_local_test_beacon());
        assert_eq!(
            drand::default_max_beacon_age(&ChainInfo::quicknet()),
            Duration::from_secs(6)
        );
    }

    /// Spec v1.1 G test vectors.
    #[test]
    fn spec_test_vectors() {
        let label = vector_label();
        let (started_at, expiry) = (1_766_000_000, 1_766_000_300);
        let notary = SessionSigner::new(&NOTARY_KEY).unwrap();
        let host = SessionSigner::new(&HOST_KEY).unwrap();

        let request = host.sign_request(&label, expiry).unwrap();
        let req_digest = request.digest();
        request.verify_signature().unwrap();

        let started = StartedSession {
            label,
            host: host.address,
            started_at,
        };
        let start_digest = started.digest();
        let start_sig = notary.sign_start(&started).unwrap();

        println!("notary address          = {}", hex0x(&notary.address));
        println!("host address            = {}", hex0x(&host.address));
        println!(
            "domainSeparator         = {}",
            hex0x(&label.domain_separator())
        );
        println!(
            "SessionRequest typehash = {}",
            hex0x(&keccak256(SESSION_REQUEST_TYPE.as_bytes()))
        );
        println!("SessionRequest digest   = {}", hex0x(&req_digest));
        println!("SessionRequest sig      = {}", request.signature);
        println!(
            "SessionStart typehash   = {}",
            hex0x(&keccak256(SESSION_START_TYPE.as_bytes()))
        );
        println!("SessionStart digest     = {}", hex0x(&start_digest));
        println!("SessionStart sig        = {}", hex0x(&start_sig));
        println!("extension value         = {}", hex0x(&started.abi_encode()));
        println!(
            "preamble JSON           = {}",
            serde_json::to_string(&request).unwrap()
        );

        // Deterministic (RFC 6979), low-s, v in {27, 28}, recovers the signer.
        assert_eq!(start_sig, notary.sign_start(&started).unwrap());
        assert!(start_sig[64] == 27 || start_sig[64] == 28);
        assert_eq!(recover(&start_digest, &start_sig).unwrap(), notary.address);
        assert_eq!(
            StartedSession::abi_decode(&started.abi_encode()).unwrap(),
            started
        );

        assert_eq!(
            hex0x(&keccak256(DOMAIN_TYPE.as_bytes())),
            "0xc2f8787176b8ac6bf7215b4adcc1e069bf4ab82d9ab1df05a57a91d425935b6e"
        );
        assert_eq!(
            hex0x(&notary.address),
            "0x2f59f55ddf70be7d77ee4cf752cf3ecf88a76846"
        );
        assert_eq!(hex0x(&host.address), PINNED_HOST);
        assert_eq!(hex0x(&req_digest), PINNED_REQUEST_DIGEST);
        assert_eq!(request.signature, PINNED_REQUEST_SIG);
        assert_eq!(hex0x(&start_digest), PINNED_START_DIGEST);
        assert_eq!(hex0x(&start_sig), PINNED_START_SIG);
        assert_eq!(
            hex0x(&keccak256(SESSION_START_TYPE.as_bytes())),
            "0x4a551f8e818b212ba2b5aace5638b796606ef2debfc66ec7f86c09dabd2ccb2a"
        );
    }

    // Pinned. Both signatures equal Foundry's `cast wallet sign --data` on the
    // equivalent EIP-712 typed data (RFC 6979).
    const PINNED_HOST: &str = "0x1999bec693cfc3ffa9727070f9e2b8091ec563bf";
    const PINNED_REQUEST_DIGEST: &str =
        "0xc5099590368439b791e89087e52faa5bcd6cd0e112a59ba0d3f708ff297a5801";
    const PINNED_REQUEST_SIG: &str = "0x21f7717ba49bf4c7bdf718a4d41a2b11da570b244ea531b68268fd7d32d778c8\
                                      66d0bf8519f06ac4fbee854568bf1da93bd1783d47cd40f1173ad54db4ab6dcb1c";
    const PINNED_START_DIGEST: &str =
        "0xfa356e9e09bb9b3907d79eb34fdae30a4e342042bd4e91d898d05c6738761dc8";
    const PINNED_START_SIG: &str = "0xed2a90541c480633a393867297bd11d70488ef9f8ee020c403a40bb27e657c9c\
                                    1c54577fdad2d3d19c64e3abfb6dd3112afa71b10dd95b640e827f7cd6171c121b";

    /// Spec v1.2 I/J vectors: client random derivation and the v2 extension,
    /// over the v1.1 vector start (host key 0x48.., startedAt 1766000000) and
    /// (a) the REAL drand quicknet round 123, (b) round 101 of the local test
    /// beacon (secret 0x44.., genesis 1765999700, period 3).
    #[test]
    fn v1_2_test_vectors() {
        let host = SessionSigner::new(&HOST_KEY).unwrap();
        let started = StartedSession {
            label: vector_label(),
            host: host.address,
            started_at: 1_766_000_000,
        };
        let nonce = [0x6e; 32];
        let sig123: [u8; 48] = hex::decode(QUICKNET_ROUND_123_SIG)
            .unwrap()
            .try_into()
            .unwrap();
        let quicknet = drand::ChainInfo::quicknet().verifier().unwrap();
        quicknet.verify(123, &sig123).unwrap();
        let cr = derive_client_random(123, &sig123, &nonce, &started);
        let mut preimage = CLIENT_RANDOM_DOMAIN.to_vec();
        preimage.extend_from_slice(&123u64.to_be_bytes());
        preimage.extend_from_slice(&sig123);
        preimage.extend_from_slice(&nonce);
        preimage.extend_from_slice(&started.abi_encode());
        assert_eq!(cr, <[u8; 32]>::from(Sha256::digest(&preimage)));
        println!(
            "label value (5 words)     = {}",
            hex0x(&started.abi_encode())
        );
        println!("quicknet: preimage        = {}", hex0x(&preimage));
        println!("quicknet: clientRandom    = {}", hex0x(&cr));
        assert_eq!(hex0x(&cr), PINNED_CR_QUICKNET);

        let ext = SessionExtension {
            started,
            finished_at: 1_766_000_042,
            drand_round: 123,
            nonce,
            drand_signature: sig123,
        };
        let enc = ext.abi_encode();
        println!("quicknet: extension v2    = {}", hex0x(&enc));
        assert_eq!(enc.len(), 384);
        assert_eq!(hex0x(&keccak256(&enc)), PINNED_EXT_V2_KECCAK);
        assert_eq!(SessionExtension::abi_decode(&enc).unwrap(), ext);
        assert_eq!(ext.client_random(), cr);
        // Strict decoding: wrong offset, length, padding, size.
        for (i, b) in [(8 * 32 + 31, 0x40u8), (9 * 32 + 31, 47), (383, 1)] {
            let mut bad = enc.clone();
            bad[i] = b;
            assert!(SessionExtension::abi_decode(&bad).is_err(), "byte {i}");
        }
        assert!(SessionExtension::abi_decode(&enc[..352]).is_err());

        let local = LocalBeacon::new(&drand::LOCAL_TEST_SECRET, 1_765_999_700, 3).unwrap();
        let b = local.latest_at(1_766_000_000).unwrap();
        assert_eq!(b.round, 101);
        let v = b.verify(&local.info.verifier().unwrap()).unwrap();
        let e = SessionEntropy::new(&v, nonce, &started);
        e.check(&started).unwrap();
        println!(
            "local: chain info         = {}",
            serde_json::to_string(&local.info).unwrap()
        );
        println!(
            "local: round 101          = {}",
            serde_json::to_string(&b).unwrap()
        );
        println!("local: clientRandom       = {}", hex0x(&e.client_random));
        println!(
            "local: extension v2       = {}",
            hex0x(&SessionExtension::new(started, &e, 1_766_000_042).abi_encode())
        );
        assert_eq!(hex0x(&e.client_random), PINNED_CR_LOCAL);
        // Any other start (startedAt, host) gives another client random.
        let mut other = started;
        other.started_at += 1;
        assert!(e.check(&other).is_err());
    }

    pub(crate) const QUICKNET_ROUND_123_SIG: &str = "b75c69d0b72a5d906e854e808ba7e2accb1542ac355ae486d591aa9d43765482e26cd02df835d3546d23c4b13e0dfc92";
    const PINNED_CR_QUICKNET: &str =
        "0xa0b7cce34facda05f5ff4c679597a170a2a2ab0fb38f512f5ccc5933eafb75d0";
    // keccak256 of the encoding; equals `cast keccak $(cast abi-encode ...)`.
    const PINNED_EXT_V2_KECCAK: &str =
        "0x8a9b2deaf7a7baced5bd1b379546212f04f3646b70c28fc1567c4e4d448301c7";
    const PINNED_CR_LOCAL: &str =
        "0x1716f71ffec7fed7f2d05de8e838951527b752ae66fbdb6e82bd4e2699a2be1d";

    #[test]
    fn label_and_request_parsing() {
        let l = vector_label();
        assert_eq!(
            l.to_string(),
            "31337:0x00000000000000000000000000000000000a11ce:7"
        );
        let upper: SessionLabel = "31337:0x00000000000000000000000000000000000A11CE:7"
            .parse()
            .unwrap();
        assert_eq!(upper, l);
        assert!("1:0x12:3".parse::<SessionLabel>().is_err());
        let host = SessionSigner::new(&HOST_KEY).unwrap();
        let r = host.sign_request(&l, 10).unwrap();
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.starts_with(
            r#"{"chainId":31337,"account":"0x00000000000000000000000000000000000a11ce","slot":7,"host":"0x"#
        ));
        assert_eq!(serde_json::from_str::<SessionRequest>(&json).unwrap(), r);
        let extra = json.replace(r#""slot":7"#, r#""slot":7,"x":1"#);
        assert!(serde_json::from_str::<SessionRequest>(&extra).is_err());
        // Tampering with any field breaks the signature.
        let mut bad = r.clone();
        bad.slot = 8;
        assert!(bad.verify_signature().is_err());
        let mut bad = r.clone();
        bad.host = [1; 20];
        assert!(bad.verify_signature().is_err());
        // High-s is refused.
        let mut sig = parse_signature(&r.signature).unwrap();
        let s = Signature::from_slice(&sig[..64]).unwrap();
        let high = Signature::from_scalars(s.r().to_bytes(), (-*s.s()).to_bytes()).unwrap();
        sig[..64].copy_from_slice(&high.to_bytes());
        sig[64] ^= 1;
        let mut bad = r.clone();
        bad.signature = hex0x(&sig);
        assert!(format!("{:#}", bad.verify_signature().unwrap_err()).contains("low-s"));
    }

    #[test]
    fn save_session_start_keeps_an_existing_file() {
        let dir = std::env::temp_dir().join(format!("guard-ss-keep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let notary = SessionSigner::new(&NOTARY_KEY).unwrap();
        let mk = |t| {
            let started = StartedSession {
                label: vector_label(),
                host: [7; 20],
                started_at: t,
            };
            SessionStart {
                started,
                signature: hex0x(&notary.sign_start(&started).unwrap()),
                notary: hex0x(&notary.address),
                entropy: None,
                witnessed: None,
            }
        };
        let p1 = save_session_start(&dir, &mk(1)).unwrap();
        let p2 = save_session_start(&dir, &mk(2)).unwrap();
        assert_eq!(p1, p2);
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names.iter().any(|n| n.contains(".replaced-")));
        let now: SessionStart =
            serde_json::from_str(&std::fs::read_to_string(&p2).unwrap()).unwrap();
        assert_eq!(now.started.started_at, 2);
        assert_eq!(now.recover_signer().unwrap(), notary.address);
        std::fs::remove_dir_all(&dir).ok();
    }
}
