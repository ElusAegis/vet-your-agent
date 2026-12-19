//! GUARD session label v1.1 ("first started session counts").
//!
//! A notary run with `--session-log` admits at most one MPC-TLS session per
//! `(chainId, account, slot)`, and only for the account's host. Before the
//! `tlsn::Session` starts, on the same stream:
//!
//! ```text
//! prover -> notary:  b"GRD1" || u32_be(len) ||
//!                    {"chainId":..,"account":"0x..","slot":..,"host":"0x..","expiry":..,"signature":"0x<65>"}
//! notary -> prover:  u32_be(len) || {"ok":true,"startedAt":..,"signature":"0x<r||s||v>"}
//!                                 | {"ok":false,"error":"<text>"}   (then the notary closes)
//! ```
//!
//! The request is the host's EIP-712 `SessionRequest`. The notary checks it
//! (signature, expiry, and over RPC the account's `sessionPolicy()`,
//! `paused()` and `nextSlot()`, see [`admission`]), then check-and-inserts the
//! label in its fsync'ed log ([`log`]) and replies with its EIP-712
//! `SessionStart` signature. After the session it adds a `guard.session.v1`
//! extension `abi.encode(uint256 chainId, address account, uint64 slot,
//! address host, uint64 startedAt)` to the attestation. Starts are published
//! on the notary's HTTP feed (`--session-feed`) so that a withheld start is
//! reportable by anyone.

pub mod admission;
pub mod chain;
pub mod log;

pub use admission::{Admission, Refusal};
pub use chain::{AccountState, ChainView, RpcChainView, SessionPolicy, SlotState};
pub use log::{AdmitError, FileStore, LogStore, SessionLog, FEED_MAX_LIMIT};

use anyhow::{anyhow, bail, Context, Result};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tiny_keccak::{Hasher, Keccak};
use tlsn::attestation::Extension;

/// Preamble magic.
pub const MAGIC: &[u8; 4] = b"GRD1";
/// Maximum preamble / reply JSON length.
pub const MAX_LEN: usize = 1024;
/// Attestation extension id.
pub const EXTENSION_ID: &[u8] = b"guard.session.v1";
/// Refusal text for a second start of the same label.
pub const ALREADY_STARTED: &str = "slot already started";
/// A SessionRequest may expire at most this far in the future (spec v1.1 B).
pub const MAX_EXPIRY_AHEAD: u64 = 300;
/// How long ahead the prover dates its SessionRequest's expiry.
pub const REQUEST_VALIDITY: u64 = 120;
/// How long the prover waits for the notary's GRD1 reply (the notary reads
/// the chain before admitting).
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(30);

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

    /// Decode a `guard.session.v1` extension value (5 ABI words).
    pub fn abi_decode(v: &[u8]) -> Result<Self> {
        if v.len() != 160 {
            bail!("guard.session.v1 value must be 160 bytes, got {}", v.len());
        }
        let word = |i: usize| -> Result<u64> {
            let w = &v[i * 32..(i + 1) * 32];
            if w[..24].iter().any(|&b| b != 0) {
                bail!("guard.session.v1 word {i} exceeds 64 bits");
            }
            Ok(u64::from_be_bytes(w[24..].try_into().unwrap()))
        };
        let addr = |i: usize| -> Result<[u8; 20]> {
            let w = &v[i * 32..(i + 1) * 32];
            if w[..12].iter().any(|&b| b != 0) {
                bail!("guard.session.v1 word {i} is not an address");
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

    /// The attestation extension for this start.
    pub fn extension(&self) -> Extension {
        Extension {
            id: EXTENSION_ID.to_vec(),
            value: self.abi_encode(),
        }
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
}

impl SessionStart {
    pub fn label(&self) -> SessionLabel {
        self.started.label
    }

    /// Address recovered from the signature.
    pub fn recover_signer(&self) -> Result<[u8; 20]> {
        recover(&self.started.digest(), &parse_signature(&self.signature)?)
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
    let mut len = [0u8; 4];
    io.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_LEN {
        bail!("preamble length {len} exceeds {MAX_LEN}");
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
        &read_frame(io)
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
    let started = StartedSession {
        label,
        host: request.host,
        started_at,
    };
    let notary = recover(&started.digest(), &parse_signature(&signature)?)
        .context("the notary's SessionStart signature")?;
    Ok(SessionStart {
        started,
        signature,
        notary: hex0x(&notary),
    })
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
