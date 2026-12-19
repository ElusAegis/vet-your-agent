//! GUARD session label v1 ("first started session counts").
//!
//! A notary run with `--session-log` admits at most one MPC-TLS session per
//! `(chainId, account, slot)`. Before the `tlsn::Session` starts, on the same
//! stream:
//!
//! ```text
//! prover -> notary:  b"GRD1" || u32_be(len) || {"chainId":..,"account":"0x..","slot":..}
//! notary -> prover:  u32_be(len) || {"ok":true,"startedAt":..,"signature":"0x<r||s||v>"}
//!                                 | {"ok":false,"error":"<text>"}   (then the notary closes)
//! ```
//!
//! Admission is a check-and-insert under a mutex, appended to a JSON-lines log
//! and fsync'ed before the reply. The notary signs an EIP-712 `SessionStart`
//! with its attestation key and, after the session, adds a `guard.session.v1`
//! extension `abi.encode(uint256 chainId, address account, uint64 slot,
//! uint64 startedAt)` to the attestation.

use anyhow::{anyhow, bail, Context, Result};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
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

pub const DOMAIN_NAME: &str = "GUARD SessionLog";
pub const DOMAIN_VERSION: &str = "1";
const DOMAIN_TYPE: &str = "EIP712Domain(string name,string version,uint256 chainId)";
const SESSION_START_TYPE: &str =
    "SessionStart(uint256 chainId,address account,uint64 slot,uint64 startedAt)";

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn u64_word(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn unix_now() -> u64 {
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

mod addr_hex {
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
    /// `abi.encode(uint256 chainId, address account, uint64 slot, uint64 startedAt)`.
    pub fn abi_encode(&self, started_at: u64) -> Vec<u8> {
        let mut v = Vec::with_capacity(128);
        v.extend_from_slice(&u64_word(self.chain_id));
        let mut a = [0u8; 32];
        a[12..].copy_from_slice(&self.account);
        v.extend_from_slice(&a);
        v.extend_from_slice(&u64_word(self.slot));
        v.extend_from_slice(&u64_word(started_at));
        v
    }

    /// Decode a `guard.session.v1` extension value into (label, startedAt).
    pub fn abi_decode(v: &[u8]) -> Result<(Self, u64)> {
        if v.len() != 128 {
            bail!("guard.session.v1 value must be 128 bytes, got {}", v.len());
        }
        let word = |i: usize| -> Result<u64> {
            let w = &v[i * 32..(i + 1) * 32];
            if w[..24].iter().any(|&b| b != 0) {
                bail!("guard.session.v1 word {i} exceeds 64 bits");
            }
            Ok(u64::from_be_bytes(w[24..].try_into().unwrap()))
        };
        if v[32..44].iter().any(|&b| b != 0) {
            bail!("guard.session.v1 account is not an address");
        }
        let mut account = [0u8; 20];
        account.copy_from_slice(&v[44..64]);
        Ok((
            Self {
                chain_id: word(0)?,
                account,
                slot: word(2)?,
            },
            word(3)?,
        ))
    }

    /// The attestation extension for a session started at `started_at`.
    pub fn extension(&self, started_at: u64) -> Extension {
        Extension {
            id: EXTENSION_ID.to_vec(),
            value: self.abi_encode(started_at),
        }
    }

    pub fn domain_separator(&self) -> [u8; 32] {
        let mut b = Vec::with_capacity(128);
        b.extend_from_slice(&keccak256(DOMAIN_TYPE.as_bytes()));
        b.extend_from_slice(&keccak256(DOMAIN_NAME.as_bytes()));
        b.extend_from_slice(&keccak256(DOMAIN_VERSION.as_bytes()));
        b.extend_from_slice(&u64_word(self.chain_id));
        keccak256(&b)
    }

    pub fn struct_hash(&self, started_at: u64) -> [u8; 32] {
        let mut b = Vec::with_capacity(160);
        b.extend_from_slice(&keccak256(SESSION_START_TYPE.as_bytes()));
        b.extend_from_slice(&self.abi_encode(started_at));
        keccak256(&b)
    }

    /// EIP-712 digest `keccak256(0x1901 || domainSeparator || structHash)`.
    pub fn digest(&self, started_at: u64) -> [u8; 32] {
        let mut b = Vec::with_capacity(66);
        b.extend_from_slice(&[0x19, 0x01]);
        b.extend_from_slice(&self.domain_separator());
        b.extend_from_slice(&self.struct_hash(started_at));
        keccak256(&b)
    }

    fn key(&self) -> (u64, [u8; 20], u64) {
        (self.chain_id, self.account, self.slot)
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

/// Signs `SessionStart` with the notary key (RFC 6979, low-s, `v` = 27/28).
pub struct SessionSigner {
    key: SigningKey,
    pub address: [u8; 20],
}

impl SessionSigner {
    pub fn new(secret: &[u8; 32]) -> Result<Self> {
        let key = SigningKey::from_slice(secret).context("invalid notary secret key")?;
        let address = vk_address(key.verifying_key());
        Ok(Self { key, address })
    }

    /// Compressed SEC1 public key (as in attestations).
    pub fn public_key_sec1(&self) -> Vec<u8> {
        self.key.verifying_key().to_sec1_bytes().to_vec()
    }

    pub fn sign(&self, label: &SessionLabel, started_at: u64) -> Result<[u8; 65]> {
        let (sig, rec) = self
            .key
            .sign_prehash_recoverable(&label.digest(started_at))
            .map_err(|e| anyhow!("signing SessionStart: {e}"))?;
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
}

/// Recover the signer address of a `SessionStart` signature (`r||s||v`).
pub fn recover_signer(label: &SessionLabel, started_at: u64, sig: &[u8]) -> Result<[u8; 20]> {
    if sig.len() != 65 {
        bail!("SessionStart signature must be 65 bytes");
    }
    let s = Signature::from_slice(&sig[..64]).context("invalid SessionStart signature")?;
    if s.normalize_s().is_some() {
        bail!("SessionStart signature is not low-s");
    }
    let v = match sig[64] {
        27 | 28 => sig[64] - 27,
        o => bail!("SessionStart signature v = {o}, expected 27 or 28"),
    };
    let rec = RecoveryId::from_byte(v).expect("0 or 1");
    let vk = VerifyingKey::recover_from_prehash(&label.digest(started_at), &s, rec)
        .context("recovering SessionStart signer")?;
    Ok(vk_address(&vk))
}

/// What the prover gets back from an admitted start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStart {
    #[serde(flatten)]
    pub label: SessionLabel,
    pub started_at: u64,
    /// `0x` hex `r || s || v`.
    pub signature: String,
    /// Address recovered from the signature (the notary's Ethereum address).
    pub notary: String,
}

impl SessionLabel {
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
}

/// Write `start` into `dir` (see [`SessionLabel::session_start_file`]),
/// fsync'ed: it is what a watcher needs for `reportAbort` if the run dies.
pub fn save_session_start(dir: &Path, start: &SessionStart) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join(start.label.session_start_file());
    let mut f = File::create(&path).with_context(|| format!("creating {}", path.display()))?;
    f.write_all(serde_json::to_string_pretty(start)?.as_bytes())?;
    f.sync_all()?;
    Ok(path)
}

// ---------------------------------------------------------------- session log

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum LogLine {
    #[serde(rename = "start", rename_all = "camelCase")]
    Start {
        chain_id: u64,
        account: String,
        slot: u64,
        started_at: u64,
        peer: String,
        signature: String,
    },
    #[serde(rename = "refused", rename_all = "camelCase")]
    Refused {
        chain_id: u64,
        account: String,
        slot: u64,
        at: u64,
        peer: String,
    },
}

/// Why an admission was not granted.
#[derive(Debug)]
pub enum AdmitError {
    /// The label was already started (refusal logged).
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

struct LogInner {
    file: File,
    started: HashMap<(u64, [u8; 20], u64), u64>,
}

/// Append-only JSON-lines log of admitted (and refused) session starts.
pub struct SessionLog {
    path: PathBuf,
    inner: Mutex<LogInner>,
}

impl SessionLog {
    /// Open (or create) the log and reload the admitted labels. A truncated
    /// last line (crash mid-append, never fsync'ed, so never acknowledged) is
    /// ignored; any other malformed line is an error.
    pub fn open(path: &Path) -> Result<Self> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening session log {}", path.display()))?;
        let mut text = String::new();
        file.read_to_string(&mut text)
            .with_context(|| format!("reading session log {}", path.display()))?;
        let mut started = HashMap::new();
        let lines: Vec<&str> = text.split('\n').collect();
        for (i, line) in lines.iter().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let parsed: LogLine = match serde_json::from_str(line) {
                Ok(l) => l,
                Err(_) if i + 1 == lines.len() => continue, // unterminated tail
                Err(e) => bail!(
                    "{}:{}: malformed session log line: {e}",
                    path.display(),
                    i + 1
                ),
            };
            if let LogLine::Start {
                chain_id,
                account,
                slot,
                started_at,
                ..
            } = parsed
            {
                let account = parse_address(&account)?;
                started
                    .entry((chain_id, account, slot))
                    .or_insert(started_at);
            }
        }
        if !text.is_empty() && !text.ends_with('\n') {
            // Drop the unterminated tail so the next append starts a new line.
            let keep = text.rfind('\n').map_or(0, |i| i + 1);
            tracing::warn!(
                "session log {}: dropping {} byte(s) of an unterminated last line",
                path.display(),
                text.len() - keep
            );
            file.set_len(keep as u64)?;
            file.sync_data()?;
        }
        file.seek(SeekFrom::End(0))?;
        Ok(Self {
            path: path.to_path_buf(),
            inner: Mutex::new(LogInner { file, started }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().started.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// When `label` was started, if it was.
    pub fn started_at(&self, label: &SessionLabel) -> Option<u64> {
        self.inner
            .lock()
            .unwrap()
            .started
            .get(&label.key())
            .copied()
    }

    /// Atomically check-and-insert `label`: sign, append, fsync, then return
    /// `(startedAt, signature)`. Blocking (fsync); call off the async runtime.
    pub fn admit(
        &self,
        label: &SessionLabel,
        peer: &str,
        signer: &SessionSigner,
    ) -> std::result::Result<(u64, [u8; 65]), AdmitError> {
        self.admit_at(label, peer, signer, unix_now())
    }

    pub fn admit_at(
        &self,
        label: &SessionLabel,
        peer: &str,
        signer: &SessionSigner,
        now: u64,
    ) -> std::result::Result<(u64, [u8; 65]), AdmitError> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let account = hex0x(&label.account);
        if let Some(&started_at) = g.started.get(&label.key()) {
            let line = LogLine::Refused {
                chain_id: label.chain_id,
                account,
                slot: label.slot,
                at: now,
                peer: peer.into(),
            };
            // Best effort: the refusal is evidence, but failing to log it must
            // not turn a refusal into anything else.
            if let Err(e) = append(&mut g.file, &line) {
                tracing::error!("session log: could not record refusal: {e:#}");
            }
            return Err(AdmitError::AlreadyStarted { started_at });
        }
        let sig = signer.sign(label, now).map_err(AdmitError::Internal)?;
        let line = LogLine::Start {
            chain_id: label.chain_id,
            account,
            slot: label.slot,
            started_at: now,
            peer: peer.into(),
            signature: hex0x(&sig),
        };
        append(&mut g.file, &line).map_err(AdmitError::Internal)?;
        g.started.insert(label.key(), now);
        Ok((now, sig))
    }
}

fn append(file: &mut File, line: &LogLine) -> Result<()> {
    let mut b = serde_json::to_vec(line)?;
    b.push(b'\n');
    file.write_all(&b).context("appending to session log")?;
    file.sync_data().context("fsync session log")?;
    Ok(())
}

// ---------------------------------------------------------------- wire

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Reply {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    started_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

async fn write_frame<S: AsyncWrite + Unpin>(io: &mut S, json: &[u8]) -> Result<()> {
    let mut b = Vec::with_capacity(4 + json.len());
    b.extend_from_slice(&(json.len() as u32).to_be_bytes());
    b.extend_from_slice(json);
    io.write_all(&b).await?;
    io.flush().await?;
    Ok(())
}

async fn read_frame<S: AsyncRead + Unpin>(io: &mut S) -> Result<Vec<u8>> {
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

async fn reply_err<S: AsyncWrite + Unpin>(io: &mut S, error: &str) -> Result<()> {
    let r = Reply {
        ok: false,
        started_at: None,
        signature: None,
        error: Some(error.into()),
    };
    write_frame(io, &serde_json::to_vec(&r)?).await?;
    io.close().await.ok();
    Ok(())
}

/// Notary side: read and validate the preamble, admit the label, reply.
/// Returns the label and startedAt on admission; on refusal the error reply
/// has been sent and the stream closed, and an error is returned.
pub async fn serve_preamble<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    log: &Arc<SessionLog>,
    signer: &Arc<SessionSigner>,
    peer: &str,
) -> Result<(SessionLabel, u64)> {
    let mut magic = [0u8; 4];
    io.read_exact(&mut magic)
        .await
        .context("reading GRD1 preamble")?;
    if &magic != MAGIC {
        reply_err(io, "expected GRD1 session preamble").await?;
        bail!("stream does not start with GRD1");
    }
    let label: SessionLabel = match read_frame(io)
        .await
        .and_then(|b| serde_json::from_slice(&b).context("decoding preamble JSON"))
    {
        Ok(l) => l,
        Err(e) => {
            reply_err(io, &format!("invalid preamble: {e:#}")).await?;
            return Err(e);
        }
    };
    let (log2, signer2, peer2) = (log.clone(), signer.clone(), peer.to_string());
    let res = tokio::task::spawn_blocking(move || log2.admit(&label, &peer2, &signer2))
        .await
        .context("session log task panicked")?;
    match res {
        Ok((started_at, sig)) => {
            let r = Reply {
                ok: true,
                started_at: Some(started_at),
                signature: Some(hex0x(&sig)),
                error: None,
            };
            write_frame(io, &serde_json::to_vec(&r)?).await?;
            Ok((label, started_at))
        }
        Err(e) => {
            reply_err(io, &e.reply_text()).await?;
            match e {
                AdmitError::AlreadyStarted { started_at } => {
                    bail!("refused {label}: {ALREADY_STARTED} (at {started_at})")
                }
                AdmitError::Internal(e) => Err(e.context(format!("admitting {label}"))),
            }
        }
    }
}

/// Prover side: send the preamble and wait for the notary's answer. Fails
/// with the notary's error text when refused. The signature is checked to
/// recover to some address, returned in [`SessionStart::notary`].
pub async fn request_session_start<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    label: &SessionLabel,
) -> Result<SessionStart> {
    let json = serde_json::to_vec(label)?;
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
    let sig = hex::decode(signature.trim_start_matches("0x")).context("GRD1 signature hex")?;
    let notary = recover_signer(label, started_at, &sig)?;
    Ok(SessionStart {
        label: *label,
        started_at,
        signature,
        notary: hex0x(&notary),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    const KEY: [u8; 32] = [0x4e; 32];

    fn vector_label() -> SessionLabel {
        "31337:0x00000000000000000000000000000000000a11ce:7"
            .parse()
            .unwrap()
    }

    fn tmp_log(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "guard-session-{name}-{}-{}.jsonl",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn spec_test_vector() {
        let label = vector_label();
        let started_at = 1_766_000_000;
        let signer = SessionSigner::new(&KEY).unwrap();
        let digest = label.digest(started_at);
        let sig = signer.sign(&label, started_at).unwrap();
        println!("notary address  = {}", hex0x(&signer.address));
        println!("domainSeparator = {}", hex0x(&label.domain_separator()));
        println!(
            "structHash      = {}",
            hex0x(&label.struct_hash(started_at))
        );
        println!("digest          = {}", hex0x(&digest));
        println!("signature       = {}", hex0x(&sig));
        println!("extension value = {}", hex0x(&label.abi_encode(started_at)));
        // Deterministic (RFC 6979), low-s, v in {27, 28}, recovers the signer.
        assert_eq!(sig, signer.sign(&label, started_at).unwrap());
        assert!(sig[64] == 27 || sig[64] == 28);
        assert_eq!(
            recover_signer(&label, started_at, &sig).unwrap(),
            signer.address
        );
        // Pinned; cross-checked with Foundry `cast wallet sign --data` on the
        // equivalent EIP-712 typed data and `cast keccak` of the type strings.
        assert_eq!(
            hex0x(&keccak256(DOMAIN_TYPE.as_bytes())),
            "0xc2f8787176b8ac6bf7215b4adcc1e069bf4ab82d9ab1df05a57a91d425935b6e"
        );
        assert_eq!(
            hex0x(&keccak256(SESSION_START_TYPE.as_bytes())),
            "0xe5b918171f4a273cca4cd5a77486a33e3cff715c04980bdb8587660eb5aa3bb5"
        );
        assert_eq!(
            hex0x(&signer.address),
            "0x2f59f55ddf70be7d77ee4cf752cf3ecf88a76846"
        );
        assert_eq!(
            hex0x(&digest),
            "0x3569b7da30623c7f9639fd56d0f41e697a76a431204104ec6cacd1c1d6165b28"
        );
        assert_eq!(
            hex0x(&sig),
            "0x8c1e5dfde5e193ef9ff22f3456a61fdc512f69aaa07234b02ce8901ec2345a9e\
             31d11e8825fe4e6ffa38d78e5be0fc86e6d6763c166e959cc6a37365116f7e811c"
        );
        assert_eq!(label.abi_decode_roundtrip(started_at), (label, started_at));
    }

    impl SessionLabel {
        fn abi_decode_roundtrip(&self, t: u64) -> (SessionLabel, u64) {
            SessionLabel::abi_decode(&self.abi_encode(t)).unwrap()
        }
    }

    #[test]
    fn label_parsing() {
        let l = vector_label();
        assert_eq!(
            l.to_string(),
            "31337:0x00000000000000000000000000000000000a11ce:7"
        );
        let upper: SessionLabel = "31337:0x00000000000000000000000000000000000A11CE:7"
            .parse()
            .unwrap();
        assert_eq!(upper, l);
        assert_eq!(
            serde_json::to_string(&l).unwrap(),
            r#"{"chainId":31337,"account":"0x00000000000000000000000000000000000a11ce","slot":7}"#
        );
        assert!("1:0x12:3".parse::<SessionLabel>().is_err());
        assert!(serde_json::from_str::<SessionLabel>(
            r#"{"chainId":1,"account":"0x00000000000000000000000000000000000a11ce","slot":7,"x":1}"#
        )
        .is_err());
    }

    #[test]
    fn concurrent_admissions_admit_exactly_one() {
        let path = tmp_log("concurrency");
        let log = Arc::new(SessionLog::open(&path).unwrap());
        let signer = Arc::new(SessionSigner::new(&KEY).unwrap());
        let n = 50;
        let barrier = Arc::new(Barrier::new(n));
        let handles: Vec<_> = (0..n)
            .map(|i| {
                let (log, signer, barrier) = (log.clone(), signer.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    log.admit(
                        &vector_label(),
                        &format!("127.0.0.1:{}", 40000 + i),
                        &signer,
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
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            text.lines()
                .filter(|l| l.contains(r#""kind":"start""#))
                .count(),
            1
        );
        assert_eq!(
            text.lines()
                .filter(|l| l.contains(r#""kind":"refused""#))
                .count(),
            n - 1
        );
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_wire_admissions_admit_exactly_one() {
        use tokio_util::compat::TokioAsyncReadCompatExt;
        let path = tmp_log("wire");
        let log = Arc::new(SessionLog::open(&path).unwrap());
        let signer = Arc::new(SessionSigner::new(&KEY).unwrap());
        let mut tasks = Vec::new();
        for i in 0..50 {
            let (a, b) = tokio::io::duplex(4096);
            let (log, signer) = (log.clone(), signer.clone());
            tokio::spawn(async move {
                let mut b = b.compat();
                let _ = serve_preamble(&mut b, &log, &signer, &format!("peer{i}")).await;
            });
            tasks.push(tokio::spawn(async move {
                request_session_start(&mut a.compat(), &vector_label()).await
            }));
        }
        let mut ok = Vec::new();
        let mut errs = Vec::new();
        for t in tasks {
            match t.await.unwrap() {
                Ok(s) => ok.push(s),
                Err(e) => errs.push(format!("{e:#}")),
            }
        }
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].notary, hex0x(&signer.address));
        assert_eq!(errs.len(), 49);
        assert!(errs.iter().all(|e| e.contains(ALREADY_STARTED)), "{errs:?}");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn restart_reloads_and_still_refuses() {
        let path = tmp_log("restart");
        let signer = SessionSigner::new(&KEY).unwrap();
        let other = SessionLabel {
            slot: 8,
            ..vector_label()
        };
        {
            let log = SessionLog::open(&path).unwrap();
            let (t, _) = log.admit_at(&vector_label(), "p1", &signer, 100).unwrap();
            assert_eq!(t, 100);
        }
        // Simulate a crash mid-append (unterminated, never acknowledged).
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(br#"{"kind":"start","chainId":31337,"acc"#)
            .unwrap();
        let log = SessionLog::open(&path).unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log.started_at(&vector_label()), Some(100));
        assert!(matches!(
            log.admit(&vector_label(), "p2", &signer),
            Err(AdmitError::AlreadyStarted { started_at: 100 })
        ));
        assert!(log.admit(&other, "p3", &signer).is_ok());
        drop(log);
        let log = SessionLog::open(&path).unwrap();
        assert_eq!(log.len(), 2);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.lines().any(|l| l.contains(r#""kind":"refused""#)));
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn refuses_streams_without_magic_and_oversized_preambles() {
        use tokio_util::compat::TokioAsyncReadCompatExt;
        let path = tmp_log("magic");
        let log = Arc::new(SessionLog::open(&path).unwrap());
        let signer = Arc::new(SessionSigner::new(&KEY).unwrap());
        for bad in [b"XXXX\0\0\0\x02{}".to_vec(), {
            let mut v = MAGIC.to_vec();
            v.extend_from_slice(&2000u32.to_be_bytes());
            v
        }] {
            let (a, b) = tokio::io::duplex(4096);
            let mut a = a.compat();
            a.write_all(&bad).await.unwrap();
            let mut b = b.compat();
            assert!(serve_preamble(&mut b, &log, &signer, "p").await.is_err());
            drop(b);
            let reply: Reply = serde_json::from_slice(&read_frame(&mut a).await.unwrap()).unwrap();
            assert!(!reply.ok);
        }
        assert!(log.is_empty());
        std::fs::remove_file(&path).ok();
    }
}
