//! GUARD session label v1.5: per-step admission (guard `docs/FETCH.md`
//! section 2; this repo's `docs/guard-fetch.md`).
//!
//! Step 0 of a slot is admitted exactly as in v1.3 (`GRD1` preamble, host
//! `SessionRequest`, witness quorum, `SessionStart`/`SessionStartV3`): same
//! bytes, same attestation. A slot's later notarised sessions (model calls
//! and fetches of a multi-step trace) are each admitted with a `GRD5`
//! preamble carrying the host's EIP-712 `StepRequest`:
//!
//! ```text
//! prover -> notary:  b"GRD5" || u32_be(len) ||
//!                    {"chainId":..,"account":"0x..","slot":..,"step":s,"prevAttestation":"0x<32>",
//!                     "host":"0x..","expiry":..,"signature":"0x<65>"}
//! notary -> prover:  u32_be(len) || {"ok":true, <StepStart fields>} | {"ok":false,"error":"<text>"}
//! ```
//!
//! The notary admits step `s >= 1` only if its log holds the slot's start
//! (step 0) and steps `1..s-1`, never admitted `s`, the host is the start's
//! host, and `prevAttestation` is the hash ([`attestation_hash`]) of the
//! attestation it signed for step `s-1`. It derives
//! `client_random_s = sha256("GUARD-TLS-CR-STEP-v1" || client_random_0 || u32_be(s) || prevAttestation)`
//! ([`derive_step_client_random`]), logs (fsync) and publishes the admission
//! before it replies, and the attestation carries the slot's
//! `guard.session.v2` extension (the step-0 start's values, this session's
//! `finishedAt`) plus `guard.step.v1` = `abi.encode(uint32 step, bytes32
//! prevAttestation, uint64 admittedAt)` ([`StepExtension`]).
//!
//! The attestation hash is what the notary's secp256k1eth signature is over:
//! `keccak256(BCS(header))` = `keccak256(id (16) || u32_le(version) ||
//! u8 alg || u8 32 || root (32))` (guard `TlsnAttestation.sol`).

use super::{
    addr_hex, hex0x, hex_bytes, keccak256, parse_signature, read_frame, recover, write_frame,
    SessionLabel, SessionSigner, SessionStart,
};
use anyhow::{bail, Context, Result};
use futures::{AsyncRead, AsyncWrite, AsyncWriteExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tlsn::attestation::Extension;

/// Preamble magic of a step request.
pub const STEP_MAGIC: &[u8; 4] = b"GRD5";
/// Attestation extension id of a step `s >= 1`.
pub const STEP_EXTENSION_ID: &[u8] = b"guard.step.v1";
/// Domain tag of the per-step client random derivation.
pub const STEP_CLIENT_RANDOM_DOMAIN: &[u8] = b"GUARD-TLS-CR-STEP-v1";
/// The notary admits at most this many steps per slot (step 0 included);
/// the AID's `fetch.maxSteps` (attester check) is usually far lower.
pub const MAX_STEPS_PER_SLOT: u32 = 64;

pub const STEP_REQUEST_TYPE: &str = "StepRequest(uint256 chainId,address account,uint64 slot,uint32 step,bytes32 prevAttestation,address host,uint64 expiry)";
pub const STEP_START_TYPE: &str = "StepStart(uint256 chainId,address account,uint64 slot,uint32 step,bytes32 prevAttestation,bytes32 clientRandom,uint64 admittedAt)";

/// Refusal texts (sent to the prover; tests match on them).
pub const STEP_NOT_STARTED: &str = "slot not started (step 0 not admitted)";
pub const STEP_ALREADY_ADMITTED: &str = "step already admitted";
pub const STEP_SKIPPED: &str = "step skipped";
pub const STEP_PREV_NOT_ATTESTED: &str = "previous step not attested";
pub const STEP_WRONG_PREV: &str = "wrong prevAttestation";
pub const STEP_WRONG_HOST: &str = "host is not the slot's host";
pub const STEP_TOO_MANY: &str = "too many steps for the slot";
pub const STEP_TOO_LATE: &str = "step too late after the previous step";

/// Default bound on `admittedAt(s) - admittedAt(s-1)` (`admittedAt(0)` =
/// the slot's `startedAt`), enforced at the admission of step `s` (audit
/// B10). The gap holds step `s-1`'s whole session (a model call's reply,
/// a fetch's server answer) and the host's work between the two.
pub const DEFAULT_MAX_STEP_GAP: u64 = 60;

fn word_u64(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_addr(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

fn typed_digest(label: &SessionLabel, type_string: &str, words: &[[u8; 32]]) -> [u8; 32] {
    let mut s = keccak256(type_string.as_bytes()).to_vec();
    for w in words {
        s.extend_from_slice(w);
    }
    let mut b = vec![0x19, 0x01];
    b.extend_from_slice(&label.domain_separator());
    b.extend_from_slice(&keccak256(&s));
    keccak256(&b)
}

/// `sha256("GUARD-TLS-CR-STEP-v1" || client_random_0 || u32_be(step) || prevAttestation)`.
pub fn derive_step_client_random(
    client_random_0: &[u8; 32],
    step: u32,
    prev_attestation: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(STEP_CLIENT_RANDOM_DOMAIN);
    h.update(client_random_0);
    h.update(step.to_be_bytes());
    h.update(prev_attestation);
    h.finalize().into()
}

fn json_bytes(v: &Value, what: &str) -> Result<Vec<u8>> {
    match v {
        Value::Array(a) => a
            .iter()
            .map(|b| {
                b.as_u64()
                    .filter(|x| *x < 256)
                    .map(|x| x as u8)
                    .with_context(|| format!("{what}: not a byte"))
            })
            .collect(),
        Value::String(h) => hex::decode(h.trim_start_matches("0x")).context(what.to_string()),
        _ => bail!("{what}: not a byte array"),
    }
}

/// [`attestation_hash`] of an attestation header as tlsn serialises it to
/// JSON (`{"id":[16],"version":0,"root":{"alg":n,"value":[..]}}`).
pub fn header_hash(header: &Value) -> Result<[u8; 32]> {
    let id = json_bytes(&header["id"], "header.id")?;
    anyhow::ensure!(id.len() == 16, "header.id must be 16 bytes");
    let version = header["version"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .context("header.version")?;
    let alg = header["root"]["alg"]
        .as_u64()
        .and_then(|v| u8::try_from(v).ok())
        .context("header.root.alg")?;
    let root = json_bytes(&header["root"]["value"], "header.root.value")?;
    anyhow::ensure!(root.len() < 128, "header.root too long");
    let mut b = id;
    b.extend_from_slice(&version.to_le_bytes());
    b.push(alg);
    b.push(root.len() as u8);
    b.extend_from_slice(&root);
    Ok(keccak256(&b))
}

/// `keccak256(BCS(attestation.header))`: the digest the notary's
/// secp256k1eth signature is over, and the `prevAttestation` of the next step.
pub fn attestation_hash(att: &tlsn::attestation::Attestation) -> Result<[u8; 32]> {
    header_hash(&serde_json::to_value(&att.header).context("serialising attestation header")?)
}

/// [`attestation_hash`] of the attestation inside a JSON presentation.
pub fn presentation_attestation_hash(presentation: &Value) -> Result<[u8; 32]> {
    header_hash(&presentation["attestation"]["header"])
}

/// [`presentation_attestation_hash`] of a presentation file.
pub fn presentation_file_attestation_hash(path: &std::path::Path) -> Result<[u8; 32]> {
    let v: Value = serde_json::from_slice(
        &std::fs::read(path).with_context(|| format!("reading {}", path.display()))?,
    )
    .with_context(|| format!("parsing {}", path.display()))?;
    presentation_attestation_hash(&v)
}

/// The host's signed request to start step `step >= 1` of a slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StepRequest {
    pub chain_id: u64,
    #[serde(with = "addr_hex")]
    pub account: [u8; 20],
    pub slot: u64,
    pub step: u32,
    #[serde(with = "hex_bytes")]
    pub prev_attestation: [u8; 32],
    #[serde(with = "addr_hex")]
    pub host: [u8; 20],
    pub expiry: u64,
    /// `0x` hex `r || s || v` over the EIP-712 `StepRequest`.
    pub signature: String,
}

impl StepRequest {
    pub fn label(&self) -> SessionLabel {
        SessionLabel {
            chain_id: self.chain_id,
            account: self.account,
            slot: self.slot,
        }
    }

    pub fn digest(&self) -> [u8; 32] {
        let l = self.label();
        typed_digest(
            &l,
            STEP_REQUEST_TYPE,
            &[
                word_u64(l.chain_id),
                word_addr(&l.account),
                word_u64(l.slot),
                word_u64(self.step as u64),
                self.prev_attestation,
                word_addr(&self.host),
                word_u64(self.expiry),
            ],
        )
    }

    /// Host: sign a request for `step` of `label`.
    pub fn sign(
        host: &SessionSigner,
        label: &SessionLabel,
        step: u32,
        prev_attestation: [u8; 32],
        expiry: u64,
    ) -> Result<Self> {
        let mut r = Self {
            chain_id: label.chain_id,
            account: label.account,
            slot: label.slot,
            step,
            prev_attestation,
            host: host.address,
            expiry,
            signature: String::new(),
        };
        r.signature = hex0x(&host.sign_digest(&r.digest())?);
        Ok(r)
    }

    /// Fails unless the signature is a valid low-s signature by `host`.
    pub fn verify_signature(&self) -> Result<()> {
        let signer = recover(&self.digest(), &parse_signature(&self.signature)?)?;
        if signer != self.host {
            bail!(
                "StepRequest signed by {}, not host {}",
                hex0x(&signer),
                hex0x(&self.host)
            );
        }
        Ok(())
    }
}

/// A notary-admitted step: what the log keeps, the feed serves and the
/// prover saves (`step-start-<chainId>-<account>-<slot>-<step>.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepStart {
    #[serde(flatten)]
    pub label: SessionLabel,
    pub step: u32,
    #[serde(with = "hex_bytes")]
    pub prev_attestation: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub client_random: [u8; 32],
    pub admitted_at: u64,
    #[serde(with = "addr_hex")]
    pub host: [u8; 20],
    /// `0x` hex `r || s || v` over the EIP-712 `StepStart`.
    pub signature: String,
}

impl StepStart {
    pub fn digest(&self) -> [u8; 32] {
        let l = &self.label;
        typed_digest(
            l,
            STEP_START_TYPE,
            &[
                word_u64(l.chain_id),
                word_addr(&l.account),
                word_u64(l.slot),
                word_u64(self.step as u64),
                self.prev_attestation,
                self.client_random,
                word_u64(self.admitted_at),
            ],
        )
    }

    pub fn recover_signer(&self) -> Result<[u8; 20]> {
        recover(&self.digest(), &parse_signature(&self.signature)?)
    }

    /// Fails unless the client random is the derivation from `start` (the
    /// slot's step 0) and the step is signed by `start`'s notary.
    pub fn check_against(&self, start: &SessionStart) -> Result<()> {
        anyhow::ensure!(
            self.label == start.label(),
            "step start for {} is not of slot {}",
            self.label,
            start.label()
        );
        anyhow::ensure!(self.step >= 1, "step 0 is the SessionStart");
        let cr0 = start.checked_entropy()?.client_random;
        let expected = derive_step_client_random(&cr0, self.step, &self.prev_attestation);
        anyhow::ensure!(
            expected == self.client_random,
            "step {} clientRandom {} is not the derivation {}",
            self.step,
            hex0x(&self.client_random),
            hex0x(&expected)
        );
        let notary = start.recover_signer()?;
        let signer = self.recover_signer()?;
        anyhow::ensure!(
            signer == notary,
            "StepStart signed by {}, not the slot's notary {}",
            hex0x(&signer),
            hex0x(&notary)
        );
        anyhow::ensure!(
            self.host == start.started.host,
            "step host {} is not the slot's host {}",
            hex0x(&self.host),
            hex0x(&start.started.host)
        );
        Ok(())
    }

    /// The `guard.step.v1` extension for this step.
    pub fn extension(&self) -> StepExtension {
        StepExtension {
            step: self.step,
            prev_attestation: self.prev_attestation,
            admitted_at: self.admitted_at,
        }
    }

    /// File name under which the prover saves it.
    pub fn file_name(&self) -> String {
        step_start_file(&self.label, self.step)
    }
}

/// `step-start-<chainId>-<account>-<slot>-<step>.json`.
pub fn step_start_file(label: &SessionLabel, step: u32) -> String {
    format!(
        "step-start-{}-{}-{}-{step}.json",
        label.chain_id,
        hex0x(&label.account),
        label.slot
    )
}

/// The `guard.step.v1` attestation extension: `abi.encode(uint32 step,
/// bytes32 prevAttestation, uint64 admittedAt)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepExtension {
    pub step: u32,
    #[serde(with = "hex_bytes")]
    pub prev_attestation: [u8; 32],
    pub admitted_at: u64,
}

impl StepExtension {
    pub fn abi_encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(96);
        v.extend_from_slice(&word_u64(self.step as u64));
        v.extend_from_slice(&self.prev_attestation);
        v.extend_from_slice(&word_u64(self.admitted_at));
        v
    }

    pub fn abi_decode(v: &[u8]) -> Result<Self> {
        anyhow::ensure!(
            v.len() == 96,
            "guard.step.v1 value must be 96 bytes, got {}",
            v.len()
        );
        anyhow::ensure!(
            v[..28].iter().all(|&b| b == 0) && v[64..88].iter().all(|&b| b == 0),
            "guard.step.v1: non-canonical words"
        );
        Ok(Self {
            step: u32::from_be_bytes(v[28..32].try_into().unwrap()),
            prev_attestation: v[32..64].try_into().unwrap(),
            admitted_at: u64::from_be_bytes(v[88..96].try_into().unwrap()),
        })
    }

    pub fn extension(&self) -> Extension {
        Extension {
            id: STEP_EXTENSION_ID.to_vec(),
            value: self.abi_encode(),
        }
    }
}

/// What the notary admitted on one connection: a slot's step 0 (v1.3
/// start) or a later step of it.
#[derive(Clone, Debug)]
pub struct GuardAdmitted {
    /// The slot's step-0 start (for a step, as the log holds it).
    pub start: SessionStart,
    /// `Some` for a step `s >= 1`.
    pub step: Option<StepStart>,
}

impl GuardAdmitted {
    pub fn step_index(&self) -> u32 {
        self.step.as_ref().map_or(0, |s| s.step)
    }

    /// The TLS client random this session must use.
    pub fn client_random(&self) -> Result<[u8; 32]> {
        Ok(match &self.step {
            Some(s) => s.client_random,
            None => self.start.checked_entropy()?.client_random,
        })
    }

    /// The attestation's extensions, finished at `finished_at`: step 0
    /// exactly v1.3's (`guard.session.v2` only).
    pub fn extensions(&self, finished_at: u64) -> Result<Vec<Extension>> {
        let mut v = vec![self.start.extension_at(finished_at)?.extension()];
        if let Some(s) = &self.step {
            v.push(s.extension().extension());
        }
        Ok(v)
    }
}

// ---------------------------------------------------------------- wire

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StepReply {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
    pub start: Option<StepStart>,
}

pub(crate) async fn reply_step_err<S: AsyncWrite + Unpin>(io: &mut S, error: &str) -> Result<()> {
    let r = StepReply {
        ok: false,
        error: Some(error.into()),
        start: None,
    };
    write_frame(io, &serde_json::to_vec(&r)?).await?;
    io.close().await.ok();
    Ok(())
}

pub(crate) async fn reply_step_ok<S: AsyncWrite + Unpin>(io: &mut S, s: &StepStart) -> Result<()> {
    let r = StepReply {
        ok: true,
        error: None,
        start: Some(s.clone()),
    };
    write_frame(io, &serde_json::to_vec(&r)?).await
}

/// A step admission that may be retried on a new connection: the notary
/// closed or reset the connection, or timed out, before it answered the
/// `GRD5` preamble (closed at its door, say), or it refused with a "retry"
/// reason. Nothing was consumed, except when the notary admitted the step
/// and the reply was lost; a retry is then refused as already admitted, so
/// retrying is safe either way.
#[derive(Debug)]
pub struct StepRetryable(pub String);

impl std::fmt::Display for StepRetryable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StepRetryable {}

/// Whether `e` is a [`StepRetryable`] (anywhere in its chain).
pub fn step_retryable(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<StepRetryable>())
}

/// Prover side: send the host-signed step request (`GRD5`) and wait (at
/// most [`super::REPLY_TIMEOUT`]) for the notary's admission. Fails with the
/// notary's error text when refused. Checks the notary's signature and the
/// client random against `start` (the slot's step 0). A failure before the
/// notary's reply, or a "retry" refusal, is a [`StepRetryable`].
pub async fn request_step_start<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    request: &StepRequest,
    start: &SessionStart,
) -> Result<StepStart> {
    let exchange = async {
        let json = serde_json::to_vec(request)?;
        let mut b = Vec::with_capacity(8 + json.len());
        b.extend_from_slice(STEP_MAGIC);
        b.extend_from_slice(&(json.len() as u32).to_be_bytes());
        b.extend_from_slice(&json);
        io.write_all(&b).await.context("sending GRD5 preamble")?;
        io.flush().await?;
        read_frame(io)
            .await
            .context("reading the notary's GRD5 reply (does it speak session label v1.5?)")
    };
    let frame = match tokio::time::timeout(super::REPLY_TIMEOUT, exchange).await {
        Ok(Ok(f)) => f,
        Ok(Err(e)) => return Err(anyhow::Error::new(StepRetryable(format!("{e:#}")))),
        Err(_) => {
            return Err(anyhow::Error::new(StepRetryable(
                "the notary did not answer the GRD5 preamble in time".into(),
            )))
        }
    };
    let reply: StepReply =
        serde_json::from_slice(&frame).context("decoding the notary's GRD5 reply")?;
    if !reply.ok {
        let reason = reply.error.unwrap_or_else(|| "no reason given".into());
        let text = format!(
            "notary refused step {} of {}: {reason}",
            request.step,
            request.label()
        );
        if reason.ends_with("retry") {
            return Err(anyhow::Error::new(StepRetryable(text)));
        }
        bail!(text);
    }
    let s = reply.start.context("GRD5 reply without the step start")?;
    anyhow::ensure!(
        s.label == request.label()
            && s.step == request.step
            && s.prev_attestation == request.prev_attestation
            && s.host == request.host,
        "the notary's step start {s:?} does not match the request"
    );
    s.check_against(start)
        .context("the notary's step start (session label v1.5)")?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{vector_label, HOST_KEY, NOTARY_KEY};
    use super::*;

    #[test]
    fn step_request_signature_and_vectors() {
        let host = SessionSigner::new(&HOST_KEY).unwrap();
        let r = StepRequest::sign(&host, &vector_label(), 1, [0xaa; 32], 1_766_000_300).unwrap();
        r.verify_signature().unwrap();
        println!(
            "StepRequest typehash = {}",
            hex0x(&keccak256(STEP_REQUEST_TYPE.as_bytes()))
        );
        println!("StepRequest digest   = {}", hex0x(&r.digest()));
        println!("StepRequest sig      = {}", r.signature);
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<StepRequest>(&json).unwrap(), r);
        for f in [
            |r: &mut StepRequest| r.step = 2,
            |r: &mut StepRequest| r.prev_attestation[0] ^= 1,
            |r: &mut StepRequest| r.slot += 1,
            |r: &mut StepRequest| r.expiry += 1,
        ] {
            let mut bad = r.clone();
            f(&mut bad);
            assert!(bad.verify_signature().is_err());
        }
        // Client random derivation, exactly as specified.
        let cr = derive_step_client_random(&[0x11; 32], 3, &[0x22; 32]);
        let mut pre = STEP_CLIENT_RANDOM_DOMAIN.to_vec();
        pre.extend_from_slice(&[0x11; 32]);
        pre.extend_from_slice(&3u32.to_be_bytes());
        pre.extend_from_slice(&[0x22; 32]);
        assert_eq!(cr, <[u8; 32]>::from(Sha256::digest(&pre)));
        assert_ne!(cr, derive_step_client_random(&[0x11; 32], 4, &[0x22; 32]));
        let _ = NOTARY_KEY;
    }

    #[test]
    fn step_extension_roundtrip() {
        let e = StepExtension {
            step: 7,
            prev_attestation: [0x5a; 32],
            admitted_at: 1_766_000_123,
        };
        let enc = e.abi_encode();
        assert_eq!(enc.len(), 96);
        assert_eq!(StepExtension::abi_decode(&enc).unwrap(), e);
        let mut bad = enc.clone();
        bad[0] = 1;
        assert!(StepExtension::abi_decode(&bad).is_err());
        assert!(StepExtension::abi_decode(&enc[..64]).is_err());
    }

    #[test]
    fn header_hash_matches_the_solidity_rule() {
        // keccak256(abi.encodePacked(headerId, uint32(0), uint8(3), uint8(32), root))
        let h = serde_json::json!({"id": vec![1u8; 16], "version": 0,
            "root": {"alg": 3, "value": vec![2u8; 32]}});
        let mut b = vec![1u8; 16];
        b.extend_from_slice(&[0, 0, 0, 0, 3, 32]);
        b.extend_from_slice(&[2u8; 32]);
        assert_eq!(header_hash(&h).unwrap(), keccak256(&b));
        let mut wrong = h.clone();
        wrong["id"] = serde_json::json!(vec![1u8; 15]);
        assert!(header_hash(&wrong).is_err());
    }
}
