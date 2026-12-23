//! Commit-first sessions (guard `docs/SESSIONS.md` section 2; this repo's
//! `docs/guard-trading.md`): the host commits to a TLS connection before it
//! sends anything on it.
//!
//! ```text
//! TLS handshake -> keyHash of the server's ephemeral key -> k signatures
//!   -> V = hash(commitment, signatures) -> request with `x-guard-commitment: V`
//! ```
//!
//! The server picks a new ephemeral key for each connection, so the key names
//! the connection, and a signer signs one key per step. The notary sees a
//! plain TLSNotary session: no client random, no preamble, no extension.

use super::session_label::chain::{decode_u64, RpcChainView};
use super::session_label::client_acks::write_new_synced;
use super::session_label::{
    addr_hex, hex0x, hex_bytes, keccak256, parse_signature, recover, unix_now, SessionLabel,
    SessionSigner, REQUEST_VALIDITY,
};
use anyhow::{bail, ensure, Context, Result};
use futures::stream::{FuturesUnordered, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

pub const HEADER_NAME: &str = "x-guard-commitment";
/// `x-guard-commitment: 0x<64 hex>\r\n`.
pub const HEADER_LINE_LEN: usize = HEADER_NAME.len() + 2 + 66 + 2;
/// For all signatures of a step. The API closes a connection after 15 s
/// without a request.
pub const SIGN_TIMEOUT: Duration = Duration::from_secs(5);

/// An uncompressed secp256r1 point, `0x04 || x || y`.
pub type ServerKey = [u8; 65];

/// What the signers sign: step `step` of the duty (account, slot,
/// block_number) runs on the connection with this server key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Commitment {
    pub chain_id: u64,
    #[serde(with = "addr_hex")]
    pub account: [u8; 20],
    pub slot: u64,
    /// The block of the duty (the draw).
    pub block_number: u64,
    /// Counts the notarised sessions of the slot from 0.
    pub step: u32,
    #[serde(with = "hex_bytes")]
    pub key_hash: [u8; 32],
}

impl Commitment {
    pub fn digest(&self) -> [u8; 32] {
        keccak256(&self.words("GUARD-SESSION-COMMITMENT-v1"))
    }

    /// `abi.encode(keccak256(domain), chainId, ..., keyHash)`.
    fn words(&self, domain: &str) -> Vec<u8> {
        [
            keccak256(domain.as_bytes()),
            word(&self.chain_id.to_be_bytes()),
            word(&self.account),
            word(&self.slot.to_be_bytes()),
            word(&self.block_number.to_be_bytes()),
            word(&self.step.to_be_bytes()),
            self.key_hash,
        ]
        .concat()
    }
}

fn word(be: &[u8]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[32 - be.len()..].copy_from_slice(be);
    w
}

pub fn key_hash(key: &ServerKey) -> [u8; 32] {
    keccak256(key)
}

/// The signatures over `digest`, concatenated in ascending order of signer
/// address. Two by one signer are an error.
pub fn join_signatures(digest: &[u8; 32], signatures: &[[u8; 65]]) -> Result<Vec<u8>> {
    let mut by_signer = signatures
        .iter()
        .map(|s| Ok((recover(digest, s)?, s)))
        .collect::<Result<Vec<_>>>()?;
    by_signer.sort();
    if let Some(w) = by_signer.windows(2).find(|w| w[0].0 == w[1].0) {
        bail!("two signatures by {}", hex0x(&w[0].0));
    }
    Ok(by_signer.iter().flat_map(|(_, s)| s.to_vec()).collect())
}

/// `V`, which the request carries.
pub fn commitment_value(digest: &[u8; 32], signatures: &[u8]) -> [u8; 32] {
    keccak256(&[*digest, keccak256(signatures)].concat())
}

pub fn header_line(value: &[u8; 32]) -> String {
    format!("{HEADER_NAME}: {}\r\n", hex0x(value))
}

/// `request` with the header line directly after its request line.
pub fn insert_header_line(request: &[u8], value: &[u8; 32]) -> Result<Vec<u8>> {
    let at = request
        .windows(2)
        .position(|w| w == b"\r\n")
        .context("the request has no request line")?
        + 2;
    Ok([
        &request[..at],
        header_line(value).as_bytes(),
        &request[at..],
    ]
    .concat())
}

/// `POST /sign` of a signer: the operator asks for a signature.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignRequest {
    #[serde(flatten)]
    pub commitment: Commitment,
    /// Unix time.
    pub expiry: u64,
    #[serde(with = "hex_bytes")]
    pub signature: [u8; 65],
}

impl SignRequest {
    pub fn sign(commitment: Commitment, expiry: u64, operator: &SessionSigner) -> Result<Self> {
        Ok(Self {
            commitment,
            expiry,
            signature: operator.sign_digest(&Self::digest(&commitment, expiry))?,
        })
    }

    pub fn requester(&self) -> Result<[u8; 20]> {
        recover(
            &Self::digest(&self.commitment, self.expiry),
            &self.signature,
        )
    }

    fn digest(commitment: &Commitment, expiry: u64) -> [u8; 32] {
        let mut b = commitment.words("GUARD-SIGN-REQUEST-v1");
        b.extend(word(&expiry.to_be_bytes()));
        keccak256(&b)
    }
}

/// A signer's answer, and its record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedCommitment {
    #[serde(flatten)]
    pub commitment: Commitment,
    #[serde(with = "addr_hex")]
    pub signer: [u8; 20],
    #[serde(with = "hex_bytes")]
    pub signature: [u8; 65],
}

impl SignedCommitment {
    pub fn sign(commitment: Commitment, signer: &SessionSigner) -> Result<Self> {
        Ok(Self {
            commitment,
            signer: signer.address,
            signature: signer.sign_digest(&commitment.digest())?,
        })
    }

    pub fn verify(&self) -> Result<()> {
        let by = recover(&self.commitment.digest(), &self.signature)?;
        ensure!(
            by == self.signer,
            "signed by {}, not by {}",
            hex0x(&by),
            hex0x(&self.signer)
        );
        Ok(())
    }
}

/// What an account owes, as `ProviderPool.dutyOf(account)` gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Duty {
    pub slot: u64,
    pub block_number: u64,
    pub time: u64,
    pub deadline: u64,
}

/// The duty of `account` in `pool` at `block`; `None` when nothing is owed.
pub async fn read_duty(
    chain: &RpcChainView,
    pool: &[u8; 20],
    account: &[u8; 20],
    block: u64,
) -> Result<Option<Duty>> {
    let out = chain
        .call_with(pool, "dutyOf(address)", &[word(account)], block)
        .await?;
    // (uint256 id, uint64 slot, uint64 blockNumber, uint64 time, uint64 deadline)
    ensure!(
        out.len() == 160,
        "dutyOf(address): {} bytes, expected 160",
        out.len()
    );
    let field = |i: usize| decode_u64(&out[32 * i..32 * (i + 1)]);
    let duty = Duty {
        slot: field(1)?,
        block_number: field(2)?,
        time: field(3)?,
        deadline: field(4)?,
    };
    Ok(out.iter().any(|&b| b != 0).then_some(duty))
}

/// The operator of `account` in `pool` at `block`.
pub async fn read_operator(
    chain: &RpcChainView,
    pool: &[u8; 20],
    account: &[u8; 20],
    block: u64,
) -> Result<[u8; 20]> {
    let out = chain
        .call_with(pool, "operatorOf(address)", &[word(account)], block)
        .await?;
    ensure!(
        out.len() == 32 && out[..12] == [0; 12],
        "operatorOf(address) did not return an address"
    );
    Ok(out[12..].try_into()?)
}

/// A commit-first session to open: `NotaryConfig::commit`.
#[derive(Clone, Debug)]
pub struct CommitSession {
    pub label: SessionLabel,
    pub block_number: u64,
    pub step: u32,
    /// The account's operator in the provider pool; signs the sign requests.
    pub operator: Arc<SessionSigner>,
    /// Base URLs.
    pub signers: Vec<String>,
    /// How many signatures `V` covers.
    pub threshold: usize,
    /// Where `commitment-<step>.json` goes: the slot directory.
    pub dir: PathBuf,
}

/// A committed connection.
#[derive(Clone, Copy, Debug)]
pub struct Committed {
    pub server_key: ServerKey,
    pub value: [u8; 32],
}

impl CommitSession {
    /// The signed evidence of the step.
    pub fn commitment_file(&self) -> PathBuf {
        self.dir.join(format!("commitment-{}.json", self.step))
    }

    /// Written before the first signer is asked: no second connection may
    /// ask for this step, also after a crash.
    fn request_file(&self) -> PathBuf {
        self.dir
            .join(format!("commitment-{}.request.json", self.step))
    }

    /// Before a connection is opened: this step was not committed yet.
    pub fn check_unused(&self) -> Result<()> {
        ensure!(
            self.threshold > 0 && self.threshold <= self.signers.len(),
            "{} signatures needed, {} signers configured",
            self.threshold,
            self.signers.len()
        );
        for path in [self.request_file(), self.commitment_file()] {
            ensure!(
                !path.exists(),
                "step {} of {} is committed to another connection already ({}); a step is never retried",
                self.step,
                self.label,
                path.display()
            );
        }
        Ok(())
    }

    /// Gets the connection with `server_key` signed, and saves the evidence.
    pub async fn commit(&self, server_key: ServerKey) -> Result<Committed> {
        let commitment = Commitment {
            chain_id: self.label.chain_id,
            account: self.label.account,
            slot: self.label.slot,
            block_number: self.block_number,
            step: self.step,
            key_hash: key_hash(&server_key),
        };
        let request = SignRequest::sign(commitment, unix_now() + REQUEST_VALIDITY, &self.operator)?;
        save_new(&self.request_file(), &request)?;
        let signatures = tokio::time::timeout(SIGN_TIMEOUT, self.collect(&request))
            .await
            .with_context(|| {
                format!(
                    "fewer than {} signatures within {} s",
                    self.threshold,
                    SIGN_TIMEOUT.as_secs()
                )
            })??;
        let digest = commitment.digest();
        let signatures = join_signatures(&digest, &signatures)?;
        let value = commitment_value(&digest, &signatures);
        let mut file = serde_json::to_value(commitment)?;
        file["signatures"] = json!(hex0x(&signatures));
        file["value"] = json!(hex0x(&value));
        save_new(&self.commitment_file(), &file)?;
        Ok(Committed { server_key, value })
    }

    /// The first `threshold` valid signatures by distinct signers.
    async fn collect(&self, request: &SignRequest) -> Result<Vec<[u8; 65]>> {
        let client = &reqwest::Client::new();
        let mut answers: FuturesUnordered<_> = self
            .signers
            .iter()
            .map(|url| async move { (url, ask(client, url, request).await) })
            .collect();
        let mut signed: Vec<SignedCommitment> = Vec::new();
        let mut errors = Vec::new();
        while let Some((url, answer)) = answers.next().await {
            match answer {
                Ok(s) if signed.iter().any(|o| o.signer == s.signer) => {
                    errors.push(format!("{url}: a second answer by {}", hex0x(&s.signer)))
                }
                Ok(s) => signed.push(s),
                Err(e) => {
                    warn!("signer {url}: {e:#}");
                    errors.push(format!("{url}: {e:#}"));
                }
            }
            if signed.len() == self.threshold {
                return Ok(signed.iter().map(|s| s.signature).collect());
            }
        }
        bail!(
            "{} of {} signatures: {}",
            signed.len(),
            self.threshold,
            errors.join("; ")
        )
    }
}

async fn ask(
    client: &reqwest::Client,
    url: &str,
    request: &SignRequest,
) -> Result<SignedCommitment> {
    let response = client
        .post(format!("{}/sign", url.trim_end_matches('/')))
        .json(request)
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;
    ensure!(status.is_success(), "HTTP {status}: {body}");
    let signed: SignedCommitment = serde_json::from_str(&body).context("malformed answer")?;
    ensure!(
        signed.commitment == request.commitment,
        "the answer is for another commitment"
    );
    signed.verify()?;
    Ok(signed)
}

fn save_new(path: &Path, v: &impl Serialize) -> Result<()> {
    write_new_synced(path, &serde_json::to_vec_pretty(v)?)
}

/// `V` of a `commitment-<step>.json`, recomputed from its other fields and
/// the server key in the attestation.
pub fn check_commitment_file(path: &Path, server_key: &ServerKey) -> Result<[u8; 32]> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
    let commitment: Commitment = serde_json::from_value(v.clone())?;
    ensure!(
        commitment.key_hash == key_hash(server_key),
        "the commitment is to another server key"
    );
    let text = |k: &str| v[k].as_str().with_context(|| format!("no {k}"));
    let digest = commitment.digest();
    let signatures = hex::decode(text("signatures")?.trim_start_matches("0x"))?;
    let each = signatures
        .chunks(65)
        .map(|s| parse_signature(&hex0x(s)))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        !each.is_empty() && join_signatures(&digest, &each)? == signatures,
        "the signatures are not in ascending order of signer"
    );
    let value = commitment_value(&digest, &signatures);
    ensure!(
        text("value")? == hex0x(&value),
        "the value does not recompute"
    );
    Ok(value)
}

/// As [`check_commitment_file`], and `sent` (the notarised request) carries
/// the value where it belongs.
pub fn check_sent_request(path: &Path, server_key: &ServerKey, sent: &[u8]) -> Result<()> {
    let line = header_line(&check_commitment_file(path, server_key)?);
    let at = sent
        .windows(2)
        .position(|w| w == b"\r\n")
        .map_or(sent.len(), |i| i + 2);
    ensure!(
        sent[at..].starts_with(line.as_bytes()),
        "the request does not carry the commitment after its request line"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlsn::session_label::parse_address;
    use alloy_sol_types::SolValue;
    use axum::{http::StatusCode, routing::post, Json, Router};

    const SERVER_KEY: ServerKey = {
        let mut k = [0x11; 65];
        k[0] = 4;
        k
    };

    fn signer(byte: u8) -> SessionSigner {
        SessionSigner::new(&[byte; 32]).unwrap()
    }

    fn commitment() -> Commitment {
        Commitment {
            chain_id: 31337,
            account: [0xa1; 20],
            slot: 7,
            block_number: 1234,
            step: 2,
            key_hash: key_hash(&SERVER_KEY),
        }
    }

    /// Against an independent ABI encoder.
    #[test]
    fn digests_are_the_abi_encodings() {
        let c = commitment();
        let words = |domain: &str| {
            (
                alloy_primitives::keccak256(domain),
                alloy_primitives::U256::from(c.chain_id),
                alloy_primitives::Address::from(c.account),
                c.slot,
                c.block_number,
                c.step,
                alloy_primitives::B256::from(c.key_hash),
            )
        };
        let digest = alloy_primitives::keccak256(words("GUARD-SESSION-COMMITMENT-v1").abi_encode());
        assert_eq!(c.digest(), digest.0);
        let (d, id, a, s, b, n, k) = words("GUARD-SIGN-REQUEST-v1");
        let request = alloy_primitives::keccak256((d, id, a, s, b, n, k, 99u64).abi_encode());
        assert_eq!(SignRequest::digest(&c, 99), request.0);

        let signature = signer(1).sign_digest(&c.digest()).unwrap();
        let value = (digest, alloy_primitives::keccak256(signature)).abi_encode();
        assert_eq!(
            commitment_value(&c.digest(), &signature),
            alloy_primitives::keccak256(value).0
        );
    }

    /// The vectors of the SP1 program (guard `zk/session/tests/vectors`).
    #[test]
    fn values_match_the_program() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../fixtures/session-v1.json")).unwrap();
        let steps = v["steps"].as_array().unwrap();
        assert!(!steps.is_empty());
        for s in steps {
            let bytes = |k: &str| hex::decode(&s[k].as_str().unwrap()[2..]).unwrap();
            let c = Commitment {
                chain_id: v["chainId"].as_u64().unwrap(),
                account: parse_address(v["account"].as_str().unwrap()).unwrap(),
                slot: v["slot"].as_u64().unwrap(),
                block_number: v["blockNumber"].as_u64().unwrap(),
                step: s["step"].as_u64().unwrap() as u32,
                key_hash: key_hash(&bytes("serverEphemeralKey").try_into().unwrap()),
            };
            assert_eq!(hex0x(&c.key_hash), s["keyHash"]);
            assert_eq!(hex0x(&c.digest()), s["commitment"]);
            let value = commitment_value(&c.digest(), &bytes("signatures"));
            assert_eq!(hex0x(&value), s["value"]);
            assert_eq!(header_line(&value), s["headerLine"]);
        }
    }

    #[test]
    fn signatures_are_ordered_by_signer() {
        let digest = commitment().digest();
        let mut signers = [signer(1), signer(2), signer(3)];
        let sign = |s: &SessionSigner| s.sign_digest(&digest).unwrap();
        let given: Vec<_> = signers.iter().map(sign).collect();
        signers.sort_by_key(|s| s.address);
        let sorted = signers.iter().flat_map(sign).collect::<Vec<u8>>();
        assert_eq!(join_signatures(&digest, &given).unwrap(), sorted);
        let turned: Vec<_> = given.iter().rev().copied().collect();
        assert_eq!(join_signatures(&digest, &turned).unwrap(), sorted);
        assert!(join_signatures(&digest, &[given[0], given[0]]).is_err());
    }

    #[test]
    fn header_line_follows_the_request_line() {
        let line = header_line(&[0xab; 32]);
        assert_eq!(line.len(), HEADER_LINE_LEN);
        assert_eq!(
            line,
            format!("x-guard-commitment: 0x{}\r\n", "ab".repeat(32))
        );
        let sent = insert_header_line(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", &[0xab; 32]).unwrap();
        assert_eq!(
            String::from_utf8(sent).unwrap(),
            format!("GET / HTTP/1.1\r\n{line}Host: h\r\n\r\n")
        );
        assert!(insert_header_line(b"GET /", &[0; 32]).is_err());
    }

    /// A signer that answers with `signer`, or refuses.
    async fn stub(signer: Option<SessionSigner>) -> String {
        let signer = Arc::new(signer);
        let sign = move |Json(r): Json<SignRequest>| async move {
            match signer.as_ref() {
                Some(s) => {
                    let signed = SignedCommitment::sign(r.commitment, s).unwrap();
                    Ok(Json(signed))
                }
                None => Err(StatusCode::CONFLICT),
            }
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().route("/sign", post(sign));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    fn session(name: &str, signers: Vec<String>, threshold: usize) -> CommitSession {
        let dir = std::env::temp_dir().join(format!("guard-commit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let c = commitment();
        CommitSession {
            label: SessionLabel {
                chain_id: c.chain_id,
                account: c.account,
                slot: c.slot,
            },
            block_number: c.block_number,
            step: c.step,
            operator: Arc::new(signer(9)),
            signers,
            threshold,
            dir,
        }
    }

    #[tokio::test]
    async fn threshold_of_signers_commits_once() {
        let urls = vec![
            stub(None).await,
            stub(Some(signer(1))).await,
            stub(Some(signer(2))).await,
        ];
        let s = session("once", urls, 2);
        s.check_unused().unwrap();
        let committed = s.commit(SERVER_KEY).await.unwrap();
        let value = check_commitment_file(&s.commitment_file(), &SERVER_KEY).unwrap();
        assert_eq!(value, committed.value);
        assert!(check_commitment_file(&s.commitment_file(), &[4; 65]).is_err());
        assert!(s.check_unused().is_err());
        assert!(s.commit([4; 65]).await.is_err(), "no second connection");
        std::fs::remove_dir_all(&s.dir).unwrap();
    }

    #[tokio::test]
    async fn too_few_signatures_spend_the_step() {
        // One signer behind two URLs is one signer.
        let urls = vec![
            stub(Some(signer(1))).await,
            stub(Some(signer(1))).await,
            stub(None).await,
        ];
        let s = session("few", urls, 2);
        let e = s.commit(SERVER_KEY).await.unwrap_err().to_string();
        assert!(e.contains("1 of 2 signatures") && e.contains("409"), "{e}");
        assert!(!s.commitment_file().exists());
        assert!(s.check_unused().is_err());
        std::fs::remove_dir_all(&s.dir).unwrap();
    }

    #[tokio::test]
    async fn silent_signer_ends_the_step_in_time() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let s = session("silent", vec![url], 1);
        let started = std::time::Instant::now();
        let e = s.commit(SERVER_KEY).await.unwrap_err().to_string();
        assert!(e.contains("fewer than 1 signatures within 5 s"), "{e}");
        assert!(started.elapsed() < SIGN_TIMEOUT + Duration::from_secs(2));
        std::fs::remove_dir_all(&s.dir).unwrap();
    }
}
