//! Notary ("verifier-as-notary") side of the protocol.
//!
//! Since tlsn v0.1.0-alpha.13 there is no stock `notary-server`: an application
//! runs a `tlsn` verifier and issues attestations itself. This module is that
//! notary and is shared by the in-process ephemeral notary and the standalone
//! `notary` binary.
//!
//! Wire protocol on one stream (TCP, TLS or in-memory pipe):
//! 1. a `tlsn::Session` (MPC-TLS) until both sides close it;
//! 2. prover -> notary: bincode `attestation::request::Request`, then EOF;
//! 3. notary -> prover: bincode `attestation::Attestation`, then EOF.

use super::connection::{read_message, session_config, PeerConnection};
use super::NotaryIo;
use anyhow::{anyhow, bail, Context, Result};
use futures::AsyncWriteExt;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::str::FromStr;
use std::time::Duration;
use tlsn::attestation::request::Request as AttestationRequest;
use tlsn::attestation::signing::SignatureAlgId;
use tlsn::attestation::{Attestation, AttestationConfig, CryptoProvider};
use tlsn::config::verifier::VerifierConfig;
use tlsn::connection::{CertBinding, ConnectionInfo, TranscriptLength};
use tlsn::transcript::{ContentType, Record, TlsTranscript, TranscriptCommitment};
use tlsn::verifier::{state::CommitAccepted, Verifier, VerifierCommitStart};
use tlsn::webpki::RootCertStore;
use tlsn::{Mpc, Session, SessionHandle};
use tracing::debug;

/// Default [`NotaryPolicy::max_streams`]: above the backlog a slow notary can
/// hold, about 2350 streams for any transcript size.
pub const DEFAULT_MAX_STREAMS: usize = 3072;

/// [`NotaryPolicy::session_timeout`] of the notary in the prover's own process: an
/// interactive `tls-single` chat is one session. The `notary` binary has its own default.
pub const DEFAULT_SESSION_TIMEOUT: Duration = Duration::from_secs(900);

/// Default [`NotaryPolicy::setup_timeout`]: the time that a step of a committed run
/// has by default. A set-up that takes longer is of no use there.
pub const DEFAULT_SETUP_TIMEOUT: Duration = Duration::from_secs(90);

/// Signature scheme used for attestations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotarySignature {
    /// secp256k1 ECDSA over SHA-256.
    #[default]
    Secp256k1,
    /// secp256k1 ECDSA over Keccak-256, `r || s || v` (Solidity `ecrecover`).
    Secp256k1Eth,
}

impl FromStr for NotarySignature {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "secp256k1" | "k256" => Ok(Self::Secp256k1),
            "secp256k1eth" | "secp256k1-eth" | "eth" => Ok(Self::Secp256k1Eth),
            other => Err(format!(
                "invalid notary signature '{other}'; expected secp256k1 or secp256k1eth"
            )),
        }
    }
}

impl NotarySignature {
    pub fn alg_id(self) -> SignatureAlgId {
        match self {
            NotarySignature::Secp256k1 => SignatureAlgId::SECP256K1,
            NotarySignature::Secp256k1Eth => SignatureAlgId::SECP256K1ETH,
        }
    }
}

/// What the notary is willing to notarize and how it signs.
#[derive(Clone)]
pub struct NotaryPolicy {
    pub max_sent_data: usize,
    pub max_recv_data: usize,
    /// Raw 32-byte secp256k1 secret key.
    pub signing_key: [u8; 32],
    /// Signature algorithms the notary accepts; the prover picks one in its
    /// attestation request. The same key is used for all of them.
    pub signatures: Vec<NotarySignature>,
    pub root_store: RootCertStore,
    /// Live streams accepted per session, at most
    /// [`MAX_STREAMS_LIMIT`](super::connection::MAX_STREAMS_LIMIT). One more
    /// ends the session.
    pub max_streams: usize,
    /// How long the prover may take from its connection to the end of the MPC
    /// set-up, so that an idle connection doesn't last for `session_timeout`.
    pub setup_timeout: Duration,
    /// How long [`notarize`] may take. A session past it fails.
    pub session_timeout: Duration,
}

/// The notary's attestation config. It keeps tlsn's default extension
/// validator, which rejects every extension the prover requests: a prover
/// cannot have the notary sign a claim of its choosing.
fn attestation_config(policy: &NotaryPolicy) -> Result<AttestationConfig> {
    Ok(AttestationConfig::builder()
        .supported_signature_algs(
            policy
                .signatures
                .iter()
                .map(|s| s.alg_id())
                .collect::<Vec<_>>(),
        )
        .build()?)
}

/// Serve one notarization over `socket`.
///
/// Fails when the prover's connection is lost, or past `policy.setup_timeout`
/// or `policy.session_timeout`. Dropping the future closes the connection.
pub async fn notarize<S: NotaryIo>(socket: S, policy: &NotaryPolicy) -> Result<()> {
    let session = run_session(socket, policy);
    within(policy.session_timeout, "session", session).await
}

/// Runs `part` of a session, which fails past `limit`.
async fn within<T>(
    limit: Duration,
    part: &str,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    let result = tokio::time::timeout(limit, work).await;
    result.map_err(|_| {
        let secs = limit.as_secs_f32();
        anyhow!("{part} exceeded its deadline of {secs} s (--{part}-timeout-secs)")
    })?
}

async fn run_session<S: NotaryIo>(socket: S, policy: &NotaryPolicy) -> Result<()> {
    let session = Session::new_with_config(socket, session_config(policy.max_streams)?);
    let (driver, mut handle) = session.split();
    // Dropped on any early return (a refused session, a verifier error), which
    // closes the connection: the prover does not wait for its own timeout.
    let mut connection = PeerConnection::new("prover", tokio::spawn(driver));

    let (tls_transcript, transcript_commitments) =
        connection.run(verify(&mut handle, policy)).await?;

    handle.close();
    let (mut socket, mut request_bytes) = connection.into_io().await?;
    read_message(&mut socket, &mut request_bytes).await?;
    let request: AttestationRequest =
        bincode::deserialize(&request_bytes).context("decoding attestation request")?;

    let att_config = attestation_config(policy)?;

    let CertBinding::V1_2(binding) = tls_transcript.certificate_binding() else {
        return Err(anyhow!("unsupported TLS certificate binding version"));
    };

    let mut builder = Attestation::builder(&att_config).accept_request(request)?;
    builder
        .connection_info(ConnectionInfo {
            time: tls_transcript.time(),
            version: tls_transcript.version(),
            transcript_length: TranscriptLength {
                sent: app_data_len(tls_transcript.sent()),
                received: app_data_len(tls_transcript.recv()),
            },
        })
        .server_ephemeral_key(binding.server_ephemeral_key.clone())
        .transcript_commitments(transcript_commitments);
    let attestation = builder.build(&signing_provider(policy)?)?;
    socket.write_all(&bincode::serialize(&attestation)?).await?;
    socket.close().await?;
    debug!("attestation issued");
    Ok(())
}

/// Runs the verifier until the prover has proven its commitments.
async fn verify(
    handle: &mut SessionHandle,
    policy: &NotaryPolicy,
) -> Result<(TlsTranscript, Vec<TranscriptCommitment>)> {
    let verifier = within(policy.setup_timeout, "setup", set_up(handle, policy)).await?;
    let verifier = verifier.run().await?;
    let (output, verifier) = verifier.verify().await?.accept().await?;
    let tls_transcript = verifier.tls_transcript().clone();
    verifier.close().await?;
    Ok((tls_transcript, output.transcript_commitments))
}

/// Agrees on the sizes with the prover and runs the MPC set-up.
async fn set_up(
    handle: &mut SessionHandle,
    policy: &NotaryPolicy,
) -> Result<Verifier<CommitAccepted<Mpc>>> {
    let verifier_config = VerifierConfig::builder()
        .root_store(policy.root_store.clone())
        .build()?;

    match handle.new_verifier(verifier_config)?.commit().await? {
        VerifierCommitStart::Mpc(verifier) => {
            let cfg = verifier.config();
            if cfg.max_sent_data() > policy.max_sent_data
                || cfg.max_recv_data() > policy.max_recv_data
            {
                let msg = format!(
                    "requested limits sent={} recv={} exceed notary policy sent={} recv={}",
                    cfg.max_sent_data(),
                    cfg.max_recv_data(),
                    policy.max_sent_data,
                    policy.max_recv_data
                );
                verifier.reject(Some(&msg)).await?;
                bail!(msg);
            }
            Ok(verifier.accept().await?)
        }
        VerifierCommitStart::Proxy(verifier) => {
            verifier
                .reject(Some("this notary only supports MPC-TLS"))
                .await?;
            bail!("prover requested proxy-TLS; rejected");
        }
    }
}

fn app_data_len(records: &[Record]) -> u32 {
    records
        .iter()
        .filter(|r| matches!(r.typ, ContentType::ApplicationData))
        .map(|r| r.ciphertext.len())
        .sum::<usize>() as u32
}

/// The policy's key, for each signature algorithm it accepts.
fn signing_provider(policy: &NotaryPolicy) -> Result<CryptoProvider> {
    let mut provider = CryptoProvider::default();
    for sig in &policy.signatures {
        match sig {
            NotarySignature::Secp256k1 => provider.signer.set_secp256k1(&policy.signing_key)?,
            NotarySignature::Secp256k1Eth => {
                provider.signer.set_secp256k1eth(&policy.signing_key)?
            }
        };
    }
    Ok(provider)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prover_requested_extensions_are_rejected() {
        let policy = NotaryPolicy {
            max_sent_data: 1,
            max_recv_data: 1,
            signing_key: [0x4e; 32],
            signatures: vec![NotarySignature::Secp256k1Eth],
            root_store: RootCertStore::empty(),
            max_streams: DEFAULT_MAX_STREAMS,
            setup_timeout: DEFAULT_SETUP_TIMEOUT,
            session_timeout: DEFAULT_SESSION_TIMEOUT,
        };
        let config = attestation_config(&policy).unwrap();
        let request = |extensions: serde_json::Value| -> AttestationRequest {
            serde_json::from_value(serde_json::json!({
                "signature_alg": NotarySignature::Secp256k1Eth.alg_id(),
                "hash_alg": 2,
                "server_cert_commitment": {"alg": 2, "value": vec![0u8; 32]},
                "extensions": extensions,
            }))
            .unwrap()
        };
        assert!(Attestation::builder(&config)
            .accept_request(request(serde_json::json!([])))
            .is_ok());
        let err = Attestation::builder(&config)
            .accept_request(request(
                serde_json::json!([{"id": b"a.label", "value": [1]}]),
            ))
            .expect_err("a prover-requested extension must be rejected");
        assert!(err.to_string().contains("extension"), "{err}");
    }
}
