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

use super::connection::{session_config, PeerConnection};
use super::session_label::{unix_now, SessionStart};
use super::NotaryIo;
use anyhow::{anyhow, bail, Context, Result};
use futures::{AsyncReadExt, AsyncWriteExt};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tlsn::attestation::request::Request as AttestationRequest;
use tlsn::attestation::signing::SignatureAlgId;
use tlsn::attestation::{Attestation, AttestationConfig, CryptoProvider};
use tlsn::config::verifier::VerifierConfig;
use tlsn::connection::{CertBinding, ConnectionInfo, TranscriptLength};
use tlsn::transcript::{ContentType, Record, TlsTranscript, TranscriptCommitment};
use tlsn::verifier::VerifierCommitStart;
use tlsn::webpki::RootCertStore;
use tlsn::{Session, SessionHandle};
use tracing::debug;

/// Default [`NotaryPolicy::max_streams`]: above the backlog a slow notary can
/// hold, about 2350 streams for any transcript size.
pub const DEFAULT_MAX_STREAMS: usize = 3072;

/// Default [`NotaryPolicy::session_timeout`]. An interactive `tls-single` chat
/// is one session.
pub const DEFAULT_SESSION_TIMEOUT: Duration = Duration::from_secs(900);

/// Signature scheme used for attestations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotarySignature {
    /// secp256k1 ECDSA over SHA-256.
    #[default]
    Secp256k1,
    /// secp256k1 ECDSA over Keccak-256, `r || s || v` (Solidity `ecrecover`).
    Secp256k1Eth,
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
    /// How long [`notarize`] may take. A session past it fails.
    pub session_timeout: Duration,
}

/// The notary's attestation config. It keeps tlsn's default extension
/// validator, which rejects every extension the prover requests: only the
/// notary adds extensions (the GUARD `guard.session.v2` label), so a prover
/// cannot smuggle in a label of its choosing.
pub fn attestation_config(policy: &NotaryPolicy) -> Result<AttestationConfig> {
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
/// With `guard` (an admitted GUARD session, v1.2) the MPC-TLS follower
/// refuses any TLS client random but the session's, and the notary adds the
/// `guard.session.v2` extension (with `finishedAt` = its clock after the
/// session closed) to the attestation itself; extensions requested by the
/// prover are still rejected by tlsn's default validator.
///
/// Fails when the prover's connection is lost or `policy.session_timeout`
/// passes. Dropping the future closes the connection.
pub async fn notarize<S: NotaryIo>(
    socket: S,
    policy: &NotaryPolicy,
    guard: Option<&SessionStart>,
) -> Result<()> {
    tokio::time::timeout(policy.session_timeout, run_session(socket, policy, guard))
        .await
        .map_err(|_| {
            anyhow!(
                "session exceeded its deadline of {} s (--session-timeout-secs)",
                policy.session_timeout.as_secs_f32()
            )
        })?
}

async fn run_session<S: NotaryIo>(
    socket: S,
    policy: &NotaryPolicy,
    guard: Option<&SessionStart>,
) -> Result<()> {
    let client_random = guard
        .map(|s| s.checked_entropy().map(|e| e.client_random))
        .transpose()?;
    let session = Session::new_with_config(socket, session_config(policy.max_streams)?);
    let (driver, mut handle) = session.split();
    let mut connection = PeerConnection::new("prover", tokio::spawn(driver));

    let (tls_transcript, transcript_commitments) = connection
        .run(verify(&mut handle, policy, client_random))
        .await?;
    let finished_at = unix_now();

    handle.close();
    let (mut socket, mut request_bytes) = connection.into_io().await?;
    socket.read_to_end(&mut request_bytes).await?;
    let request: AttestationRequest =
        bincode::deserialize(&request_bytes).context("decoding attestation request")?;

    let CertBinding::V1_2(binding) = tls_transcript.certificate_binding() else {
        return Err(anyhow!("unsupported TLS certificate binding version"));
    };
    if let Some(cr) = client_random {
        // Belt and braces: the follower already enforced it.
        anyhow::ensure!(
            binding.client_random == cr,
            "session used another TLS client random than the admitted one"
        );
    }

    let att_config = attestation_config(policy)?;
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
    if let Some(start) = guard {
        builder.extension(start.extension_at(finished_at)?.extension());
    }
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
    client_random: Option<[u8; 32]>,
) -> Result<(TlsTranscript, Vec<TranscriptCommitment>)> {
    let verifier_config = VerifierConfig::builder()
        .root_store(policy.root_store.clone())
        .build()?;

    let verifier = match handle.new_verifier(verifier_config)?.commit().await? {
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
            match client_random {
                // Vendored tlsn patch: the follower fails the handshake with
                // "client random mismatch" on any other client random.
                Some(cr) => verifier.accept_with_client_random(cr).await?.run().await?,
                None => verifier.accept().await?.run().await?,
            }
        }
        VerifierCommitStart::Proxy(verifier) => {
            verifier
                .reject(Some("this notary only supports MPC-TLS"))
                .await?;
            bail!("prover requested proxy-TLS; rejected");
        }
    };

    let (output, verifier) = verifier.verify().await?.accept().await?;
    let tls_transcript = verifier.tls_transcript().clone();
    verifier.close().await?;
    Ok((tls_transcript, output.transcript_commitments))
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

    /// A prover-requested `guard.session.v2` extension (any extension) in the
    /// attestation request is rejected by the notary's config.
    #[test]
    fn prover_requested_extensions_are_rejected() {
        let policy = NotaryPolicy {
            max_sent_data: 1,
            max_recv_data: 1,
            signing_key: [0x4e; 32],
            signatures: vec![NotarySignature::Secp256k1Eth],
            root_store: RootCertStore::empty(),
            max_streams: DEFAULT_MAX_STREAMS,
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
        let ext = crate::tlsn::session_label::SessionExtension {
            started: crate::tlsn::session_label::StartedSession {
                label: "31337:0x00000000000000000000000000000000000a11ce:7"
                    .parse()
                    .unwrap(),
                host: [0x11; 20],
                started_at: 1,
            },
            finished_at: 2,
            drand_round: 3,
            nonce: [4; 32],
            drand_signature: [5; 48],
        }
        .extension();
        let err = Attestation::builder(&config)
            .accept_request(request(
                serde_json::json!([{"id": ext.id, "value": ext.value}]),
            ))
            .expect_err("a prover-requested guard.session.v2 extension must be rejected");
        println!("rejected: {err}");
        assert!(err.to_string().contains("extension"), "{err}");
    }
}
