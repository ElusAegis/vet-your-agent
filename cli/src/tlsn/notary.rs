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
//!
//! Session label v1.4 (`super::replay`): a `GRD4` host-use preamble before
//! step 1 (read by the caller), and the receipt trailer before the
//! attestation in step 3.

use super::session_label::{unix_now, GuardAdmitted, SessionLog, SessionStart};
use super::NotaryIo;
use anyhow::{anyhow, bail, Context, Result};
use futures::{AsyncReadExt, AsyncWriteExt};
use serde::{Deserialize, Serialize};
use tlsn::attestation::request::Request as AttestationRequest;
use tlsn::attestation::signing::SignatureAlgId;
use tlsn::attestation::{Attestation, AttestationConfig, CryptoProvider};
use tlsn::config::verifier::VerifierConfig;
use tlsn::connection::{CertBinding, ConnectionInfo, TranscriptLength};
use tlsn::transcript::ContentType;
use tlsn::verifier::{VerifierCommitStart, VerifierOutput};
use tlsn::webpki::RootCertStore;
use tlsn::Session;
use tracing::debug;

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
    /// Session label v1.4 (optional): refuse any client random this notary
    /// has taken part in before (checked inside MPC-TLS, before the
    /// ClientHello reaches the server). `None`: upstream behaviour.
    pub replay_cache: Option<std::sync::Arc<super::replay::ReplayCache>>,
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
/// With `host_use` (a verified v1.4 `GRD4` preamble) the follower refuses any
/// client random but the host's; with the replay cache the client random is
/// recorded when MPC-TLS receives it, and a notary-signed receipt is added
/// right before the prover can first learn server data after the handshake
/// (none if the session fails before); it is sent to the prover before the
/// attestation.
pub async fn notarize<S: NotaryIo>(
    socket: S,
    policy: &NotaryPolicy,
    guard: Option<&SessionStart>,
    host_use: Option<std::sync::Arc<super::replay::HostUseSession>>,
) -> Result<()> {
    let admitted = guard.map(|s| GuardAdmitted {
        start: s.clone(),
        step: None,
    });
    notarize_inner(socket, policy, admitted.as_ref(), None, host_use).await
}

/// Session label v1.5: notarize an admitted step (0 = the v1.3 session,
/// byte-identical attestation; `s >= 1` adds `guard.step.v1` and uses the
/// step's client random). With `log`, the attestation's hash is logged
/// (fsync'ed) before it is sent: the `prevAttestation` the next step needs.
pub async fn notarize_guard<S: NotaryIo>(
    socket: S,
    policy: &NotaryPolicy,
    admitted: &GuardAdmitted,
    log: Option<std::sync::Arc<SessionLog>>,
) -> Result<()> {
    notarize_inner(socket, policy, Some(admitted), log, None).await
}

async fn notarize_inner<S: NotaryIo>(
    socket: S,
    policy: &NotaryPolicy,
    guard: Option<&GuardAdmitted>,
    log: Option<std::sync::Arc<SessionLog>>,
    host_use: Option<std::sync::Arc<super::replay::HostUseSession>>,
) -> Result<()> {
    anyhow::ensure!(
        policy.replay_cache.is_none() || host_use.is_some() || guard.is_some(),
        "{}: this notary keeps a replay cache and needs the host's HostUse (GRD4 preamble) for every session",
        super::replay::HOST_USE_REFUSED
    );
    let client_random = match (guard, &host_use) {
        (Some(g), _) => Some(g.client_random()?),
        (None, Some(u)) => Some(u.client_random),
        (None, None) => None,
    };
    let receipt: std::sync::Arc<
        std::sync::Mutex<Option<super::session_label::client_acks::ClientRandomReceipt>>,
    > = Default::default();
    let receipt_signer = match &host_use {
        Some(_) => Some(std::sync::Arc::new(
            super::session_label::SessionSigner::new(&policy.signing_key)?,
        )),
        None => None,
    };
    let session = Session::new(socket);
    let (driver, mut handle) = session.split();
    let driver_task = tokio::spawn(driver);
    // On any early return (a refused session: wrong or replayed client
    // random, verifier error) the driver task would keep the connection open
    // and the prover would wait for it until its own timeout: abort it, which
    // drops the socket. A no-op once the driver has finished.
    struct AbortOnDrop(tokio::task::AbortHandle);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _driver_guard = AbortOnDrop(driver_task.abort_handle());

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
            // Vendored tlsn patch: with a v1.2/v1.3 start the follower fails
            // the handshake with "client random mismatch" on any other client
            // random; with the v1.4 replay cache it refuses a client random
            // seen before and records it (before the ClientHello reaches the
            // server). Without either this is upstream `accept()`.
            // v1.4 with a host-use preamble: the follower already refuses any
            // other client random (exact match). The receipt is NOT signed
            // when the cache records the client random but in the server data
            // hook, right before the follower first helps the prover learn
            // server data after the handshake (and with the hook a session
            // that reached no server data is refused at the close): a session
            // that fails before the reply has no receipt.
            let check = policy.replay_cache.clone().map(|c| {
                tlsn::verifier::ClientRandomCheck(std::sync::Arc::new(move |cr: &[u8; 32]| {
                    c.check_in_async(cr)
                }))
            });
            let server_data = match (&policy.replay_cache, &host_use, &receipt_signer) {
                (Some(c), Some(u), Some(k)) => {
                    let (c, u, k, slot) = (c.clone(), u.clone(), k.clone(), receipt.clone());
                    Some(tlsn::verifier::ServerDataHook(std::sync::Arc::new(
                        move || {
                            let r = super::replay::ReplayCache::blocking(|| {
                                c.add_receipt(&u.client_random, |t| u.sign_receipt(&k, t))
                            })?;
                            *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(r);
                            Ok(())
                        },
                    )))
                }
                _ => None,
            };
            match (client_random, check, server_data) {
                (None, None, None) => verifier.accept().await?.run().await?,
                (cr, check, server_data) => {
                    verifier
                        .accept_with_follower_hooks(cr, check, server_data)
                        .await?
                        .run()
                        .await?
                }
            }
        }
        VerifierCommitStart::Proxy(verifier) => {
            verifier
                .reject(Some("this notary only supports MPC-TLS"))
                .await?;
            bail!("prover requested proxy-TLS; rejected");
        }
    };

    let (
        VerifierOutput {
            transcript_commitments,
            ..
        },
        verifier,
    ) = verifier.verify().await?.accept().await?;

    let tls_transcript = verifier.tls_transcript().clone();
    verifier.close().await?;
    let finished_at = unix_now();

    let app_data_len = |records: &[tlsn::transcript::Record]| -> u32 {
        records
            .iter()
            .filter(|r| matches!(r.typ, ContentType::ApplicationData))
            .map(|r| r.ciphertext.len())
            .sum::<usize>() as u32
    };
    let sent_len = app_data_len(tls_transcript.sent());
    let recv_len = app_data_len(tls_transcript.recv());

    handle.close();
    let mut socket = driver_task
        .await
        .context("notary session driver panicked")??;

    let mut request_bytes = Vec::new();
    socket.read_to_end(&mut request_bytes).await?;
    let request: AttestationRequest =
        bincode::deserialize(&request_bytes).context("decoding attestation request")?;

    let mut provider = CryptoProvider::default();
    for sig in &policy.signatures {
        match sig {
            NotarySignature::Secp256k1 => provider.signer.set_secp256k1(&policy.signing_key)?,
            NotarySignature::Secp256k1Eth => {
                provider.signer.set_secp256k1eth(&policy.signing_key)?
            }
        };
    }
    let att_config = attestation_config(policy)?;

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

    let mut builder = Attestation::builder(&att_config).accept_request(request)?;
    builder
        .connection_info(ConnectionInfo {
            time: tls_transcript.time(),
            version: tls_transcript.version(),
            transcript_length: TranscriptLength {
                sent: sent_len,
                received: recv_len,
            },
        })
        .server_ephemeral_key(binding.server_ephemeral_key.clone())
        .transcript_commitments(transcript_commitments);
    if let Some(g) = guard {
        for ext in g.extensions(finished_at)? {
            builder.extension(ext);
        }
    }
    let attestation = builder.build(&provider)?;
    if let (Some(g), Some(log)) = (guard, log) {
        // v1.5: the next step chains to this attestation; log its hash
        // before the prover gets it.
        let hash = super::session_label::attestation_hash(&attestation)?;
        let (label, step) = (g.start.label(), g.step_index());
        tokio::task::spawn_blocking(move || log.record_attestation(&label, step, &hash))
            .await
            .context("session log task")??;
    }

    if host_use.is_some() {
        let r = receipt.lock().unwrap_or_else(|p| p.into_inner()).clone();
        socket
            .write_all(&super::replay::receipt_trailer(r.as_ref())?)
            .await?;
    }
    socket.write_all(&bincode::serialize(&attestation)?).await?;
    socket.close().await?;
    debug!("attestation issued");
    Ok(())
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
            replay_cache: None,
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
