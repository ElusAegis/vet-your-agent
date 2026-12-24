use super::attestation_hash::attestation_hash;
use super::commit::{events::now_ms, hold::reply_end};
use super::connection::read_message;
use super::disclosure::{
    commit_selective, full_disclosure_ranges, parse_transcript, request_disclosure_ranges,
    Disclosure,
};
use super::server_key::server_signature;
use super::setup::ProverSession;
use crate::encoding::hex0x;
use anyhow::{anyhow, Context, Result};
use futures::AsyncWriteExt;
use serde_json::json;
use tlsn::attestation::request::{Request as AttestationRequest, RequestConfig};
use tlsn::attestation::{Attestation, CryptoProvider, Secrets};
use tlsn::config::prove::ProveConfig;
use tlsn::connection::{CertBinding, HandshakeData, ServerName};
use tlsn::hash::HashAlgId;
use tlsn::prover::ProverOutput;
use tlsn::transcript::{TranscriptCommitConfig, TranscriptCommitmentKind};
use tracing::{debug, trace};

/// Commit to the transcript, close the MPC session and obtain a signed
/// attestation from the notary.
///
/// `disclosure` decides what is committed (and so what can later be
/// revealed); `auth_headers` names the provider's auth headers for
/// [`Disclosure::AllButAuthHeader`].
pub async fn notarise_session(
    session: ProverSession,
    disclosure: Disclosure,
    auth_headers: &[&str],
) -> Result<(Attestation, Secrets)> {
    notarise_with(session, disclosure, auth_headers, None).await
}

/// As [`notarise_session`], committing exactly the given `sent` and `recv`
/// ranges (SHA-256 plaintext hashes, keccak256 attestation hashes, as
/// [`Disclosure::AllButAuthHeader`]), one commitment per range. Only
/// committed bytes can be revealed later.
pub async fn notarise_session_ranges(
    session: ProverSession,
    sent: Vec<std::ops::Range<usize>>,
    recv: Vec<std::ops::Range<usize>>,
) -> Result<(Attestation, Secrets)> {
    notarise_with(
        session,
        Disclosure::AllButAuthHeader,
        &[],
        Some((sent, recv)),
    )
    .await
}

type Ranges = (Vec<std::ops::Range<usize>>, Vec<std::ops::Range<usize>>);

async fn notarise_with(
    session: ProverSession,
    disclosure: Disclosure,
    auth_headers: &[&str],
    ranges: Option<Ranges>,
) -> Result<(Attestation, Secrets)> {
    let ProverSession {
        prover_task,
        handle,
        mut connection,
        server_name,
        signature,
        committed,
    } = session;
    let mut prover = connection
        .run(async { Ok(prover_task.await.context("prover task panicked")??) })
        .await?;

    if let Some(c) = &committed {
        let received = prover.transcript().received();
        let hold = c.session.hold.as_ref();
        let hold = hold.map_or(Ok(0), |hold| reply_end(hold, received))?;
        let bytes = received.len() - hold;
        // The agent logs the reply, once it has read it.
        let events = &c.session.committer.events;
        let arrived = json!({"t": now_ms(), "bytes": bytes});
        events.know("reply", c.session.step, arrived);
    }

    // HttpTranscript is !Send, so keep it out of scope across awaits.
    let transcript_commit = {
        let mut builder = TranscriptCommitConfig::builder(prover.transcript());
        match disclosure {
            // Commit to request/response parts separately (headers, bodies, ...).
            // See https://docs.tlsnotary.org/protocol/commit_strategy.html
            Disclosure::Selective => {
                let transcript = parse_transcript(prover.transcript())?;
                if let Some(body) = transcript.responses.first().and_then(|r| r.body.as_ref()) {
                    trace!(
                        "Response body: {}",
                        String::from_utf8_lossy(&body.content_data())
                    );
                }
                commit_selective(&mut builder, &transcript)?
            }
            // Commit to exactly the ranges that will be revealed, with SHA-256
            // plaintext hashes: the EVM has a SHA-256 precompile, so a
            // contract can open these commitments (guard TlsnVerifier; tlsn's
            // default, BLAKE3, has no precompile).
            Disclosure::AllButAuthHeader => {
                builder.default_kind(TranscriptCommitmentKind::Hash {
                    alg: HashAlgId::SHA256,
                });
                // Given ranges (a proven fetch): the HTTP is never
                // parsed here. Any response the server sends, however framed,
                // is committed and notarised; `fetch::extract` alone decides
                // what it means (an error result is still a step). Only the
                // model-call path parses (and so refuses) a malformed reply.
                let (sent, recv) = match ranges {
                    Some(r) => r,
                    None if committed.is_some() => {
                        request_disclosure_ranges(prover.transcript(), auth_headers)?
                    }
                    None => {
                        let d = full_disclosure_ranges(prover.transcript(), auth_headers)?;
                        (d.sent, d.recv)
                    }
                };
                for r in sent {
                    builder
                        .commit_sent(r)
                        .map_err(|e| anyhow!("commit sent: {e:?}"))?;
                }
                for r in recv {
                    builder
                        .commit_recv(r)
                        .map_err(|e| anyhow!("commit recv: {e:?}"))?;
                }
            }
        }
        builder
            .build()
            .map_err(|e| anyhow!("Error building transcript commit: {e:?}"))?
    };

    let mut builder = RequestConfig::builder();
    if disclosure == Disclosure::AllButAuthHeader {
        // keccak256 for the attestation body (field hashes, Merkle tree, server
        // certificate commitment), so that a contract can rebuild the root the
        // notary signs at EVM-native cost. tlsn's default is BLAKE3.
        builder.hash_alg(HashAlgId::KECCAK256);
    }
    builder
        .signature_alg(signature.alg_id())
        .transcript_commit(transcript_commit);
    let request_config = builder.build()?;

    let mut builder = ProveConfig::builder(prover.transcript());
    if let Some(config) = request_config.transcript_commit() {
        builder.transcript_commit(config.clone());
    }
    let prove_config = builder.build()?;

    let ProverOutput {
        transcript_commitments,
        transcript_secrets,
        ..
    } = connection
        .run(async { Ok(prover.prove(&prove_config).await?) })
        .await?;

    let prover_transcript = prover.transcript().clone();
    let tls_transcript = prover.tls_transcript().clone();
    if let Some(c) = &committed {
        let CertBinding::V1_2(b) = tls_transcript.certificate_binding() else {
            anyhow::bail!("a committed session needs a TLS 1.2 certificate binding");
        };
        let h = &c.handshake;
        anyhow::ensure!(
            b.client_random == h.client_random
                && b.server_random == h.server_random
                && b.server_ephemeral_key.key == h.server_key,
            "the TLS session is not the one that was committed to"
        );
    }
    prover.close().await?;

    let mut builder = AttestationRequest::builder(&request_config);
    builder
        .server_name(ServerName::Dns(server_name.as_str().try_into()?))
        .handshake_data(HandshakeData {
            certs: tls_transcript
                .server_cert_chain()
                .context("server cert chain missing")?
                .to_vec(),
            sig: server_signature(&tls_transcript)?,
            binding: tls_transcript.certificate_binding().clone(),
        })
        .transcript(prover_transcript)
        .transcript_commitments(transcript_secrets, transcript_commitments);
    let (request, secrets) = builder.build(&CryptoProvider::default())?;

    // Close the MPC session and reclaim the raw notary connection.
    handle.close();
    let (mut socket, mut attestation) = connection.into_io().await?;

    socket.write_all(&bincode::serialize(&request)?).await?;
    socket.close().await?;

    read_message(&mut socket, &mut attestation).await?;
    anyhow::ensure!(
        !attestation.is_empty(),
        "notary closed the connection without an attestation"
    );
    let attestation: Attestation =
        bincode::deserialize(&attestation).context("decoding attestation")?;

    request
        .validate(&attestation, &CryptoProvider::default())
        .context("attestation does not match the request")?;
    if let Some(c) = &committed {
        let hash = hex0x(&attestation_hash(&attestation)?);
        c.session.event("signed", json!({"hash": hash}));
    }

    debug!("Notarization complete!");
    Ok((attestation, secrets))
}
