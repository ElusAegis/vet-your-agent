use super::disclosure::{full_disclosure_ranges, Disclosure};
use super::session_label::{eth_address, hex0x, SessionExtension, SessionStart, EXTENSION_ID};
use super::setup::ProverSession;
use anyhow::{anyhow, Context, Result};
use futures::{AsyncReadExt, AsyncWriteExt};
use tlsn::attestation::request::{Request as AttestationRequest, RequestConfig};
use tlsn::attestation::{Attestation, CryptoProvider, Secrets};
use tlsn::config::prove::ProveConfig;
use tlsn::connection::{CertBinding, HandshakeData, ServerName};
use tlsn::hash::HashAlgId;
use tlsn::prover::ProverOutput;
use tlsn::transcript::{TranscriptCommitConfig, TranscriptCommitmentKind};
use tlsn_formats::http::{DefaultHttpCommitter, HttpCommit, HttpTranscript};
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
    let ProverSession {
        prover_task,
        handle,
        driver_task,
        server_name,
        signature,
        session_start,
    } = session;
    let mut prover = prover_task.await.context("prover task panicked")??;

    // HttpTranscript is !Send, so keep it out of scope across awaits.
    let transcript_commit = {
        let transcript = HttpTranscript::parse(prover.transcript())?;
        if let Some(body) = transcript.responses.first().and_then(|r| r.body.as_ref()) {
            trace!(
                "Response body: {}",
                String::from_utf8_lossy(&body.content_data())
            );
        }

        let mut builder = TranscriptCommitConfig::builder(prover.transcript());
        match disclosure {
            // Commit to request/response parts separately (headers, bodies, ...).
            // See https://docs.tlsnotary.org/protocol/commit_strategy.html
            Disclosure::Selective => {
                DefaultHttpCommitter::default().commit_transcript(&mut builder, &transcript)?;
            }
            // Commit to exactly the ranges that will be revealed, with SHA-256
            // plaintext hashes: the EVM has a SHA-256 precompile, so a
            // contract can open these commitments (guard TlsnVerifier; tlsn's
            // default, BLAKE3, has no precompile).
            Disclosure::AllButAuthHeader => {
                builder.default_kind(TranscriptCommitmentKind::Hash {
                    alg: HashAlgId::SHA256,
                });
                let d = full_disclosure_ranges(prover.transcript(), auth_headers)?;
                for r in d.sent {
                    builder
                        .commit_sent(r)
                        .map_err(|e| anyhow!("commit sent: {e:?}"))?;
                }
                for r in d.recv {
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
    } = prover.prove(&prove_config).await?;

    let prover_transcript = prover.transcript().clone();
    let tls_transcript = prover.tls_transcript().clone();
    if let Some(start) = &session_start {
        // The handshake used the notary's client random (the notary refuses
        // otherwise; checked here too, before asking for an attestation).
        let e = start.checked_entropy()?;
        let CertBinding::V1_2(b) = tls_transcript.certificate_binding() else {
            anyhow::bail!("unsupported TLS certificate binding version");
        };
        anyhow::ensure!(
            b.client_random == e.client_random,
            "the TLS handshake used client random {}, not the notary's {}",
            hex0x(&b.client_random),
            hex0x(&e.client_random)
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
            sig: tls_transcript
                .server_signature()
                .context("server signature missing")?
                .clone(),
            binding: tls_transcript.certificate_binding().clone(),
        })
        .transcript(prover_transcript)
        .transcript_commitments(transcript_secrets, transcript_commitments);
    let (request, secrets) = builder.build(&CryptoProvider::default())?;

    // Close the MPC session and reclaim the raw notary connection.
    handle.close();
    let mut socket = driver_task.await.context("session driver panicked")??;

    socket.write_all(&bincode::serialize(&request)?).await?;
    socket.close().await?;

    let mut attestation_bytes = Vec::new();
    socket.read_to_end(&mut attestation_bytes).await?;
    anyhow::ensure!(
        !attestation_bytes.is_empty(),
        "notary closed the connection without an attestation"
    );
    let attestation: Attestation =
        bincode::deserialize(&attestation_bytes).context("decoding attestation")?;

    request
        .validate(&attestation, &CryptoProvider::default())
        .context("attestation does not match the request")?;
    if let Some(start) = &session_start {
        check_session_start(&attestation, start)?;
    }

    debug!("Notarization complete!");
    Ok((attestation, secrets))
}

/// The attestation must carry exactly one `guard.session.v2` extension for
/// the admitted start (label, host, startedAt, drand round, nonce, with
/// finishedAt >= startedAt), and the SessionStart must be signed by the
/// attestation's notary key.
fn check_session_start(
    attestation: &Attestation,
    start: &SessionStart,
) -> Result<SessionExtension> {
    let found: Vec<_> = attestation
        .body
        .extensions()
        .filter(|e| e.id == EXTENSION_ID)
        .collect();
    let [ext] = found.as_slice() else {
        anyhow::bail!(
            "attestation carries {} guard.session.v2 extensions, expected exactly one for {}",
            found.len(),
            start.started
        );
    };
    let ext = SessionExtension::abi_decode(&ext.value)?;
    let expected = start.extension_at(ext.finished_at)?;
    anyhow::ensure!(
        ext == expected,
        "attestation's guard.session.v2 {ext:?} is not the admitted start {expected:?}"
    );
    anyhow::ensure!(
        ext.finished_at >= ext.started.started_at,
        "finishedAt {} before startedAt {}",
        ext.finished_at,
        ext.started.started_at
    );
    let key = eth_address(&attestation.body.verifying_key().data)
        .context("the attestation's notary key")?;
    let signer = start.recover_signer()?;
    anyhow::ensure!(
        signer == key,
        "SessionStart signed by {}, not by the attestation's notary key {}",
        hex0x(&signer),
        hex0x(&key)
    );
    Ok(ext)
}
