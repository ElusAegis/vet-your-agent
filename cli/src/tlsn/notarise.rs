use super::commit::{events::now_ms, hold::reply_end};
use super::disclosure::{
    commit_selective, full_disclosure_ranges, parse_transcript, request_disclosure_ranges,
    Disclosure,
};
use super::session_label::{
    attestation_hash, eth_address, hex0x, SessionExtension, SessionStart, StepExtension, StepStart,
    EXTENSION_ID, STEP_EXTENSION_ID,
};
use super::setup::ProverSession;
use anyhow::{anyhow, Context, Result};
use futures::{AsyncReadExt, AsyncWriteExt};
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
        session_start,
        step_start,
        client_acks,
        expect_receipt,
        receipt_dir,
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
                // Given ranges (a proven fetch, audit B7): the HTTP is never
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
    if let Some(start) = &session_start {
        // The handshake used the notary's client random (the notary refuses
        // otherwise; checked here too, before asking for an attestation).
        let cr = match &step_start {
            Some(s) => s.client_random,
            None => start.checked_entropy()?.client_random,
        };
        let CertBinding::V1_2(b) = tls_transcript.certificate_binding() else {
            anyhow::bail!("unsupported TLS certificate binding version");
        };
        anyhow::ensure!(
            b.client_random == cr,
            "the TLS handshake used client random {}, not the notary's {}",
            hex0x(&b.client_random),
            hex0x(&cr)
        );
    }
    if let Some(b) = &client_acks {
        // v1.4: the handshake used the host's client random (bound to the acks).
        let CertBinding::V1_2(cb) = tls_transcript.certificate_binding() else {
            anyhow::bail!("session label v1.4 needs a TLS 1.2 certificate binding");
        };
        anyhow::ensure!(
            cb.client_random == b.client_random,
            "the TLS handshake used client random {}, not the acks' {}",
            hex0x(&cb.client_random),
            hex0x(&b.client_random)
        );
    }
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
    let (mut socket, mut reply) = connection.into_io().await?;

    socket.write_all(&bincode::serialize(&request)?).await?;
    socket.close().await?;

    socket.read_to_end(&mut reply).await?;
    // v1.4 host-use sessions: the notary's receipt comes first.
    let attestation_bytes = if expect_receipt {
        let (receipt, rest) = crate::tlsn::replay::split_receipt_trailer(&reply)?;
        match receipt {
            Some(r) => {
                r.verify().context("the notary's client random receipt")?;
                debug!(
                    "notary receipt: client random {} used at {}",
                    hex0x(&r.client_random),
                    r.used_at
                );
                if let Some(dir) = &receipt_dir {
                    use crate::tlsn::session_label::client_acks::receipt_file_name;
                    let p = dir.join(receipt_file_name(&r.label()));
                    if let Err(e) = std::fs::write(&p, serde_json::to_vec_pretty(&r)?) {
                        tracing::warn!("saving the notary's receipt to {}: {e}", p.display());
                    }
                }
            }
            None => debug!("the notary keeps no replay cache: no receipt"),
        }
        rest.to_vec()
    } else {
        reply
    };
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
        check_step(&attestation, step_start.as_ref())?;
    }

    if let Some(c) = &committed {
        let hash = hex0x(&attestation_hash(&attestation)?);
        c.session.event("signed", json!({"hash": hash}));
    }

    debug!("Notarization complete!");
    Ok((attestation, secrets))
}

/// v1.5: a step `s >= 1` carries exactly one `guard.step.v1` extension for
/// its admission; step 0 none (exactly v1.3's attestation).
fn check_step(attestation: &Attestation, step: Option<&StepStart>) -> Result<()> {
    let found: Vec<_> = attestation
        .body
        .extensions()
        .filter(|e| e.id == STEP_EXTENSION_ID)
        .collect();
    match (step, found.as_slice()) {
        (None, []) => Ok(()),
        (Some(s), [e]) => {
            let ext = StepExtension::abi_decode(&e.value)?;
            anyhow::ensure!(
                ext == s.extension(),
                "attestation's guard.step.v1 {ext:?} is not the admitted step {:?}",
                s.extension()
            );
            Ok(())
        }
        (s, f) => anyhow::bail!(
            "attestation carries {} guard.step.v1 extension(s) for step {}",
            f.len(),
            s.map_or(0, |s| s.step)
        ),
    }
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
