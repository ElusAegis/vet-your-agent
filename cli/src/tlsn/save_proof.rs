use super::disclosure::{parse_transcript, partition, request_disclosure_ranges, Disclosure};
use crate::providers::Provider;
use crate::utils::unix_now;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tlsn::attestation::presentation::Presentation;
use tlsn::attestation::{Attestation, CryptoProvider, Secrets};
use tlsn::transcript::TranscriptProof;

/// Write what `disclosure` reveals of a session with `provider` to a new file in `dir`.
pub fn save_to_file<P: Provider>(
    dir: &Path,
    name: &str,
    attestation: &Attestation,
    provider: &P,
    secrets: &Secrets,
    disclosure: Disclosure,
) -> Result<PathBuf> {
    let proof = match disclosure {
        Disclosure::Selective => build_transcript_proof(secrets, provider),
        Disclosure::AllButAuthHeader => {
            let auth_headers = provider.request_censor_headers();
            let ranges = request_disclosure_ranges(secrets.transcript(), auth_headers);
            ranges.and_then(|(sent, recv)| ranges_proof(secrets, &sent, &recv))
        }
    }
    .context("building transcript proof")?;
    let path = proof_path(dir, name);
    ensure_dir(dir)?;
    fs::write(&path, presentation_json(attestation, secrets, proof)?)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

/// Write a presentation revealing exactly `sent` and `recv` (and the server
/// identity) to `path` (JSON).
pub fn save_ranges(
    path: &Path,
    attestation: &Attestation,
    secrets: &Secrets,
    sent: &[std::ops::Range<usize>],
    recv: &[std::ops::Range<usize>],
) -> Result<()> {
    let proof = ranges_proof(secrets, sent, recv)?;
    let json = presentation_json(attestation, secrets, proof)?;
    if let Some(d) = path.parent() {
        ensure_dir(d)?;
    }
    fs::write(path, json).with_context(|| format!("writing {}", path.display()))
}

/// Write the private presentation that opens every commitment to `path`
/// (JSON, mode 0600). It holds the full request and the full page: never
/// publish it. Every transcript byte must be committed.
pub fn save_full(path: &Path, attestation: &Attestation, secrets: &Secrets) -> Result<()> {
    let t = secrets.transcript();
    let sent = partition(&[], t.sent().len());
    let recv = partition(&[], t.received().len());
    let proof = ranges_proof(secrets, &sent, &recv)?;
    let json = presentation_json(attestation, secrets, proof)?;
    if let Some(d) = path.parent() {
        ensure_dir(d)?;
    }
    write_private(path, json.as_bytes()).with_context(|| format!("writing {}", path.display()))
}

// --- helpers ---

/// Write `data` to `path`, readable by the owner only.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    // `mode` applies only to a file that `open` creates.
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(data)
}

/// A proof that reveals exactly `sent` and `recv`.
fn ranges_proof(
    secrets: &Secrets,
    sent: &[std::ops::Range<usize>],
    recv: &[std::ops::Range<usize>],
) -> Result<TranscriptProof> {
    let mut b = secrets.transcript_proof_builder();
    for r in sent {
        b.reveal_sent(r)?;
    }
    for r in recv {
        b.reveal_recv(r)?;
    }
    Ok(b.build()?)
}

fn build_transcript_proof<P: Provider>(secrets: &Secrets, provider: &P) -> Result<TranscriptProof> {
    let transcript = parse_transcript(secrets.transcript())?;

    // Precompute lowercased header names to censor
    let req_censor: HashSet<String> = provider
        .request_censor_headers()
        .iter()
        .map(|s| s.to_lowercase())
        .collect();
    let resp_censor: HashSet<String> = provider
        .response_censor_headers()
        .iter()
        .map(|s| s.to_lowercase())
        .collect();

    let mut b = secrets.transcript_proof_builder();

    // Requests
    for req in &transcript.requests {
        b.reveal_sent(req.without_data())?;
        b.reveal_sent(&req.request.target)?;
        if let Some(body) = &req.body {
            b.reveal_sent(body).context("reveal sent body")?;
        }
        for h in &req.headers {
            if req_censor.contains(&h.name.as_str().to_lowercase()) {
                b.reveal_sent(h.without_value())?;
            } else {
                b.reveal_sent(h)?;
            }
        }
    }

    // Responses
    for resp in &transcript.responses {
        b.reveal_recv(resp.without_data())?;
        if let Some(body) = &resp.body {
            b.reveal_recv(body).context("reveal recv body")?;
        }
        for h in &resp.headers {
            if resp_censor.contains(&h.name.as_str().to_lowercase()) {
                b.reveal_recv(h.without_value())?;
            } else {
                b.reveal_recv(h)?;
            }
        }
    }

    let proof = b.build().context("finalizing transcript proof")?;
    Ok(proof)
}

/// The presentation that shows `proof` and the server's identity.
fn presentation_json(
    attestation: &Attestation,
    secrets: &Secrets,
    proof: TranscriptProof,
) -> Result<String> {
    let provider = CryptoProvider::default();
    let mut b = attestation.presentation_builder(&provider);
    b.identity_proof(secrets.identity_proof())
        .transcript_proof(proof);
    let presentation: Presentation = b.build().context("building the presentation")?;
    serde_json::to_string_pretty(&presentation).context("serialising the presentation")
}

fn ensure_dir<P: AsRef<Path>>(dir: P) -> Result<()> {
    fs::create_dir_all(&dir).with_context(|| format!("mkdir -p {}", dir.as_ref().display()))
}

fn proof_path(dir: &Path, name: &str) -> PathBuf {
    let ts = unix_now();
    let prefix = sanitize_prefix(name);
    let filename = format!("{prefix}_{ts}.json");
    dir.join(filename)
}

fn sanitize_prefix(s: &str) -> String {
    s.replace([' ', '/'], "_")
}
