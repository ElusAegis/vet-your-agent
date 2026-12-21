use super::disclosure::{full_disclosure_ranges, partition, Disclosure};
use crate::providers::Provider;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tlsn::attestation::presentation::Presentation;
use tlsn::attestation::{Attestation, CryptoProvider, Secrets};
use tlsn::transcript::TranscriptProof;
use tlsn_formats::http::HttpTranscript;

pub fn save_to_file<P: Provider>(
    dir: &Path,
    name: &str,
    attestation: &Attestation,
    provider: &P,
    secrets: &Secrets,
    disclosure: Disclosure,
) -> Result<PathBuf> {
    // 1) Build transcript proof (what is revealed)
    let transcript_proof = match disclosure {
        Disclosure::Selective => build_transcript_proof(secrets, provider),
        Disclosure::AllButAuthHeader => build_full_transcript_proof(secrets, provider),
    }
    .context("building transcript proof")?;

    // 2) Build the final presentation (identity + transcript proofs)
    let presentation = build_presentation(attestation, secrets, transcript_proof)
        .context("building presentation")?;

    // 3) Ensure proofs/ exists and construct the output file path
    ensure_dir(dir).with_context(|| format!("creating {} directory", dir.display()))?;
    let file_path = proof_path(dir, name);

    // 4) Serialize and write JSON
    let json =
        serde_json::to_string_pretty(&presentation).context("serializing presentation to JSON")?;
    fs::write(&file_path, json).context("writing interaction proof to file")?;

    Ok(file_path)
}

/// Write a presentation revealing exactly `sent` and `recv` (and the server
/// identity) to `path` (JSON): the proven fetch's selective disclosure.
pub fn save_ranges(
    path: &Path,
    attestation: &Attestation,
    secrets: &Secrets,
    sent: &[std::ops::Range<usize>],
    recv: &[std::ops::Range<usize>],
) -> Result<()> {
    let json = ranges_json(attestation, secrets, sent, recv)?;
    if let Some(d) = path.parent() {
        ensure_dir(d)?;
    }
    fs::write(path, json).with_context(|| format!("writing {}", path.display()))
}

/// Write the private presentation that opens every commitment to `path`
/// (JSON, mode 0600). It holds the full request and the full page, hidden
/// headers included: never publish it. Every transcript byte must be
/// committed.
pub fn save_full(path: &Path, attestation: &Attestation, secrets: &Secrets) -> Result<()> {
    let t = secrets.transcript();
    let sent = partition(&[], t.sent().len());
    let recv = partition(&[], t.received().len());
    let json = ranges_json(attestation, secrets, &sent, &recv)?;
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

/// The JSON of a presentation revealing exactly `sent` and `recv`.
fn ranges_json(
    attestation: &Attestation,
    secrets: &Secrets,
    sent: &[std::ops::Range<usize>],
    recv: &[std::ops::Range<usize>],
) -> Result<String> {
    let mut b = secrets.transcript_proof_builder();
    for r in sent {
        b.reveal_sent(r)?;
    }
    for r in recv {
        b.reveal_recv(r)?;
    }
    let presentation = build_presentation(attestation, secrets, b.build()?)?;
    serde_json::to_string_pretty(&presentation).context("serialising the presentation")
}

fn build_transcript_proof<P: Provider>(secrets: &Secrets, provider: &P) -> Result<TranscriptProof> {
    let transcript =
        HttpTranscript::parse(secrets.transcript()).context("parsing HTTP transcript")?;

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

/// Reveal everything except the auth header value (see [`Disclosure::AllButAuthHeader`]).
fn build_full_transcript_proof<P: Provider>(
    secrets: &Secrets,
    provider: &P,
) -> Result<TranscriptProof> {
    let d = full_disclosure_ranges(secrets.transcript(), provider.request_censor_headers())?;
    let mut b = secrets.transcript_proof_builder();
    for r in d.sent {
        b.reveal_sent(&r)?;
    }
    for r in d.recv {
        b.reveal_recv(&r)?;
    }
    Ok(b.build()?)
}

fn build_presentation(
    attestation: &Attestation,
    secrets: &Secrets,
    transcript_proof: TranscriptProof,
) -> Result<Presentation> {
    let provider = CryptoProvider::default();
    let mut pb = attestation.presentation_builder(&provider);
    pb.identity_proof(secrets.identity_proof())
        .transcript_proof(transcript_proof);
    Ok(pb.build()?)
}

fn ensure_dir<P: AsRef<Path>>(dir: P) -> Result<()> {
    fs::create_dir_all(&dir).with_context(|| format!("mkdir -p {}", dir.as_ref().display()))
}

fn proof_path(dir: &Path, name: &str) -> PathBuf {
    let ts = unix_ts();
    let prefix = sanitize_prefix(name);
    let filename = format!("{prefix}_{ts}.json");
    dir.join(filename)
}

fn unix_ts() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time before UNIX_EPOCH")
        .as_secs()
}

fn sanitize_prefix(s: &str) -> String {
    s.replace([' ', '/'], "_")
}
