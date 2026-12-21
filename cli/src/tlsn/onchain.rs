//! Compact calldata for on-chain verification of a GUARD presentation (guard `src/verifiers/TlsnVerifier.sol`, no
//! attester).
//!
//! [`encode`] turns a JSON-serialised tlsn `Presentation` (as `ai-passport prove` writes it, full disclosure with
//! keccak256 attestation hashes and SHA-256 plaintext commitments), the prover's session start bundle (session label
//! v1.3, optional) and the RLP header of the block named in GUARD-CONTEXT into `abi.encode(TlsnVerifier.Evidence)`
//! (the presentation part nested as `abi.encode(TlsnCore.CoreEvidence)`).
//! It also reports what the account's `TlsnVerifier.Profile` must pin: the notary address, the server's P-256 key,
//! the request template (segments and hash) and the API key length.
//!
//! The encoder is not trusted: the contract recomputes every hash from the values given here, so a wrong encoding
//! only fails verification. It reads the presentation as JSON (tlsn keeps the attestation body private in its Rust
//! API) and does not verify it.

use alloy_primitives::{Address, Bytes, FixedBytes, B256};
use alloy_sol_types::{sol, SolValue};
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use serde_json::Value;

use super::session_label::keccak256;

sol! {
    struct Extension { bytes id; bytes value; }
    struct Commitment { uint8 direction; uint64[] starts; uint64[] ends; uint8 alg; bytes16 blinder; }
    struct Presentation {
        bytes16 headerId; bytes32 root; bytes signature; bytes notaryKey; uint64 connectionTime; uint32 sentLen;
        uint32 recvLen; bytes serverEphemKey; bytes[] certs; uint8 serverSigAlg; bytes serverSig; bytes32 clientRandom;
        bytes32 serverRandom; bytes16 certBlinder; Extension[] extensions; Commitment[] commitments;
    }
    struct RequestLayout { uint32 s0; uint32 s1; uint32 s2; uint32 s3; uint32 bodyOffset; uint32 clDigits; bool clFirst; }
    struct SessionStartV3 { uint64 slot; address host; uint64 startedAt; uint64 drandRound; bytes32 nonce; bytes32 witnessDigest; }
    struct WitnessAck {
        address witness; uint64 startedAt; uint64 drandRound; bytes32 nonce; bytes32 share; uint32 count;
        uint64 witnessedAt; bytes signature;
    }
    struct SessionProof { SessionStartV3 start; bytes notarySignature; WitnessAck[] acks; }
    struct CoreEvidence { Presentation presentation; bytes sent; bytes recv; RequestLayout layout; }
    struct Evidence { bytes core; bytes blockHeader; SessionProof session; }
}

/// tlsn `SignatureAlgorithm` variants in declaration order (their BCS index).
const SERVER_SIG_ALGS: &[&str] = &[
    "ecdsa_nistp256_sha256",
    "ecdsa_nistp256_sha384",
    "ecdsa_nistp384_sha256",
    "ecdsa_nistp384_sha384",
    "ed25519",
    "rsa_pkcs1_2048_8192_sha256",
    "rsa_pkcs1_2048_8192_sha384",
    "rsa_pkcs1_2048_8192_sha512",
    "rsa_pss_2048_8192_sha256_legacy_key",
    "rsa_pss_2048_8192_sha384_legacy_key",
    "rsa_pss_2048_8192_sha512_legacy_key",
];

/// The request's fixed parts: `sent = s0 || V0 || s1 || V1 || s2 || USER || s3`, `(V0, V1)` = (API key,
/// content-length digits) or the reverse when `cl_first`; the body starts at `s2[body_offset..]`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestTemplate {
    pub s0: String,
    pub s1: String,
    pub s2: String,
    pub s3: String,
    pub cl_first: bool,
    pub body_offset: u32,
    pub key_len: u32,
    /// `keccak256(abi.encode(clFirst, bodyOffset, keccak256(s0), keccak256(s1), keccak256(s2), keccak256(s3)))`.
    pub hash: String,
}

/// What the account's `TlsnVerifier.Profile` pins, as read from this presentation (check it against the AID).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileHints {
    pub notary: String,
    pub server_key_x: String,
    pub server_key_y: String,
    pub request_template: RequestTemplate,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Encoded {
    /// `abi.encode(TlsnVerifier.Evidence)`: `(bytes core, bytes blockHeader, SessionProof session)` with
    /// `core = abi.encode(TlsnCore.CoreEvidence)`.
    pub evidence: String,
    pub evidence_bytes: usize,
    pub sent_bytes: usize,
    pub recv_bytes: usize,
    pub profile: ProfileHints,
    /// The context's block number (fetch its RLP header for `block_header`).
    pub block_number: u64,
    pub drand_round: Option<u64>,
    /// The round's signature as an uncompressed EIP-2537 G1 point, for `DrandBeacon.submit`.
    pub drand_signature_g1: Option<String>,
}

fn bytes_of(v: &Value, what: &str) -> Result<Vec<u8>> {
    v.as_array()
        .with_context(|| format!("{what}: not a byte array"))?
        .iter()
        .map(|b| {
            b.as_u64()
                .filter(|x| *x < 256)
                .map(|x| x as u8)
                .with_context(|| format!("{what}: not a byte"))
        })
        .collect()
}

fn get<'a>(v: &'a Value, path: &[&str]) -> Result<&'a Value> {
    let mut cur = v;
    for k in path {
        cur = cur
            .get(k)
            .with_context(|| format!("presentation: missing {}", path.join(".")))?;
    }
    Ok(cur)
}

fn fixed<const N: usize>(b: &[u8], what: &str) -> Result<FixedBytes<N>> {
    ensure!(b.len() == N, "{what}: {} bytes, expected {N}", b.len());
    Ok(FixedBytes::<N>::from_slice(b))
}

fn ranges(v: &Value) -> Result<Vec<(u64, u64)>> {
    v.as_array()
        .context("range set: not an array")?
        .iter()
        .map(|r| {
            Ok((
                r.get("start")
                    .and_then(Value::as_u64)
                    .context("range start")?,
                r.get("end").and_then(Value::as_u64).context("range end")?,
            ))
        })
        .collect()
}

/// Rebuild a full transcript direction from tlsn's `PartialTranscript` JSON (authed bytes concatenated in index
/// order); undisclosed bytes are zero.
/// A transcript direction and its committed ranges.
type Transcript = (Vec<u8>, Vec<(u64, u64)>);

fn full_transcript(t: &Value, dir: &str) -> Result<Transcript> {
    let (authed, idx, total) = match dir {
        "sent" => ("sent_authed", "sent_idx", "sent_total"),
        _ => ("received_authed", "recv_idx", "recv_total"),
    };
    let data = bytes_of(get(t, &[authed])?, authed)?;
    let idx = ranges(get(t, &[idx])?)?;
    let total = get(t, &[total])?.as_u64().context("transcript total")? as usize;
    let mut out = vec![0u8; total];
    let mut pos = 0usize;
    for (s, e) in &idx {
        let (s, e) = (*s as usize, *e as usize);
        ensure!(
            e <= total && pos + (e - s) <= data.len(),
            "transcript ranges out of bounds"
        );
        out[s..e].copy_from_slice(&data[pos..pos + (e - s)]);
        pos += e - s;
    }
    ensure!(
        pos == data.len(),
        "transcript: authed bytes do not match the index"
    );
    Ok((out, idx))
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// Split the request into the template's fixed segments around the API key `key`, the content-length digits and
/// the single user message.
pub fn request_template(
    sent: &[u8],
    key: (usize, usize),
) -> Result<(RequestTemplate, RequestLayout)> {
    let head_end = find(sent, b"\r\n\r\n", 0).context("request: no end of headers")? + 4;
    let lower: Vec<u8> = sent[..head_end].to_ascii_lowercase();
    let cl_name =
        find(&lower, b"\r\ncontent-length: ", 0).context("request: no content-length header")? + 18;
    let cl_end = cl_name
        + sent[cl_name..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
    ensure!(cl_end > cl_name, "request: empty content-length");
    let body = &sent[head_end..];
    let json: Value = serde_json::from_slice(body).context("request body is not JSON")?;
    let msgs = json
        .get("messages")
        .and_then(Value::as_array)
        .context("request: no messages")?;
    let user = msgs
        .iter()
        .filter(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        .collect::<Vec<_>>();
    let [user] = user.as_slice() else {
        bail!("request: expected exactly one user message");
    };
    let content = user
        .get("content")
        .and_then(Value::as_str)
        .context("request: user content is not a string")?;
    let quoted = serde_json::to_vec(content)?;
    let at =
        find(body, &quoted, 0).context("request: user content not found verbatim in the body")?;
    ensure!(
        find(body, &quoted, at + 1).is_none(),
        "request: user content appears twice in the body"
    );
    let user_start = head_end + at + 1;
    let user_end = head_end + at + quoted.len() - 1;

    let cl = (cl_name, cl_end);
    let cl_first = cl.0 < key.0;
    let (v0, v1) = if cl_first { (cl, key) } else { (key, cl) };
    ensure!(
        v0.1 <= v1.0 && v1.1 <= head_end,
        "request: key and content-length overlap or sit in the body"
    );
    let s0 = &sent[..v0.0];
    let s1 = &sent[v0.1..v1.0];
    let s2 = &sent[v1.1..user_start];
    let s3 = &sent[user_end..];
    let body_offset = (head_end - v1.1) as u32;
    let hash = keccak256(
        &(
            cl_first,
            body_offset,
            B256::from(keccak256(s0)),
            B256::from(keccak256(s1)),
            B256::from(keccak256(s2)),
            B256::from(keccak256(s3)),
        )
            .abi_encode_params(),
    );
    let layout = RequestLayout {
        s0: s0.len() as u32,
        s1: s1.len() as u32,
        s2: s2.len() as u32,
        s3: s3.len() as u32,
        bodyOffset: body_offset,
        clDigits: (cl_end - cl_name) as u32,
        clFirst: cl_first,
    };
    let t = RequestTemplate {
        s0: format!("0x{}", hex::encode(s0)),
        s1: format!("0x{}", hex::encode(s1)),
        s2: format!("0x{}", hex::encode(s2)),
        s3: format!("0x{}", hex::encode(s3)),
        cl_first,
        body_offset,
        key_len: (key.1 - key.0) as u32,
        hash: format!("0x{}", hex::encode(hash)),
    };
    Ok((t, layout))
}

/// The P-256 public key in a DER certificate's SubjectPublicKeyInfo (id-ecPublicKey, prime256v1, uncompressed).
pub fn p256_key_of_cert(der: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    const SPKI: &[u8] = &[
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    ];
    let at = find(der, SPKI, 0).context("leaf certificate has no P-256 public key")? + SPKI.len();
    ensure!(der.len() >= at + 64, "truncated P-256 key");
    Ok((
        der[at..at + 32].try_into()?,
        der[at + 32..at + 64].try_into()?,
    ))
}

/// Compressed (48-byte) BLS12-381 G1 point to EIP-2537 encoding (x, y as 64-byte words with 16 zero bytes in front).
pub fn g1_eip2537(compressed: &[u8]) -> Result<Vec<u8>> {
    let c: [u8; 48] = compressed
        .try_into()
        .context("G1 point: expected 48 bytes")?;
    let p = Option::<bls12_381::G1Affine>::from(bls12_381::G1Affine::from_compressed(&c))
        .context("not a G1 point")?;
    let u = p.to_uncompressed();
    let mut out = vec![0u8; 128];
    out[16..64].copy_from_slice(&u[..48]);
    out[80..128].copy_from_slice(&u[48..]);
    Ok(out)
}

/// Compressed (96-byte) BLS12-381 G2 point to EIP-2537 encoding (x.c0, x.c1, y.c0, y.c1, each 64 bytes), for the
/// `DrandBeacon` constructor.
pub fn g2_eip2537(compressed: &[u8]) -> Result<Vec<u8>> {
    let c: [u8; 96] = compressed
        .try_into()
        .context("G2 point: expected 96 bytes")?;
    let p = Option::<bls12_381::G2Affine>::from(bls12_381::G2Affine::from_compressed(&c))
        .context("not a G2 point")?;
    let u = p.to_uncompressed(); // x.c1 || x.c0 || y.c1 || y.c0 (48 bytes each)
    let mut out = vec![0u8; 256];
    for (i, src) in [48usize, 0, 144, 96].into_iter().enumerate() {
        out[64 * i + 16..64 * (i + 1)].copy_from_slice(&u[src..src + 48]);
    }
    Ok(out)
}

fn hexs(s: &Value, what: &str) -> Result<Vec<u8>> {
    let s = s
        .as_str()
        .with_context(|| format!("{what}: not a string"))?;
    hex::decode(s.trim_start_matches("0x")).with_context(|| format!("{what}: not hex"))
}

fn session_proof(start: Option<&Value>) -> Result<SessionProof> {
    let Some(b) = start else {
        return Ok(SessionProof {
            start: SessionStartV3 {
                slot: 0,
                host: Address::ZERO,
                startedAt: 0,
                drandRound: 0,
                nonce: B256::ZERO,
                witnessDigest: B256::ZERO,
            },
            notarySignature: Bytes::new(),
            acks: vec![],
        });
    };
    let u = |k: &str| -> Result<u64> {
        b.get(k)
            .and_then(Value::as_u64)
            .with_context(|| format!("session start: {k}"))
    };
    let addr = |v: &Value, k: &str| -> Result<Address> {
        Ok(Address::from_slice(
            &fixed::<20>(&hexs(v.get(k).context(k.to_string())?, k)?, k)?.0,
        ))
    };
    let b32 = |v: &Value, k: &str| -> Result<B256> {
        fixed::<32>(&hexs(v.get(k).context(k.to_string())?, k)?, k)
    };
    let start = SessionStartV3 {
        slot: u("slot")?,
        host: addr(b, "host")?,
        startedAt: u("startedAt")?,
        drandRound: u("drandRound")?,
        nonce: b32(b, "nonce")?,
        witnessDigest: b32(b, "witnessDigest").unwrap_or_default(),
    };
    let sig = b
        .get("signatureV3")
        .map(|s| hexs(s, "signatureV3"))
        .transpose()?
        .unwrap_or_default();
    let mut acks = Vec::new();
    for a in b
        .get("witnesses")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let au = |k: &str| -> Result<u64> {
            a.get(k)
                .and_then(Value::as_u64)
                .with_context(|| format!("ack: {k}"))
        };
        acks.push(WitnessAck {
            witness: addr(&a, "witness")?,
            startedAt: au("startedAt")?,
            drandRound: au("drandRound")?,
            nonce: b32(&a, "nonce")?,
            share: b32(&a, "share")?,
            count: au("count")? as u32,
            witnessedAt: au("witnessedAt")?,
            signature: hexs(
                a.get("signature").context("ack signature")?,
                "ack signature",
            )?
            .into(),
        });
    }
    acks.sort_by_key(|a| a.witness);
    Ok(SessionProof {
        start,
        notarySignature: sig.into(),
        acks,
    })
}

/// Encode `presentation` (JSON) for `TlsnVerifier`. `session_start`: the prover's `session-start-*.json` (v1.3
/// witness quorum; `None` without a witness policy). `block_header`: RLP header of the GUARD-CONTEXT block (may be
/// empty to learn the block number first).
pub fn encode(
    presentation: &[u8],
    session_start: Option<&[u8]>,
    block_header: &[u8],
) -> Result<Encoded> {
    let p: Value = serde_json::from_slice(presentation).context("presentation: invalid JSON")?;
    let att = get(&p, &["attestation"])?;
    let body = get(att, &["body", "body"])?;
    let root_alg = get(att, &["header", "root", "alg"])?.as_u64();
    ensure!(
        root_alg == Some(3),
        "attestation hash algorithm is {root_alg:?}, on-chain verification needs keccak256 (3): prove with full disclosure"
    );
    ensure!(
        get(att, &["signature", "alg"])?.as_u64() == Some(3),
        "notary signature is not secp256k1eth"
    );
    ensure!(
        get(att, &["header", "version"])?.as_u64() == Some(0),
        "attestation version is not 0"
    );

    // Leaves must be in field-id order: verifying key 0, connection info 1, ephemeral key 2, cert commitment 3,
    // then extensions, then transcript commitments (the order tlsn's builder assigns).
    let mut want_id = 0u64;
    let mut next_id = |v: &Value, what: &str| -> Result<()> {
        let id = v.get("id").and_then(Value::as_u64).context("field id")?;
        ensure!(id == want_id, "{what}: field id {id}, expected {want_id}");
        want_id += 1;
        Ok(())
    };
    next_id(get(body, &["verifying_key"])?, "verifying_key")?;
    next_id(get(body, &["connection_info"])?, "connection_info")?;
    next_id(
        get(body, &["server_ephemeral_key"])?,
        "server_ephemeral_key",
    )?;
    next_id(get(body, &["cert_commitment"])?, "cert_commitment")?;

    let ci = get(body, &["connection_info", "data"])?;
    ensure!(
        ci.get("version").and_then(Value::as_str) == Some("v1_2"),
        "TLS version is not 1.2"
    );
    let ek = get(body, &["server_ephemeral_key", "data"])?;
    ensure!(
        ek.get("type").and_then(Value::as_str) == Some("secp256r1"),
        "ephemeral key is not P-256"
    );
    ensure!(
        get(body, &["cert_commitment", "data", "alg"])?.as_u64() == Some(3),
        "cert commitment is not keccak256"
    );

    let mut extensions = Vec::new();
    for e in get(body, &["extensions"])?
        .as_array()
        .context("extensions")?
    {
        next_id(e, "extension")?;
        extensions.push(Extension {
            id: bytes_of(get(e, &["data", "id"])?, "extension id")?.into(),
            value: bytes_of(get(e, &["data", "value"])?, "extension value")?.into(),
        });
    }

    let tr = get(&p, &["transcript"])?;
    let (sent, sent_idx) = full_transcript(get(tr, &["transcript"])?, "sent")?;
    let (recv, _) = full_transcript(get(tr, &["transcript"])?, "recv")?;
    let secrets = get(tr, &["hash_secrets"])?
        .as_array()
        .context("hash_secrets")?;
    let mut commitments = Vec::new();
    for c in get(body, &["transcript_commitments"])?
        .as_array()
        .context("transcript_commitments")?
    {
        next_id(c, "transcript commitment")?;
        let h =
            get(c, &["data", "Hash"]).context("only plaintext hash commitments are supported")?;
        let dir = get(h, &["direction"])?.as_str().context("direction")?;
        let idx = ranges(get(h, &["idx"])?)?;
        let alg = get(h, &["hash", "alg"])?.as_u64().context("hash alg")?;
        ensure!(
            alg == 1 || alg == 3,
            "plaintext hash algorithm {alg}: on-chain needs SHA-256 (1) or keccak256 (3)"
        );
        let secret = secrets
            .iter()
            .find(|s| {
                s.get("direction").and_then(Value::as_str) == Some(dir)
                    && s.get("idx").map(ranges).transpose().ok().flatten().as_ref() == Some(&idx)
            })
            .context("no hash secret (blinder) for a commitment: was it disclosed?")?;
        commitments.push(Commitment {
            direction: if dir == "Sent" { 0 } else { 1 },
            starts: idx.iter().map(|r| r.0).collect(),
            ends: idx.iter().map(|r| r.1).collect(),
            alg: alg as u8,
            blinder: fixed::<16>(&bytes_of(get(secret, &["blinder"])?, "blinder")?, "blinder")?,
        });
    }

    let opening = get(&p, &["identity", "opening"])?;
    let data = get(opening, &["data"])?;
    let certs: Vec<Bytes> = get(data, &["certs"])?
        .as_array()
        .context("certs")?
        .iter()
        .map(|c| bytes_of(c, "cert").map(Bytes::from))
        .collect::<Result<_>>()?;
    let sig_alg = get(data, &["sig", "alg"])?
        .as_str()
        .context("server signature alg")?;
    let sig_alg_idx = SERVER_SIG_ALGS
        .iter()
        .position(|a| *a == sig_alg)
        .with_context(|| format!("unknown server signature algorithm {sig_alg}"))?;
    let binding = get(data, &["binding", "v1_2"])?;
    let client_random = bytes_of(get(binding, &["client_random"])?, "client_random")?;

    // The API key: the one gap in the disclosed sent ranges.
    let gaps: Vec<(usize, usize)> = {
        let mut g = Vec::new();
        let mut pos = 0usize;
        for (s, e) in &sent_idx {
            if (*s as usize) > pos {
                g.push((pos, *s as usize));
            }
            pos = *e as usize;
        }
        if pos < sent.len() {
            g.push((pos, sent.len()));
        }
        g
    };
    let [key] = gaps.as_slice() else {
        bail!(
            "expected exactly one undisclosed range in the request (the API key), found {}",
            gaps.len()
        );
    };
    let (template, layout) = request_template(&sent, *key)?;

    let notary_key = bytes_of(get(body, &["verifying_key", "data", "data"])?, "notary key")?;
    let notary = {
        let pk = k256::PublicKey::from_sec1_bytes(&notary_key).context("notary key")?;
        use k256::elliptic_curve::sec1::ToEncodedPoint;
        let u = pk.to_encoded_point(false);
        Address::from_slice(&keccak256(&u.as_bytes()[1..])[12..])
    };
    let (kx, ky) = p256_key_of_cert(&certs.first().context("no certificates")?.0)?;

    // GUARD-CONTEXT block number (the contract parses it; here only to tell the caller which header to fetch).
    let text = String::from_utf8_lossy(&sent);
    let block_number = text
        .split("blockNumber=")
        .nth(1)
        .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|d| d.parse::<u64>().ok())
        .context("no blockNumber in GUARD-CONTEXT")?;

    let start: Option<Value> = session_start
        .map(serde_json::from_slice)
        .transpose()
        .context("session start JSON")?;
    let session = session_proof(start.as_ref())?;
    let (drand_round, drand_signature_g1) = match &start {
        Some(s) => (
            s.get("drandRound").and_then(Value::as_u64),
            s.get("drandSignature")
                .map(|v| hexs(v, "drandSignature").and_then(|b| g1_eip2537(&b)))
                .transpose()?
                .map(|b| format!("0x{}", hex::encode(b))),
        ),
        None => (None, None),
    };

    let presentation = Presentation {
        headerId: fixed::<16>(
            &bytes_of(get(att, &["header", "id"])?, "header id")?,
            "header id",
        )?,
        root: fixed::<32>(
            &bytes_of(get(att, &["header", "root", "value"])?, "root")?,
            "root",
        )?,
        signature: bytes_of(get(att, &["signature", "data"])?, "signature")?.into(),
        notaryKey: notary_key.into(),
        connectionTime: ci.get("time").and_then(Value::as_u64).context("time")?,
        sentLen: get(ci, &["transcript_length", "sent"])?
            .as_u64()
            .context("sent length")? as u32,
        recvLen: get(ci, &["transcript_length", "received"])?
            .as_u64()
            .context("received length")? as u32,
        serverEphemKey: bytes_of(get(ek, &["key"])?, "ephemeral key")?.into(),
        certs,
        serverSigAlg: sig_alg_idx as u8,
        serverSig: bytes_of(get(data, &["sig", "sig"])?, "server signature")?.into(),
        clientRandom: fixed::<32>(&client_random, "client_random")?,
        serverRandom: fixed::<32>(
            &bytes_of(get(binding, &["server_random"])?, "server_random")?,
            "server_random",
        )?,
        certBlinder: fixed::<16>(
            &bytes_of(get(opening, &["blinder"])?, "cert blinder")?,
            "cert blinder",
        )?,
        extensions,
        commitments,
    };
    let (sent_bytes, recv_bytes) = (sent.len(), recv.len());
    let core = CoreEvidence {
        presentation,
        sent: sent.into(),
        recv: recv.into(),
        layout,
    }
    .abi_encode();
    let evidence = Evidence {
        core: core.into(),
        blockHeader: block_header.to_vec().into(),
        session,
    }
    .abi_encode();
    Ok(Encoded {
        evidence_bytes: evidence.len(),
        evidence: format!("0x{}", hex::encode(&evidence)),
        sent_bytes,
        recv_bytes,
        profile: ProfileHints {
            notary: format!("{notary:#x}"),
            server_key_x: format!("0x{}", hex::encode(kx)),
            server_key_y: format!("0x{}", hex::encode(ky)),
            request_template: template,
        },
        block_number,
        drand_round,
        drand_signature_g1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQ: &[u8] = b"POST /v1/messages HTTP/1.1\r\nhost: x\r\nx-api-key: SECRET\r\ncontent-length: 53\r\n\r\n{\"messages\":[{\"content\":\"hi \\\"you\\\"\",\"role\":\"user\"}]}";

    #[test]
    fn template_splits_around_key_cl_and_user_text() {
        let key = (
            find(REQ, b"SECRET", 0).unwrap(),
            find(REQ, b"SECRET", 0).unwrap() + 6,
        );
        let body_len = REQ.len() - (find(REQ, b"\r\n\r\n", 0).unwrap() + 4);
        assert_eq!(body_len, 53);
        let (t, l) = request_template(REQ, key).unwrap();
        assert!(!t.cl_first);
        assert_eq!(t.key_len, 6);
        assert_eq!(l.clDigits, 2);
        let s0 = hex::decode(&t.s0[2..]).unwrap();
        assert!(s0.ends_with(b"x-api-key: "));
        let s2 = hex::decode(&t.s2[2..]).unwrap();
        assert!(s2.ends_with(b"\"content\":\""));
        assert_eq!(
            &s2[t.body_offset as usize..t.body_offset as usize + 1],
            b"{"
        );
        let s3 = hex::decode(&t.s3[2..]).unwrap();
        assert!(s3.starts_with(b"\",\"role\""));
        // user text sits between s2 and s3, as sent (escapes kept)
        let user_start = (l.s0 + 6 + l.s1 + l.clDigits + l.s2) as usize;
        assert_eq!(&REQ[user_start..REQ.len() - s3.len()], b"hi \\\"you\\\"");
    }

    #[test]
    fn g2_reorders_coordinates_for_eip2537() {
        let g = bls12_381::G2Affine::generator();
        let out = g2_eip2537(&g.to_compressed()).unwrap();
        let u = g.to_uncompressed();
        assert_eq!(&out[16..64], &u[48..96]); // x.c0
        assert_eq!(&out[80..128], &u[0..48]); // x.c1
        assert!(out[..16].iter().all(|b| *b == 0));
    }
}
