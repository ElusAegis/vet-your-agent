//! The algorithm of the server's signature of the key exchange.
//!
//! tlsn v0.1.0-beta.1 records P-256 for an ECDSA key on any curve, and then no
//! verifier accepts the identity proof of a server with a P-384 key. The prover
//! states the algorithm, so it can state the right one. It cannot weaken a
//! check that way: a verifier refuses an algorithm that does not fit the
//! certificate's key.

use anyhow::{Context, Result};
use k256::pkcs8::der::Decode;
use k256::pkcs8::{ObjectIdentifier, SubjectPublicKeyInfoRef};
use rustls::pki_types::CertificateDer;
use tlsn::connection::{ServerSignature, SignatureAlgorithm};
use tlsn::transcript::TlsTranscript;

const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");

/// The server's signature in `transcript`, with the curve of its key.
pub fn server_signature(transcript: &TlsTranscript) -> Result<ServerSignature> {
    use SignatureAlgorithm::*;
    let signature = transcript.server_signature();
    let mut signature = signature.context("server signature missing")?.clone();
    let on_p384 = match signature.alg {
        ECDSA_NISTP256_SHA256 => ECDSA_NISTP384_SHA256,
        ECDSA_NISTP256_SHA384 => ECDSA_NISTP384_SHA384,
        _ => return Ok(signature),
    };
    let chain = transcript.server_cert_chain();
    let leaf = chain.and_then(|c| c.first());
    if has_p384_key(&leaf.context("server cert chain missing")?.0)? {
        signature.alg = on_p384;
    }
    Ok(signature)
}

/// Fails for a key that is not on a named curve.
fn has_p384_key(cert: &[u8]) -> Result<bool> {
    let cert = CertificateDer::from(cert);
    let cert = webpki::EndEntityCert::try_from(&cert).context("the server's certificate")?;
    let key = cert.subject_public_key_info();
    let key = SubjectPublicKeyInfoRef::from_der(&key).context("the server's key")?;
    let curve = key.algorithm.parameters_oid();
    Ok(curve.context("the curve of the server's key")? == SECP384R1)
}
