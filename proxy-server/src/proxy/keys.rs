//! Loads the keys and certificates of the server.

use anyhow::{Context, Result};
use k256::ecdsa::SigningKey;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

pub(super) fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let file = std::fs::File::open(path).with_context(|| format!("Failed to open {}", path))?;
    rustls_pemfile::certs(&mut std::io::BufReader::new(file))
        .collect::<Result<Vec<_>, _>>()
        .context("Failed to parse certificates")
}

/// Load the TLS private key (PKCS#1, PKCS#8 or SEC1).
pub(super) fn load_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let file = std::fs::File::open(path).with_context(|| format!("Failed to open {}", path))?;
    rustls_pemfile::private_key(&mut std::io::BufReader::new(file))
        .with_context(|| format!("Failed to parse {}", path))?
        .with_context(|| format!("No private key found in {}", path))
}

/// Load the ECDSA secp256k1 signing key from a PEM file.
pub(super) fn load_signing_key(path: &str) -> Result<SigningKey> {
    use k256::pkcs8::DecodePrivateKey;
    use k256::SecretKey;

    let pem = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read signing key from {}", path))?;

    // SEC1 is what `openssl ecparam -genkey` writes.
    SecretKey::from_sec1_pem(&pem)
        .ok()
        .or_else(|| SecretKey::from_pkcs8_pem(&pem).ok())
        .map(SigningKey::from)
        .with_context(|| {
            format!(
                "Failed to parse signing key from {path}. \
                 Expected SEC1 (EC PRIVATE KEY) or PKCS8 (PRIVATE KEY) PEM format."
            )
        })
}
