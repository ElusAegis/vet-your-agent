//! Root certificate handling for the model API server's TLS certificate.

use anyhow::{Context, Result};
use std::env;
use tlsn::webpki::{CertificateDer, RootCertStore};

/// Environment variable naming a PEM file with extra trusted root CAs.
///
/// Useful for local testing against `model-server` with a self-signed CA,
/// and for offline end-to-end tests in CI.
pub const EXTRA_ROOT_CA_ENV: &str = "TLSN_EXTRA_ROOT_CA";

/// Mozilla's root store plus any CAs from [`EXTRA_ROOT_CA_ENV`].
///
/// The same store must be used by the prover (to connect), the notary (to
/// check the server certificate) and the presentation verifier.
pub fn root_store() -> Result<RootCertStore> {
    let mut store = RootCertStore::mozilla();
    if let Some(path) = env::var_os(EXTRA_ROOT_CA_ENV).filter(|p| !p.is_empty()) {
        let pem = std::fs::read(&path)
            .with_context(|| format!("reading {EXTRA_ROOT_CA_ENV}={}", path.to_string_lossy()))?;
        let mut added = 0;
        for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
            let cert = cert.context("parsing PEM certificate")?;
            store.roots.push(CertificateDer(cert.as_ref().to_vec()));
            added += 1;
        }
        anyhow::ensure!(added > 0, "{EXTRA_ROOT_CA_ENV} contains no certificates");
    }
    Ok(store)
}
