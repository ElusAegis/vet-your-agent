//! Root certificate handling for the model API server's TLS certificate
//! (and, for the extra CAs, the notary's in `remote` mode).

use anyhow::{Context, Result};
use std::env;
use std::sync::Arc;
use tlsn::webpki::{CertificateDer, RootCertStore};
use tokio_rustls::TlsConnector;

/// Environment variable naming a PEM file with extra trusted root CAs.
///
/// Useful for local testing against `model-server` with a self-signed CA,
/// and for offline end-to-end tests in CI.
pub const EXTRA_ROOT_CA_ENV: &str = "TLSN_EXTRA_ROOT_CA";

/// DER certificates from [`EXTRA_ROOT_CA_ENV`] (none if unset).
fn extra_root_certs() -> Result<Vec<Vec<u8>>> {
    let Some(path) = env::var_os(EXTRA_ROOT_CA_ENV).filter(|p| !p.is_empty()) else {
        return Ok(Vec::new());
    };
    let pem = std::fs::read(&path)
        .with_context(|| format!("reading {EXTRA_ROOT_CA_ENV}={}", path.to_string_lossy()))?;
    let certs = rustls_pemfile::certs(&mut pem.as_slice())
        .map(|c| c.map(|c| c.as_ref().to_vec()))
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parsing PEM certificate")?;
    anyhow::ensure!(
        !certs.is_empty(),
        "{EXTRA_ROOT_CA_ENV} contains no certificates"
    );
    Ok(certs)
}

/// Mozilla's root store plus any CAs from [`EXTRA_ROOT_CA_ENV`].
///
/// The same store must be used by the prover (to connect), the notary (to
/// check the server certificate) and the presentation verifier.
pub fn root_store() -> Result<RootCertStore> {
    let mut store = RootCertStore::mozilla();
    store
        .roots
        .extend(extra_root_certs()?.into_iter().map(CertificateDer));
    Ok(store)
}

/// The TLS client of every connection that no notary takes part in. It trusts
/// the same roots.
pub(crate) fn tls_connector() -> Result<TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in root_store()?.roots {
        roots
            .add(rustls::pki_types::CertificateDer::from(cert.0))
            .context("adding a root certificate")?;
    }
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .context("the default TLS versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}
