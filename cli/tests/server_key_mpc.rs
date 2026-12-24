//! The signature algorithm the prover records for a server's key type, through
//! real MPC-TLS in process, and the presentation's verification with it.
//!
//! `fixtures/p256-*.der` and `fixtures/p384-*.der` are self-signed, valid for
//! 100 years, made with (N = 256 or 384):
//!
//! ```sh
//! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-N -shaN -nodes -days 36500 \
//!   -subj /CN=test-server.io -addext subjectAltName=DNS:test-server.io \
//!   -addext basicConstraints=critical,CA:FALSE -keyout key.pem -outform DER -out pN-cert.der
//! openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out pN-key.der
//! ```

mod common;

use ai_passport::notary::{
    notarize, NotaryPolicy, NotarySignature, DEFAULT_MAX_STREAMS, DEFAULT_SESSION_TIMEOUT,
    DEFAULT_SETUP_TIMEOUT,
};
use ai_passport::Disclosure;
use anyhow::{Context, Result};
use common::{Exchange, ServerIdentity, RSA_SERVER};
use std::time::Duration;
use tlsn::attestation::presentation::Presentation;
use tlsn::attestation::CryptoProvider;
use tlsn::config::tls_commit::mpc::MpcTlsConfig;
use tlsn::verifier::ServerCertVerifier;
use tlsn::SessionConfig;
use tlsn_server_fixture_certs::SERVER_DOMAIN;
use tokio_util::compat::TokioAsyncReadCompatExt;

const P256_SERVER: ServerIdentity = ServerIdentity {
    cert: include_bytes!("fixtures/p256-cert.der"),
    key: include_bytes!("fixtures/p256-key.der"),
    root: include_bytes!("fixtures/p256-cert.der"),
};
const P384_SERVER: ServerIdentity = ServerIdentity {
    cert: include_bytes!("fixtures/p384-cert.der"),
    key: include_bytes!("fixtures/p384-key.der"),
    root: include_bytes!("fixtures/p384-cert.der"),
};

/// Notarises one exchange with `server` and presents the server's identity.
async fn present(server: ServerIdentity) -> Result<Presentation> {
    let (prover_io, notary_io) = tokio::io::duplex(1 << 23);
    let policy = NotaryPolicy {
        max_sent_data: 4096,
        max_recv_data: 16384,
        signing_key: [0x4e; 32],
        signatures: vec![NotarySignature::Secp256k1Eth],
        root_store: server.roots(),
        max_streams: DEFAULT_MAX_STREAMS,
        setup_timeout: DEFAULT_SETUP_TIMEOUT,
        session_timeout: DEFAULT_SESSION_TIMEOUT,
    };
    let notary = tokio::spawn(async move { notarize(notary_io.compat(), &policy).await });
    let exchange = Exchange {
        mpc: MpcTlsConfig::builder()
            .max_sent_data(4096)
            .max_recv_data(16384)
            .build()?,
        server,
        request: hyper::Request::get("/")
            .header("host", SERVER_DOMAIN)
            .header("connection", "close")
            .body(String::new())?,
        reply: vec!["HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".into()],
        session: SessionConfig::default(),
    };
    let (session, _) = common::exchange(prover_io.compat(), exchange).await?;
    let (attestation, secrets) =
        ai_passport::notarise::notarise_session(session, Disclosure::Selective, &[]).await?;
    notary.await??;
    let provider = CryptoProvider::default();
    let mut presentation = attestation.presentation_builder(&provider);
    presentation.identity_proof(secrets.identity_proof());
    Ok(presentation.build()?)
}

/// Checks that a session with `server` records `alg` and that stock
/// tlsn-attestation accepts the server's signature under it.
async fn check(server: ServerIdentity, alg: &str) -> Result<()> {
    let presentation = tokio::time::timeout(Duration::from_secs(600), present(server))
        .await
        .context("the session timed out")??;
    let json = serde_json::to_value(&presentation)?;
    assert_eq!(json["identity"]["opening"]["data"]["sig"]["alg"], alg);

    let verifier = CryptoProvider {
        cert: ServerCertVerifier::new(&server.roots())?,
        ..Default::default()
    };
    let output = presentation.verify(&verifier)?;
    assert_eq!(output.server_name.unwrap().to_string(), SERVER_DOMAIN);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p384_server_key() -> Result<()> {
    check(P384_SERVER, "ecdsa_nistp384_sha384").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p256_server_key() -> Result<()> {
    check(P256_SERVER, "ecdsa_nistp256_sha256").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rsa_server_key() -> Result<()> {
    check(RSA_SERVER, "rsa_pss_2048_8192_sha512_legacy_key").await
}
