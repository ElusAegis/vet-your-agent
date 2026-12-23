//! An in-process MPC-TLS prover and a TLS 1.2 server for `test-server.io`.

use ai_passport::notary::{NotaryIo, NotarySignature};
use ai_passport::session_label::SessionStart;
use ai_passport::setup::{PeerConnection, ProverSession};
use anyhow::Result;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use std::future::IntoFuture;
use std::sync::Arc;
use std::time::Duration;
use tlsn::config::prover::ProverConfig;
use tlsn::config::tls::TlsClientConfig;
use tlsn::config::tls_commit::mpc::MpcTlsConfig;
use tlsn::connection::ServerName;
use tlsn::webpki::{CertificateDer, RootCertStore};
use tlsn::{Session, SessionConfig};
use tlsn_server_fixture_certs::{CA_CERT_DER, SERVER_CERT_DER, SERVER_DOMAIN, SERVER_KEY_DER};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

/// The DER certificate and PKCS#8 key of a server, and the root it chains to.
#[derive(Clone, Copy)]
pub struct ServerIdentity {
    pub cert: &'static [u8],
    pub key: &'static [u8],
    pub root: &'static [u8],
}

/// tlsn's test server, with an RSA key.
pub const RSA_SERVER: ServerIdentity = ServerIdentity {
    cert: SERVER_CERT_DER,
    key: SERVER_KEY_DER,
    root: CA_CERT_DER,
};

impl ServerIdentity {
    pub fn roots(&self) -> RootCertStore {
        RootCertStore {
            roots: vec![CertificateDer(self.root.to_vec())],
        }
    }
}

/// One TLS 1.2 HTTP exchange: read a request, write each part of `reply`, close.
async fn tls_server(
    sock: tokio::io::DuplexStream,
    server: ServerIdentity,
    reply: Vec<String>,
) -> Result<()> {
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])?
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from(
            server.cert.to_vec(),
        )],
        rustls::pki_types::PrivateKeyDer::Pkcs8(server.key.to_vec().into()),
    )?;
    let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(config))
        .accept(sock)
        .await?;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut req = Vec::new();
    let mut buf = [0u8; 1024];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tls.read(&mut buf).await?;
        anyhow::ensure!(n > 0, "client closed early");
        req.extend_from_slice(&buf[..n]);
    }
    for part in &reply {
        tls.write_all(part.as_bytes()).await?;
        tls.flush().await?;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tls.shutdown().await?;
    Ok(())
}

/// One HTTP exchange to run through MPC-TLS.
pub struct Exchange {
    pub mpc: MpcTlsConfig,
    pub server: ServerIdentity,
    pub request: hyper::Request<String>,
    /// The raw response, one TLS write per part. Empty: the server closes
    /// without answering.
    pub reply: Vec<String>,
    pub session: SessionConfig,
}

/// Runs `exchange` over the notary connection `io` and returns the session,
/// ready to notarise, with the response body. `client_random` replaces the
/// one of `start`.
pub async fn exchange<S: NotaryIo>(
    io: S,
    exchange: Exchange,
    start: Option<SessionStart>,
    client_random: Option<[u8; 32]>,
) -> Result<(ProverSession, Vec<u8>)> {
    let io: Box<dyn NotaryIo> = Box::new(io);
    let (driver, mut handle) = Session::new_with_config(io, exchange.session).split();
    let connection = PeerConnection::new("notary", tokio::spawn(driver));
    let prover = handle.new_prover(ProverConfig::builder().build()?)?;
    let prover = match client_random {
        Some(cr) => prover.commit_with_client_random(exchange.mpc, cr).await?,
        None => prover.commit(exchange.mpc).await?,
    };
    let (server_io, server_sock) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(tls_server(server_sock, exchange.server, exchange.reply));
    let tls = TlsClientConfig::builder()
        .server_name(ServerName::Dns(SERVER_DOMAIN.try_into()?))
        .root_store(exchange.server.roots())
        .build()?;
    let (conn, prover) = prover.connect(tls, server_io.compat())?;
    let prover_task = tokio::spawn(prover.into_future());
    let (mut sender, http) =
        hyper::client::conn::http1::handshake(TokioIo::new(conn.compat())).await?;
    tokio::spawn(http);
    let response = sender.send_request(exchange.request).await?;
    let body = response.into_body().collect().await?.to_bytes().to_vec();
    server.await??;
    let session = ProverSession {
        prover_task,
        handle,
        connection,
        server_name: SERVER_DOMAIN.into(),
        signature: NotarySignature::Secp256k1Eth,
        session_start: start,
        step_start: None,
        committed: None,
        client_acks: None,
        expect_receipt: false,
        receipt_dir: None,
    };
    Ok((session, body))
}
