//! Direct Prover (Passthrough)
//!
//! A simple passthrough prover that makes direct HTTP calls without TLSNotary.
//! Does not produce any cryptographic proofs.
//!
//! **Best for**: Testing, development, or when proofs aren't needed.
//!
//! **Note**: Uses unlimited byte budget since there are no TLS channel constraints.

use super::Prover;
use crate::config::ProveConfig;
use crate::providers::budget::ChannelBudget;
use crate::providers::interaction::single_interaction_round;
use crate::providers::{ApiProvider, Provider};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use http_body_util::{BodyExt, Limited};
use hyper::body::Bytes;
use hyper::client::conn::http1::SendRequest;
use hyper::header::{HeaderValue, CONNECTION, HOST};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, info};

/// Direct passthrough prover - no TLSNotary, no proofs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectProver {}

impl DirectProver {
    /// Create a new direct prover.
    pub fn new() -> Self {
        Self {}
    }
}

/// Open an HTTP/1.1 connection over TLS.
///
/// Trusts the same roots as the TLS provers (webpki and `TLSN_EXTRA_ROOT_CA`).
pub(super) async fn connect(host: &str, port: u16) -> Result<SendRequest<String>> {
    let mut root_store = rustls::RootCertStore::empty();
    for cert in crate::tlsn::roots::root_store()?.roots {
        root_store
            .add(rustls::pki_types::CertificateDer::from(cert.0))
            .context("adding root certificate")?;
    }

    let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("aws-lc-rs supports the default TLS versions")
    .with_root_certificates(root_store)
    .with_no_client_auth();

    let tcp_stream = TcpStream::connect((host, port))
        .await
        .with_context(|| format!("Failed to connect to {host}:{port}"))?;

    let server_name = ServerName::try_from(host.to_owned()).context("Invalid server name")?;
    let tls_stream = TlsConnector::from(Arc::new(tls_config))
        .connect(server_name, tcp_stream)
        .await
        .context("TLS handshake failed")?;

    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .context("HTTP handshake failed")?;

    tokio::spawn(async move {
        if let Err(e) = connection.await {
            debug!("HTTP connection error: {}", e);
        }
    });
    Ok(sender)
}

/// What the API says about `model`: the status, and the body. Asks with the key, as a prover would
/// connect.
pub async fn ask_about_model(api: &ApiProvider, model: &str) -> Result<(StatusCode, Bytes)> {
    let mut request = Request::get(format!("{}/{model}", api.models_endpoint()))
        .header(HOST, &api.domain)
        .header(CONNECTION, "close");
    for (name, value) in api.models_headers() {
        let mut value = HeaderValue::try_from(value)?;
        value.set_sensitive(true);
        request = request.header(name, value);
    }
    let mut sender = connect(&api.domain, api.port).await?;
    let answer = sender.send_request(request.body(String::new())?).await?;
    let status = answer.status();
    let body = Limited::new(answer.into_body(), 64 * 1024).collect().await;
    let body = body.map_err(|e| anyhow!("reading the answer: {e}"))?;
    Ok((status, body.to_bytes()))
}

#[async_trait]
impl Prover for DirectProver {
    async fn run(&self, config: &ProveConfig) -> Result<Vec<std::path::PathBuf>> {
        info!(target: "plain", "DirectProver: Running in passthrough mode (no proofs will be generated)");
        info!(target: "plain", "Model: {}:{}", config.provider.domain, config.provider.port);

        // Direct prover uses unlimited budget (no TLS channel constraints)
        let mut budget = ChannelBudget::unlimited();
        debug!("budget: using unlimited (direct/passthrough mode)");

        let mut request_sender = connect(&config.provider.domain, config.provider.port).await?;

        // Interaction loop
        let mut messages = vec![];

        loop {
            // Direct mode uses keep-alive (close_connection = false)
            let was_stopped = single_interaction_round(
                &mut request_sender,
                config,
                &mut messages,
                false,
                &mut budget,
                None,
            )
            .await?;

            if was_stopped {
                break;
            }
        }

        info!(target: "plain", "DirectProver: Session complete (no proofs generated)");

        Ok(Vec::new())
    }
}
