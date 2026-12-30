//! Proxy Prover
//!
//! A prover that connects through an attestation proxy server.
//! The proxy records the transcript and returns an attestation on demand.
//!
//! [`ProxyProver`] supports both:
//! - LLM interactions via the `Prover` trait (`run()`)
//! - Tool data fetching via `fetch()` method
//!
//! **Best for**: Getting attestations without TLSNotary overhead.

use super::direct::connect;
use super::Prover;
use crate::config::prove::DEFAULT_PROOFS_DIR;
use crate::config::ProveConfig;
use crate::providers::budget::ChannelBudget;
use crate::providers::interaction::single_interaction_round;
use crate::providers::message::ChatMessage;
use crate::providers::Provider;
use crate::utils::with_optional_timeout;
use anyhow::{Context, Result};
use async_trait::async_trait;
use http_body_util::BodyExt;
use hyper::client::conn::http1::SendRequest;
use hyper::header::{ACCEPT, CONNECTION, HOST};
use hyper::{Method, Request, StatusCode};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

/// A local `proxy-server`, unless another one is set.
pub const DEFAULT_PROXY_HOST: &str = "localhost";
pub const DEFAULT_PROXY_PORT: u16 = 8443;

/// Configuration for the proxy server connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub host: String,
    pub port: u16,
}

/// Result of an attested fetch operation.
#[derive(Debug)]
pub struct AttestedResponse {
    /// HTTP status code
    pub status: StatusCode,
    /// Response body as string
    pub body: String,
    /// Path to saved attestation file (if requested)
    pub attestation_path: Option<PathBuf>,
}

/// Proxy-based prover - connects through attestation proxy.
///
/// Supports both LLM interactions (via `Prover::run()`) and
/// tool data fetching (via `fetch()`).
///
/// # Example - Tool data fetching
///
/// ```ignore
/// let prover = ProxyProver::new(ProxyConfig {
///     host: "proxy-tee.example.com".to_string(),
///     port: 8443,
/// });
///
/// let response = prover.fetch(
///     "gamma-api.polymarket.com",
///     443,
///     "/markets?limit=5",
///     true, // save attestation
/// ).await?;
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyProver {
    pub proxy: ProxyConfig,
}

impl ProxyProver {
    pub fn new(proxy: ProxyConfig) -> Self {
        Self { proxy }
    }

    async fn connect(&self) -> Result<SendRequest<String>> {
        connect(&self.proxy.host, self.proxy.port)
            .await
            .context("Failed to connect to the proxy")
    }

    /// Fetch data from a target API through the proxy (for tools).
    ///
    /// # Arguments
    ///
    /// * `target_domain` - The target API domain (e.g., "gamma-api.polymarket.com")
    /// * `target_port` - The target API port (usually 443)
    /// * `path` - The request path including query string (e.g., "/markets?limit=5")
    /// * `save_attestation` - Whether to request and save an attestation after the fetch
    pub async fn fetch(
        &self,
        target_domain: &str,
        target_port: u16,
        path: &str,
        save_attestation: bool,
    ) -> Result<AttestedResponse> {
        let mut sender = self.connect().await?;

        debug!(
            "ProxyProver: fetching https://{}:{}{} via proxy",
            target_domain, target_port, path
        );

        // Build the target host header (include port if non-standard)
        let host_header = if target_port == 443 {
            target_domain.to_string()
        } else {
            format!("{}:{}", target_domain, target_port)
        };

        let request = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(HOST, &host_header)
            .header(ACCEPT, "application/json")
            .header(CONNECTION, "keep-alive")
            .body(String::new())
            .context("Failed to build request")?;

        let response = sender
            .send_request(request)
            .await
            .context("Request to proxy failed")?;

        let status = response.status();
        let body_bytes = response
            .into_body()
            .collect()
            .await
            .context("Failed to read response body")?
            .to_bytes();

        let body = String::from_utf8(body_bytes.to_vec()).context("Invalid UTF-8 in response")?;

        // Optionally request attestation
        let attestation_path = if save_attestation {
            info!("Requesting attestation from proxy for {}", target_domain);
            let json = fetch_attestation(&mut sender, target_domain, &[]).await?;
            let dir = Path::new(DEFAULT_PROOFS_DIR);
            Some(write_attestation(dir, &json, target_domain, "tool")?)
        } else {
            None
        };

        Ok(AttestedResponse {
            status,
            body,
            attestation_path,
        })
    }
}

#[async_trait]
impl Prover for ProxyProver {
    async fn run(&self, config: &ProveConfig) -> Result<Vec<PathBuf>> {
        info!(target: "plain", "ProxyProver: Connecting to proxy at {}:{}", self.proxy.host, self.proxy.port);
        info!(target: "plain", "Target API: {}:{}", config.provider.domain, config.provider.port);

        let sender = self.connect().await?;
        attested_chat(sender, config).await
    }
}

/// Chat over `sender` and save the attestation. If a round fails, that of the
/// rounds before it is saved, and the error is returned.
async fn attested_chat(
    mut sender: SendRequest<String>,
    config: &ProveConfig,
) -> Result<Vec<PathBuf>> {
    let mut messages = vec![];
    let chat = chat(&mut sender, config, &mut messages).await;

    let Err(error) = chat else {
        return Ok(vec![save_attestation(&mut sender, config).await?]);
    };
    // More than the message of the failed round.
    if messages.len() > 1 {
        let saved = save_attestation(&mut sender, config);
        if let Err(e) = with_optional_timeout(saved, config.request_timeout).await {
            warn!("The completed rounds could not be attested: {e:#}");
        }
    }
    Err(error)
}

async fn chat(
    sender: &mut SendRequest<String>,
    config: &ProveConfig,
    messages: &mut Vec<ChatMessage>,
) -> Result<()> {
    let mut budget = ChannelBudget::unlimited();
    while !single_interaction_round(sender, config, messages, false, &mut budget, None).await? {}
    Ok(())
}

async fn save_attestation(
    sender: &mut SendRequest<String>,
    config: &ProveConfig,
) -> Result<PathBuf> {
    info!(target: "plain", "Requesting attestation from proxy...");
    let censor = [
        config.provider.request_censor_headers(),
        config.provider.response_censor_headers(),
    ]
    .concat();
    let domain = &config.provider.domain;
    let json = fetch_attestation(sender, domain, &censor).await?;
    let path = write_attestation(config.proofs_dir(), &json, domain, "proxy")?;
    info!(target: "plain", "Attestation saved to: {}", path.display());
    Ok(path)
}

/// Request the attestation of all that was sent over `sender`, with the values
/// of the headers `censor` hidden.
async fn fetch_attestation(
    sender: &mut SendRequest<String>,
    target_domain: &str,
    censor: &[&str],
) -> Result<String> {
    debug!("Censoring headers: {:?}", censor);

    let mut request = Request::builder()
        .method(Method::GET)
        .uri("/__attest")
        .header(HOST, target_domain)
        .header(CONNECTION, "close");
    if !censor.is_empty() {
        request = request.header("x-censor-headers", censor.join(","));
    }
    let request = request
        .body(String::new())
        .context("Failed to build attestation request")?;

    let response = sender
        .send_request(request)
        .await
        .context("Attestation request failed")?;

    if response.status() != StatusCode::OK {
        anyhow::bail!(
            "Attestation request failed with status: {}",
            response.status()
        );
    }

    let body = response
        .into_body()
        .collect()
        .await
        .context("Failed to read attestation response")?
        .to_bytes();

    String::from_utf8(body.into()).context("Invalid UTF-8 in attestation")
}

/// Write `json` to a new file `{prefix}_{domain}_{unix time}.json` in `dir`.
fn write_attestation(dir: &Path, json: &str, domain: &str, prefix: &str) -> Result<PathBuf> {
    fs::create_dir_all(dir)
        .with_context(|| format!("Failed to create {} directory", dir.display()))?;

    let domain = domain.replace([' ', '/', '.'], "_");
    let stem = format!("{prefix}_{domain}_{}", chrono::Utc::now().timestamp());

    // Two attestations can be saved within a second.
    let mut path = dir.join(format!("{stem}.json"));
    let mut n = 1;
    let mut file = loop {
        match fs::File::create_new(&path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                path = dir.join(format!("{stem}_{n}.json"));
                n += 1;
            }
            file => break file.with_context(|| format!("Failed to create {}", path.display()))?,
        }
    };
    file.write_all(json.as_bytes())
        .with_context(|| format!("Failed to write {}", path.display()))?;

    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{with_input_source, ApiProvider, VecInputSource};
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    #[tokio::test]
    async fn names_the_headers_to_censor() {
        for (censor, line) in [
            (
                &["x-api-key", "cf-ray"][..],
                "x-censor-headers: x-api-key,cf-ray\r\n",
            ),
            (&[], ""),
        ] {
            let (client, mut server) = tokio::io::duplex(1 << 16);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
                .await
                .unwrap();
            tokio::spawn(conn);
            let proxy = tokio::spawn(async move {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    assert_ne!(server.read_buf(&mut request).await.unwrap(), 0);
                }
                let reply = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";
                server.write_all(reply).await.unwrap();
                String::from_utf8(request).unwrap()
            });
            let json = fetch_attestation(&mut sender, "api.example", censor).await;
            assert_eq!(json.unwrap(), "{}");
            let request = proxy.await.unwrap();
            assert!(request.starts_with("GET /__attest HTTP/1.1\r\nhost: api.example\r\n"));
            assert!(request.contains(line), "{request}");
            assert_eq!(request.contains("x-censor-headers"), !line.is_empty());
        }
    }

    /// Answers requests of any size with `replies`, one after the other.
    async fn scripted_proxy(mut stream: DuplexStream, replies: Vec<(&str, String)>) {
        for (status, body) in replies {
            let mut request = Vec::new();
            loop {
                assert_ne!(stream.read_buf(&mut request).await.unwrap(), 0);
                let text = std::str::from_utf8(&request).unwrap();
                let Some((head, received)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "));
                if received.len() == length.map_or(0, |l| l.parse().unwrap()) {
                    break;
                }
            }
            let length = body.len();
            let reply = format!("HTTP/1.1 {status}\r\ncontent-length: {length}\r\n\r\n{body}");
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    }

    #[tokio::test]
    async fn completed_rounds_are_attested_when_a_later_one_fails() {
        let answer = r#"{"content": [{"type": "text", "text": "hi"}]}"#;
        let too_large = ("413 Payload Too Large", "32 MiB in all".to_owned());
        for completed in [0, 2] {
            let dir = std::env::temp_dir().join(format!(
                "proxy-failed-round-{completed}-{}",
                std::process::id()
            ));
            let provider = ApiProvider::builder()
                .domain("api.anthropic.com")
                .api_key("k")
                .build()
                .unwrap();
            let config = ProveConfig::builder()
                .provider(provider)
                .model_id("m")
                .max_tokens(10u32)
                .proofs_dir(dir.clone())
                .build()
                .unwrap();

            let mut replies = vec![("200 OK", answer.to_owned()); completed];
            replies.push(too_large.clone());
            replies.push(("200 OK", "the attestation".to_owned()));
            let (client, server) = tokio::io::duplex(1 << 16);
            tokio::spawn(scripted_proxy(server, replies));
            let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
                .await
                .unwrap();
            tokio::spawn(conn);

            let input = VecInputSource::new(vec!["hello".to_owned(); 5]);
            let error = with_input_source(input, attested_chat(sender, &config))
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("32 MiB in all"), "{error:#}");

            let saved: Vec<_> = fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .map(|file| fs::read_to_string(file.unwrap().path()).unwrap())
                .collect();
            let expected = ["the attestation"];
            assert_eq!(saved, expected[..completed.min(1)]);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn attestations_of_one_second_are_all_kept() {
        let dir = std::env::temp_dir().join(format!("proxy-attestations-{}", std::process::id()));
        let paths: Vec<_> = (0..20)
            .map(|i| write_attestation(&dir, &i.to_string(), "api.example", "tool").unwrap())
            .collect();
        for (i, path) in paths.iter().enumerate() {
            assert_eq!(fs::read_to_string(path).unwrap(), i.to_string());
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
