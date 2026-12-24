//! Main proxy server logic.
//!
//! Handles incoming connections, forwards requests to backends,
//! records transcripts, and serves attestations.

use crate::transcript::{Attestation, TranscriptEntry};
use anyhow::{anyhow, ensure, Context, Result};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, HOST};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use k256::ecdsa::SigningKey;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::timeout;
use tokio_rustls::{rustls, TlsAcceptor, TlsConnector};
use tracing::{debug, error, info, warn};

/// Path that returns the attestation of the connection instead of being forwarded.
const ATTEST_PATH: &str = "/__attest";

/// Names, separated by commas, of the headers to censor in the attestation.
const CENSOR_HEADER: HeaderName = HeaderName::from_static("x-censor-headers");

/// Configuration for the proxy server.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen_addr: SocketAddr,
    pub cert_path: String,
    pub key_path: String,
    pub signing_key_path: String,
}

/// What one client, and all of them together, may use.
#[derive(Debug, Clone)]
struct Limits {
    /// Connections served at once; more wait to be accepted.
    connections: usize,
    /// For the TLS handshake of a client.
    handshake: Duration,
    /// Until the headers of the next request are complete. Long, because a
    /// person may be typing the next message.
    idle: Duration,
    /// To read one request, forward it and read the response.
    exchange: Duration,
    /// Bytes of all requests and responses of a connection, which are kept
    /// for the attestation.
    session_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 256,
            handshake: Duration::from_secs(10),
            idle: Duration::from_secs(60 * 60),
            exchange: Duration::from_secs(10 * 60),
            session_bytes: 32 * 1024 * 1024,
        }
    }
}

/// Connects to the APIs that requests are forwarded to.
struct Backend {
    tls_connector: TlsConnector,
    /// Tests only: also connect to addresses that are not public.
    allow_private: bool,
}

impl Backend {
    fn new(roots: rustls::RootCertStore, allow_private: bool) -> Self {
        let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

        Self {
            tls_connector: TlsConnector::from(Arc::new(tls_config)),
            allow_private,
        }
    }

    /// Send `request` to `host` (`name` or `name:port`) over a new connection.
    async fn forward(
        &self,
        host: &str,
        request: Request<Full<Bytes>>,
    ) -> Result<Response<Incoming>> {
        let (hostname, port) = parse_host(host)?;
        debug!("Forwarding to {hostname}:{port}");

        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((hostname, port))
            .await
            .with_context(|| format!("Failed to resolve {hostname}"))?
            .filter(|addr| self.allow_private || is_public(addr.ip()))
            .collect();
        ensure!(!addrs.is_empty(), "{hostname} has no public address");

        let stream = TcpStream::connect(&addrs[..])
            .await
            .with_context(|| format!("Failed to connect to {hostname}:{port}"))?;

        let server_name =
            ServerName::try_from(hostname.to_owned()).context("Invalid server name")?;
        let tls_stream = self
            .tls_connector
            .connect(server_name, stream)
            .await
            .context("Backend TLS handshake failed")?;

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .context("Backend HTTP handshake failed")?;

        tokio::spawn(async move {
            if let Err(e) = conn.await {
                debug!("Backend connection closed: {}", e);
            }
        });

        sender
            .send_request(request)
            .await
            .context("Backend request failed")
    }
}

/// What the connections share.
struct Server {
    tls_acceptor: TlsAcceptor,
    backend: Backend,
    signing_key: SigningKey,
    limits: Limits,
}

/// What was sent and received on one client connection.
#[derive(Default)]
struct Session {
    transcript: Vec<TranscriptEntry>,
    /// Bytes in `transcript`.
    size: usize,
    /// The host of the last request.
    target_host: String,
}

impl Session {
    /// Add `entry`, unless the transcript would then exceed `max_size`.
    fn record(&mut self, entry: TranscriptEntry, max_size: usize) -> Result<()> {
        let size = self.size + entry.size();
        ensure!(size <= max_size, "the session exceeds {max_size} bytes");
        self.size = size;
        self.transcript.push(entry);
        Ok(())
    }
}

/// Run the proxy server.
pub async fn run_server(config: ProxyConfig) -> Result<()> {
    let certs = load_certs(&config.cert_path)?;
    let key = load_key(&config.key_path)?;
    let signing_key = load_signing_key(&config.signing_key_path)?;

    let roots = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let server = Server {
        tls_acceptor: tls_acceptor(certs, key)?,
        backend: Backend::new(roots, false),
        signing_key,
        limits: Limits::default(),
    };

    let listener = TcpListener::bind(config.listen_addr)
        .await
        .with_context(|| format!("Failed to listen on {}", config.listen_addr))?;
    info!("Proxy server listening on {}", config.listen_addr);
    serve(listener, server).await;
    Ok(())
}

fn tls_acceptor(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<TlsAcceptor> {
    let tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("aws-lc-rs supports the default TLS versions")
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .context("Failed to build server TLS config")?;
    Ok(TlsAcceptor::from(Arc::new(tls_config)))
}

/// Accept connections for ever.
async fn serve(listener: TcpListener, server: Server) {
    let slots = Arc::new(Semaphore::new(server.limits.connections));
    let server = Arc::new(server);

    loop {
        let slot = slots
            .clone()
            .acquire_owned()
            .await
            .expect("the semaphore is never closed");
        let (stream, peer_addr) = match listener.accept().await {
            Ok(accepted) => accepted,
            // Of one connection, or for want of file descriptors: go on.
            Err(e) => {
                warn!("Failed to accept a connection: {}", e);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let server = server.clone();

        tokio::spawn(async move {
            debug!("New connection from {}", peer_addr);
            match handle_connection(stream, server).await {
                Ok(()) => debug!("Connection closed from {}", peer_addr),
                Err(e) => error!("Connection error from {}: {:#}", peer_addr, e),
            }
            drop(slot);
        });
    }
}

async fn handle_connection(stream: TcpStream, server: Arc<Server>) -> Result<()> {
    let tls_stream = timeout(server.limits.handshake, server.tls_acceptor.accept(stream))
        .await
        .context("TLS handshake timed out")?
        .context("TLS handshake failed")?;

    let idle = server.limits.idle;
    let session = Arc::new(Mutex::new(Session::default()));

    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(idle)
        .preserve_header_case(true)
        .serve_connection(
            TokioIo::new(tls_stream),
            service_fn(move |req| {
                let (server, session) = (server.clone(), session.clone());
                async move { Ok::<_, Infallible>(handle_request(req, &session, &server).await) }
            }),
        )
        .await
        .context("HTTP connection error")
}

async fn handle_request(
    req: Request<Incoming>,
    session: &Mutex<Session>,
    server: &Server,
) -> Response<Full<Bytes>> {
    // hyper serves the requests of a connection one after the other.
    let mut session = session.lock().await;

    if req.uri().path() == ATTEST_PATH {
        return handle_attestation(req.headers(), &session, &server.signing_key);
    }

    let exchange = handle_proxy(req, &mut session, server);
    let result = timeout(server.limits.exchange, exchange)
        .await
        .unwrap_or_else(|_| Err(anyhow!("timed out")));
    result.unwrap_or_else(|e| {
        error!("Proxy error: {:#}", e);
        respond(StatusCode::BAD_GATEWAY, format!("Proxy error: {e}"))
    })
}

fn respond(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    response
}

/// The header names in all `x-censor-headers` headers of an attestation request.
fn censored_names(headers: &HeaderMap) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for value in headers.get_all(CENSOR_HEADER) {
        let value = value.to_str().context("x-censor-headers is not ASCII")?;
        names.extend(value.split(',').map(|name| name.trim().to_owned()));
    }
    Ok(names)
}

fn handle_attestation(
    headers: &HeaderMap,
    session: &Session,
    signing_key: &SigningKey,
) -> Response<Full<Bytes>> {
    // Sign nothing if it is unclear what to censor.
    let censored = match censored_names(headers) {
        Ok(names) => names,
        Err(e) => return respond(StatusCode::BAD_REQUEST, format!("{e}")),
    };
    let attestation = Attestation::build_and_sign(
        session.transcript.clone(),
        session.target_host.clone(),
        &censored,
        signing_key,
    );

    match serde_json::to_vec_pretty(&attestation) {
        Ok(json) => {
            let mut response = respond(StatusCode::OK, json);
            let json_type = HeaderValue::from_static("application/json");
            response.headers_mut().insert(CONTENT_TYPE, json_type);
            response
        }
        Err(e) => respond(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("JSON error: {e}"),
        ),
    }
}

async fn handle_proxy(
    req: Request<Incoming>,
    session: &mut Session,
    server: &Server,
) -> Result<Response<Full<Bytes>>> {
    let max_size = server.limits.session_bytes;
    let host = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .context("Missing Host header")?
        .to_string();
    let path = req
        .uri()
        .path_and_query()
        .map_or("/", |pq| pq.as_str())
        .to_string();

    let (head, body) = req.into_parts();
    let body = read_body(body, max_size.saturating_sub(session.size)).await?;

    session.target_host = host.clone();
    session.record(
        TranscriptEntry::request(
            head.method.to_string(),
            path.clone(),
            recorded(&head.headers),
            String::from_utf8_lossy(&body).into_owned(),
        ),
        max_size,
    )?;

    let mut request = Request::builder()
        .method(head.method)
        .uri(path)
        .body(Full::new(body))
        .context("Failed to build backend request")?;
    *request.headers_mut() = end_to_end(&head.headers);

    let (head, body) = server.backend.forward(&host, request).await?.into_parts();
    let body = read_body(body, max_size.saturating_sub(session.size)).await?;

    session.record(
        TranscriptEntry::response(
            head.status.as_u16(),
            recorded(&head.headers),
            String::from_utf8_lossy(&body).into_owned(),
        ),
        max_size,
    )?;

    let mut response = respond(head.status, body);
    *response.headers_mut() = end_to_end(&head.headers);
    Ok(response)
}

/// Read a body of at most `max` bytes.
async fn read_body(body: Incoming, max: usize) -> Result<Bytes> {
    let body = Limited::new(body, max).collect().await;
    Ok(body
        .map_err(|e| anyhow!(e).context("Failed to read body"))?
        .to_bytes())
}

/// Headers as the transcript shows them.
fn recorded(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            let value = String::from_utf8_lossy(value.as_bytes());
            (name.to_string(), value.into_owned())
        })
        .collect()
}

/// The headers to pass on.
fn end_to_end(headers: &HeaderMap) -> HeaderMap {
    headers
        .iter()
        .filter(|(name, _)| !is_hop_by_hop(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

/// Host name and port (default 443) of a `Host` header.
fn parse_host(host: &str) -> Result<(&str, u16)> {
    match host.rsplit_once(':') {
        Some((name, port)) => {
            let port = port
                .parse()
                .with_context(|| format!("Invalid port in host {host:?}"))?;
            Ok((name, port))
        }
        None => Ok((host, 443)),
    }
}

/// Whether `ip` is on the public internet, so that a client cannot reach the
/// network of the proxy through it.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let shared = a == 100 && b & 0xc0 == 64;
    let benchmarking = a == 198 && b & 0xfe == 18;
    let protocol = (a, b, c) == (192, 0, 0);
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || shared
        || benchmarking
        || protocol
        // "This network", multicast and reserved
        || a == 0
        || a >= 224)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let [.., a, b, c, d] = ip.octets();
    let embedded = Ipv4Addr::new(a, b, c, d);
    match ip.segments() {
        // IPv4-mapped and NAT64
        [0, 0, 0, 0, 0, 0xffff, ..] | [0x64, 0xff9b, 0, 0, 0, 0, ..] => is_public_v4(embedded),
        // Teredo, documentation and 6to4
        [0x2001, 0 | 0xdb8, ..] | [0x2002, ..] => false,
        // Global unicast
        [first, ..] => first & 0xe000 == 0x2000,
    }
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let file = std::fs::File::open(path).with_context(|| format!("Failed to open {}", path))?;
    rustls_pemfile::certs(&mut std::io::BufReader::new(file))
        .collect::<Result<Vec<_>, _>>()
        .context("Failed to parse certificates")
}

/// Load the TLS private key (PKCS#1, PKCS#8 or SEC1).
fn load_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let file = std::fs::File::open(path).with_context(|| format!("Failed to open {}", path))?;
    rustls_pemfile::private_key(&mut std::io::BufReader::new(file))
        .with_context(|| format!("Failed to parse {}", path))?
        .with_context(|| format!("No private key found in {}", path))
}

/// Load the ECDSA secp256k1 signing key from a PEM file.
fn load_signing_key(path: &str) -> Result<SigningKey> {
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

#[cfg(test)]
mod tests;
