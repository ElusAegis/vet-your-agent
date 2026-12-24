//! Main proxy server logic.
//!
//! Handles incoming connections, forwards requests to backends,
//! records transcripts, and serves attestations.

use crate::transcript::{Attestation, TranscriptEntry};
use anyhow::{anyhow, bail, Context, Result};
use backend::{connection_id, Backend, ConnectionId};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, HOST};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use k256::ecdsa::SigningKey;
use keys::{load_certs, load_key, load_signing_key};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use session::{Memory, Session, TooLarge};
use stall::StallTimeout;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::timeout;
use tokio_rustls::{rustls, TlsAcceptor};
use tracing::{debug, error, info, warn};

mod backend;
mod keys;
mod session;
mod stall;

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
    /// For a write that makes no progress because the peer does not read.
    stall: Duration,
    /// Memory of all requests and responses of a connection, which are kept
    /// for the attestation.
    session_bytes: usize,
    /// The same of all connections together, which could otherwise take
    /// `connections * session_bytes`, and of the attestations being sent.
    /// Forwarding a message or making an attestation takes a few times its
    /// size on top, for a short time.
    total_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 256,
            handshake: Duration::from_secs(10),
            idle: Duration::from_secs(60 * 60),
            exchange: Duration::from_secs(10 * 60),
            stall: Duration::from_secs(60),
            session_bytes: 32 * 1024 * 1024,
            total_bytes: 2 * 1024 * 1024 * 1024,
        }
    }
}

/// What the connections share.
struct Server {
    tls_acceptor: TlsAcceptor,
    backend: Backend,
    signing_key: SigningKey,
    memory: Memory,
    limits: Limits,
}

impl Server {
    fn new(
        tls_acceptor: TlsAcceptor,
        roots: rustls::RootCertStore,
        signing_key: SigningKey,
        limits: Limits,
        allow_private: bool,
    ) -> Self {
        Self {
            tls_acceptor,
            backend: Backend::new(roots, limits.stall, allow_private),
            signing_key,
            memory: Memory::new(limits.total_bytes, limits.session_bytes),
            limits,
        }
    }
}

/// Run the proxy server.
pub async fn run_server(config: ProxyConfig) -> Result<()> {
    let certs = load_certs(&config.cert_path)?;
    let key = load_key(&config.key_path)?;
    let signing_key = load_signing_key(&config.signing_key_path)?;

    let roots = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let acceptor = tls_acceptor(certs, key)?;
    let server = Server::new(acceptor, roots, signing_key, Limits::default(), false);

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
    let stream = StallTimeout::new(stream, server.limits.stall);
    let tls_stream = timeout(server.limits.handshake, server.tls_acceptor.accept(stream))
        .await
        .context("TLS handshake timed out")?
        .context("TLS handshake failed")?;

    let idle = server.limits.idle;
    let id = connection_id(tls_stream.get_ref().1)?;
    let session = Arc::new(Mutex::new(Session::new(server.memory.clone())));

    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(idle)
        .preserve_header_case(true)
        .serve_connection(
            TokioIo::new(tls_stream),
            service_fn(move |req| {
                let (server, session) = (server.clone(), session.clone());
                async move { Ok::<_, Infallible>(handle_request(req, id, &session, &server).await) }
            }),
        )
        .await
        .context("HTTP connection error")
}

async fn handle_request(
    req: Request<Incoming>,
    id: ConnectionId,
    session: &Mutex<Session>,
    server: &Server,
) -> Response<Full<Bytes>> {
    // Would forward the request to itself until all connections are taken.
    if server.backend.is_own(&id) {
        return respond(
            StatusCode::BAD_GATEWAY,
            "Proxy error: the host is this proxy",
        );
    }

    // hyper serves the requests of a connection one after the other.
    let mut session = session.lock().await;

    if req.uri().path() == ATTEST_PATH {
        return handle_attestation(req.headers(), &session, server);
    }

    let exchange = handle_proxy(req, &mut session, server);
    let result = timeout(server.limits.exchange, exchange)
        .await
        .unwrap_or_else(|_| Err(anyhow!("timed out")));
    result.unwrap_or_else(|e| {
        error!("Proxy error: {:#}", e);
        respond(StatusCode::BAD_GATEWAY, format!("Proxy error: {e:#}"))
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
    server: &Server,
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
        &server.signing_key,
    );

    let json = serde_json::to_vec_pretty(&attestation).expect("strings and numbers serialize");
    // The client may read it slowly.
    match server.memory.hold(json) {
        Ok(json) => {
            let mut response = respond(StatusCode::OK, json);
            let json_type = HeaderValue::from_static("application/json");
            response.headers_mut().insert(CONTENT_TYPE, json_type);
            response
        }
        Err(e) => respond(e.status(), e.to_string()),
    }
}

async fn handle_proxy(
    req: Request<Incoming>,
    session: &mut Session,
    server: &Server,
) -> Result<Response<Full<Bytes>>> {
    let mut hosts = req.headers().get_all(HOST).iter();
    // With two, the API could read another one than the attestation names.
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        bail!("a request needs one Host header");
    };
    let host = host.to_str().context("Host is not ASCII")?.to_owned();
    let path = req
        .uri()
        .path_and_query()
        .map_or("/", |pq| pq.as_str())
        .to_string();

    let (head, mut body) = req.into_parts();
    let entry = |body| {
        let (method, path) = (head.method.to_string(), path.clone());
        TranscriptEntry::request(method, path, recorded(&head.headers), body)
    };
    let body = match receive(&mut body, session, entry).await {
        Ok(body) => body,
        Err(e) => {
            let status = e.downcast_ref::<TooLarge>().map(TooLarge::status);
            let Some(status) = status else { return Err(e) };
            // Read the rest, or the connection closes and with it the session.
            while let Some(Ok(_)) = body.frame().await {}
            return Ok(respond(status, format!("{e:#}")));
        }
    };
    session.target_host = host.clone();

    let mut request = Request::builder()
        .method(head.method)
        .uri(path)
        .body(Full::new(body))
        .context("Failed to build backend request")?;
    *request.headers_mut() = end_to_end(&head.headers);

    let response = server.backend.forward(&host, request).await?;
    let (head, mut body) = response.into_parts();
    let entry =
        |body| TranscriptEntry::response(head.status.as_u16(), recorded(&head.headers), body);
    let body = receive(&mut body, session, entry)
        .await
        .context("The API answered, but its response is lost")?;

    let mut response = respond(head.status, body);
    *response.headers_mut() = end_to_end(&head.headers);
    Ok(response)
}

/// Read `body` and record the `entry` it belongs to. If they do not fit in the
/// session, the error is [`TooLarge`] and the session stays as it was.
async fn receive(
    body: &mut Incoming,
    session: &mut Session,
    entry: impl FnOnce(String) -> TranscriptEntry,
) -> Result<Bytes> {
    let (body, reserved) = session.read(body).await?;
    let entry = entry(String::from_utf8_lossy(&body).into_owned());
    session.record(entry, reserved)?;
    Ok(body.into())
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

#[cfg(test)]
mod tests;
