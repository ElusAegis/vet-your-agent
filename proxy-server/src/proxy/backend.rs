//! Forwards requests to the APIs.

use super::stall::StallTimeout;
use anyhow::{ensure, Context, Result};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::{rustls, TlsConnector};
use tracing::debug;

/// Names a TLS connection. Both ends derive the same value from its keys, so
/// the proxy recognizes its own connections without sending anything.
pub(super) type ConnectionId = [u8; 32];

pub(super) fn connection_id<T>(tls: &rustls::ConnectionCommon<T>) -> Result<ConnectionId> {
    tls.export_keying_material([0; 32], b"EXPORTER-proxy-server-loop", None)
        .context("Failed to identify the TLS connection")
}

/// Connects to the APIs that requests are forwarded to.
pub(super) struct Backend {
    pub(super) tls_connector: TlsConnector,
    /// For a write that makes no progress.
    stall: Duration,
    /// The connections to APIs that are open.
    open: Arc<Mutex<HashSet<ConnectionId>>>,
    /// Tests only: also connect to addresses that are not public.
    allow_private: bool,
}

impl Backend {
    pub(super) fn new(roots: rustls::RootCertStore, stall: Duration, allow_private: bool) -> Self {
        let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

        Self {
            tls_connector: TlsConnector::from(Arc::new(tls_config)),
            stall,
            open: Arc::default(),
            allow_private,
        }
    }

    /// Whether the other end of a connection to this server is this server,
    /// because a client named it as the host.
    pub(super) fn is_own(&self, id: &ConnectionId) -> bool {
        self.open.lock().unwrap().contains(id)
    }

    /// Send `request` to `host` (`name` or `name:port`) over a new connection.
    pub(super) async fn forward(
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
            .connect(server_name, StallTimeout::new(stream, self.stall))
            .await
            .context("Backend TLS handshake failed")?;
        let id = connection_id(tls_stream.get_ref().1)?;

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .context("Backend HTTP handshake failed")?;

        self.open.lock().unwrap().insert(id);
        let open = self.open.clone();
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                debug!("Backend connection closed: {}", e);
            }
            open.lock().unwrap().remove(&id);
        });

        sender
            .send_request(request)
            .await
            .context("Backend request failed")
    }
}

/// Host name and port (default 443) of a `Host` header.
pub(super) fn parse_host(host: &str) -> Result<(&str, u16)> {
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
pub(super) fn is_public(ip: IpAddr) -> bool {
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
