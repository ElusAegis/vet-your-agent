//! TLS configuration loading.

use anyhow::{Context, Result};
use axum_server::accept::Accept;
use axum_server::tls_rustls::RustlsConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{version, ServerConfig};
use rustls_pemfile::{certs, private_key};
use std::fs::File;
use std::future::Future;
use std::io::{self, BufReader};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{sleep, Sleep};

/// Load the first private key found in `path` (PKCS#8, PKCS#1 or SEC1).
fn load_private_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let mut r = BufReader::new(File::open(path).with_context(|| format!("open {}", path))?);
    private_key(&mut r)
        .with_context(|| format!("parse {}", path))?
        .with_context(|| format!("no private key found in {path} (tried PKCS#8, PKCS#1, SEC1)"))
}

/// Load a cert chain into rustls-compatible types.
fn load_cert_chain(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut r = BufReader::new(File::open(path).with_context(|| format!("open {}", path))?);
    certs(&mut r)
        .collect::<Result<Vec<CertificateDer>, _>>()
        .map_err(Into::into)
}

/// Create a RustlsConfig from certificate and key file paths.
///
/// Configures TLS 1.2 and TLS 1.3 with ALPN for HTTP/2 and HTTP/1.1.
pub async fn rustls_config_from_paths(cert_path: &str, key_path: &str) -> Result<RustlsConfig> {
    let certs = load_cert_chain(cert_path)?;
    let key = load_private_key(key_path)?;

    // Explicitly select TLS versions: TLS1.3 *and* TLS1.2
    let provider = default_provider();
    let mut config = ServerConfig::builder_with_provider(<Arc<CryptoProvider>>::from(provider))
        .with_protocol_versions(&[&version::TLS13, &version::TLS12])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    // Advertise ALPN for h2 and http/1.1
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(RustlsConfig::from_config(Arc::new(config)))
}

/// Ends connections of the acceptor that at first say nothing for so long.
#[derive(Clone)]
pub struct CloseSilent<A>(pub A, pub Duration);

impl<I, S, A> Accept<I, S> for CloseSilent<A>
where
    A: Accept<I, S, Future: Send + 'static>,
{
    type Stream = Silent<A::Stream>;
    type Service = A::Service;
    type Future =
        Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send + 'static>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let (accepted, silence) = (self.0.accept(stream, service), self.1);
        Box::pin(async move {
            let (io, service) = accepted.await?;
            let timer = Some(Box::pin(sleep(silence)));
            Ok((Silent { io, timer }, service))
        })
    }
}

pub struct Silent<S> {
    io: S,
    /// Until the first byte.
    timer: Option<Pin<Box<Sleep>>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Silent<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        if read.is_ready() {
            self.timer = None;
        } else if let Some(timer) = &mut self.timer {
            // An empty read ends the stream.
            return timer.as_mut().poll(cx).map(Ok);
        }
        read
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Silent<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum_server::accept::DefaultAcceptor;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn private_key_formats() {
        // The labels decide; the content is not checked here.
        let path = std::env::temp_dir().join(format!("model-server-key-{}", std::process::id()));
        for (label, ok) in [
            ("PRIVATE KEY", true),
            ("RSA PRIVATE KEY", true),
            ("EC PRIVATE KEY", true),
            ("CERTIFICATE", false),
        ] {
            let pem = format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n");
            std::fs::write(&path, pem).unwrap();
            let key = load_private_key(path.to_str().unwrap());
            assert_eq!(key.is_ok(), ok, "{label}");
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[tokio::test]
    async fn only_silent_connections_are_closed() {
        let silence = Duration::from_millis(50);
        for speaks in [false, true] {
            let (mut client, server) = tokio::io::duplex(64);
            let accept = CloseSilent(DefaultAcceptor, silence).accept(server, ());
            let (mut server, ()) = accept.await.unwrap();
            let mut buf = [0; 8];
            if speaks {
                client.write_all(b"hi").await.unwrap();
                assert_eq!(server.read(&mut buf).await.unwrap(), 2);
            }
            let read = tokio::time::timeout(silence * 4, server.read(&mut buf)).await;
            assert_eq!(read.is_ok(), !speaks);
        }
    }
}
