//! Unit tests, and tests of the whole server against an API on localhost.

use super::backend::{is_public, parse_host};
use super::*;
use hyper::client::conn::http1::{handshake, SendRequest};
use rustls::pki_types::ServerName;
use rustls::RootCertStore;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::client::TlsStream;

#[test]
fn host_and_port() {
    assert_eq!(
        parse_host("api.example.com").unwrap(),
        ("api.example.com", 443)
    );
    assert_eq!(parse_host("localhost:3443").unwrap(), ("localhost", 3443));
    // Would be attested as a host that was not the one connected to.
    assert!(parse_host("evil.com:api.example.com").is_err());
}

#[test]
fn only_public_addresses() {
    for ip in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "198.18.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
        "2002:7f00:1::",
        "2001:db8::1",
        "fd00::1",
        "fe80::1",
        "ff02::1",
    ] {
        assert!(!is_public(ip.parse().unwrap()), "{ip}");
    }
    for ip in [
        "1.1.1.1",
        "100.128.0.1",
        "::ffff:1.1.1.1",
        "64:ff9b::101:101",
        "2606:4700::1111",
    ] {
        assert!(is_public(ip.parse().unwrap()), "{ip}");
    }
}

#[test]
fn signing_key_formats() {
    // PKCS#8 (the notary fixture key)
    let pkcs8 = concat!(env!("CARGO_MANIFEST_DIR"), "/../notary/notary/notary.key");
    load_signing_key(pkcs8).unwrap();
    // SEC1, as written by `openssl ecparam -genkey`
    use k256::elliptic_curve::pkcs8::LineEnding;
    let sec1 = k256::SecretKey::from_slice(&[5u8; 32])
        .unwrap()
        .to_sec1_pem(LineEnding::LF)
        .unwrap();
    let path = std::env::temp_dir().join(format!("proxy-sec1-{}.pem", std::process::id()));
    std::fs::write(&path, sec1.as_bytes()).unwrap();
    load_signing_key(path.to_str().unwrap()).unwrap();
    std::fs::write(&path, "not a key").unwrap();
    assert!(load_signing_key(path.to_str().unwrap()).is_err());
    std::fs::remove_file(&path).unwrap();
}

/// A CA (`ca.pem`) and its certificate for localhost (`server.pem`, `server.key`).
fn tls_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("proxy-server-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ext"), "subjectAltName=DNS:localhost\n").unwrap();
        let key = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes";
        for args in [
            format!("req -x509 {key} -keyout ca.key -out ca.pem -days 2 -subj /CN=test-ca"),
            format!("req {key} -keyout server.key -out server.csr -subj /CN=localhost"),
            "x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
             -out server.pem -days 2 -extfile ext"
                .to_owned(),
        ] {
            let mut openssl = Command::new("openssl");
            let out = openssl.current_dir(&dir).args(args.split_whitespace());
            let out = out.output().expect("the openssl tool");
            assert!(out.status.success(), "openssl {args}: {out:?}");
        }
        dir
    })
}

fn pem(name: &str) -> String {
    tls_dir().join(name).to_str().unwrap().to_owned()
}

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(load_certs(&pem("ca.pem")).unwrap());
    roots
}

fn acceptor() -> TlsAcceptor {
    let certs = load_certs(&pem("server.pem")).unwrap();
    tls_acceptor(certs, load_key(&pem("server.key")).unwrap()).unwrap()
}

/// An API on localhost that answers every request with the headers it got,
/// chunked, and the header `x-raw` with bytes that are not UTF-8. On `/large`,
/// 200 KB follow.
async fn api() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = acceptor();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(stream).await else {
                continue;
            };
            let mut request = Vec::new();
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                assert_ne!(tls.read_buf(&mut request).await.unwrap(), 0);
            }
            if request.starts_with(b"POST /large ") {
                request.resize(request.len() + 200_000, b'x');
            }
            let mut reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\
                Set-Cookie: a=1\r\nSet-Cookie: b=2\r\nx-raw: caf\xe9\r\n\r\n"
                .to_vec();
            for piece in request.chunks(77) {
                reply.extend(format!("{:x}\r\n", piece.len()).into_bytes());
                reply.extend([piece, b"\r\n"].concat());
            }
            reply.extend(b"0\r\n\r\n");
            tls.write_all(&reply).await.unwrap();
        }
    });
    port
}

const KEY: [u8; 32] = [7; 32];

async fn proxy(limits: Limits, allow_private: bool) -> u16 {
    let signing_key = SigningKey::from_bytes(&KEY.into()).unwrap();
    let server = Server::new(acceptor(), roots(), signing_key, limits, allow_private);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(serve(listener, server));
    port
}

async fn connect_tls(proxy: u16) -> TlsStream<TcpStream> {
    let stream = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    let connector = Backend::new(roots(), Duration::MAX, true).tls_connector;
    let name = ServerName::try_from("localhost").unwrap();
    connector.connect(name, stream).await.unwrap()
}

async fn connect(proxy: u16) -> SendRequest<Full<Bytes>> {
    let tls = connect_tls(proxy).await;
    let (sender, conn) = handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(conn);
    sender
}

async fn send(
    client: &mut SendRequest<Full<Bytes>>,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, HeaderMap, String) {
    let mut request = Request::post(path);
    for (name, value) in headers {
        request = request.header(*name, HeaderValue::from_bytes(value.as_bytes()).unwrap());
    }
    let request = request.body(Full::new(body.to_owned().into())).unwrap();
    let (head, body) = client.send_request(request).await.unwrap().into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&body).into_owned();
    (head.status, head.headers, body)
}

fn verified(json: &str) -> Attestation {
    let attestation: Attestation = serde_json::from_str(json).unwrap();
    let key = SigningKey::from_bytes(&KEY.into()).unwrap();
    attestation.verify(key.verifying_key()).unwrap();
    attestation
}

#[tokio::test]
async fn attests_every_exchange_without_the_censored_headers() {
    let host = format!("localhost:{}", api().await);
    let mut client = connect(proxy(Limits::default(), true).await).await;

    for i in 1..=2 {
        let secret = format!("sk-secret-{i}");
        let headers = [
            ("host", &host[..]),
            ("X-Api-Key", &secret),
            ("x-api-key", "sk-secret-again"),
            ("AUTHORIZATION", "Bearer sk-secret-é"),
            ("te", "trailers"),
        ];
        let (status, headers, body) = send(&mut client, "/v1?q=1", &headers, "{}").await;
        assert_eq!(status, StatusCode::OK);
        // Passed on unchanged, but for the hop-by-hop headers.
        assert!(body.starts_with("POST /v1?q=1 HTTP/1.1\r\n"), "{body}");
        assert!(body.contains("Bearer sk-secret-é"), "{body}");
        assert!(!body.contains("trailers"), "{body}");
        assert_eq!(headers["x-raw"].as_bytes(), b"caf\xe9");
        assert_eq!(headers.get_all("set-cookie").iter().count(), 2);
    }

    // The names in two headers and in any case.
    let censor = [
        ("host", "ignored"),
        ("x-censor-headers", "X-API-Key, set-cookie"),
        ("X-Censor-Headers", "authorization"),
    ];
    let (status, _, json) = send(&mut client, ATTEST_PATH, &censor, "").await;
    assert_eq!(status, StatusCode::OK);
    let attestation = verified(&json);
    assert_eq!(attestation.target_host, host);
    assert_eq!(attestation.transcript.len(), 4);
    for entry in &attestation.transcript {
        let headers = match entry {
            TranscriptEntry::Request { headers, .. } => headers,
            TranscriptEntry::Response { headers, .. } => headers,
        };
        for (name, value) in headers {
            assert!(
                !value.contains("secret") && !value.contains("a=1"),
                "{name}"
            );
            // Shown, although it is not UTF-8.
            assert!(name != "x-raw" || value == "caf\u{fffd}", "{value}");
        }
    }
}

#[tokio::test]
async fn signs_nothing_if_the_names_to_censor_are_unreadable() {
    let mut client = connect(proxy(Limits::default(), true).await).await;
    let censor = [("x-censor-headers", "x-api-key,é")];
    let (status, _, body) = send(&mut client, ATTEST_PATH, &censor, "").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn refuses_private_hosts() {
    let host = format!("localhost:{}", api().await);
    let mut client = connect(proxy(Limits::default(), false).await).await;
    let (status, _, body) = send(&mut client, "/", &[("host", &host)], "").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("no public address"), "{body}");
}

#[tokio::test]
async fn a_full_session_can_still_be_attested() {
    let host = format!("localhost:{}", api().await);
    let limits = Limits {
        session_bytes: 200_000,
        ..Limits::default()
    };
    let proxy = proxy(limits, true).await;
    let headers = [("host", &host[..])];

    for (path, size, expected, entries) in [
        // Not forwarded, whether a little too large or by far.
        ("/", 199_990, StatusCode::PAYLOAD_TOO_LARGE, 2),
        ("/", 20_000_000, StatusCode::PAYLOAD_TOO_LARGE, 2),
        // Forwarded, so the request is attested; only the response is too large.
        ("/large", 1, StatusCode::BAD_GATEWAY, 3),
    ] {
        let mut client = connect(proxy).await;
        let (status, ..) = send(&mut client, "/", &headers, "first").await;
        assert_eq!(status, StatusCode::OK);

        let (status, _, body) = send(&mut client, path, &headers, &"x".repeat(size)).await;
        assert_eq!(status, expected, "{body}");
        assert!(body.contains("200000 bytes"), "{body}");

        let (status, _, json) = send(&mut client, ATTEST_PATH, &[], "").await;
        assert_eq!(status, StatusCode::OK);
        let attestation = verified(&json);
        assert_eq!(attestation.target_host, host);
        assert_eq!(attestation.transcript.len(), entries);
    }
}

#[tokio::test]
async fn an_attestation_counts_until_it_is_read() {
    let limits = Limits {
        total_bytes: 50_000_000,
        ..Limits::default()
    };
    let proxy = proxy(limits, true).await;
    let size = 20_000_000;
    let mut slow = connect_tls(proxy).await;
    let head = format!("POST / HTTP/1.1\r\nhost: localhost:1\r\ncontent-length: {size}\r\n\r\n");
    slow.write_all(head.as_bytes()).await.unwrap();
    slow.write_all(&vec![b'x'; size]).await.unwrap();
    let attest = b"GET /__attest HTTP/1.1\r\nhost: x\r\n\r\n";
    slow.write_all(attest).await.unwrap();
    slow.flush().await.unwrap();
    // Up to the first bytes of the attestation, and no further.
    let mut read = Vec::new();
    while !String::from_utf8_lossy(&read).contains("target_host") {
        assert_ne!(slow.read_buf(&mut read).await.unwrap(), 0);
    }

    let headers = [("host", "localhost:1")];
    let body = "x".repeat(15_000_000);
    let mut other = connect(proxy).await;
    let (status, _, text) = send(&mut other, "/", &headers, &body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");

    drop(slow);
    for _ in 0..100 {
        let (status, ..) = send(&mut other, "/", &headers, &body).await;
        if status == StatusCode::BAD_GATEWAY {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the memory is not free again");
}

#[tokio::test]
async fn refuses_two_hosts() {
    let host = format!("localhost:{}", api().await);
    let mut client = connect(proxy(Limits::default(), true).await).await;
    let headers = [("host", &host[..]), ("host", "example.com")];
    let (status, _, body) = send(&mut client, "/", &headers, "").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("one Host header"), "{body}");
}

#[tokio::test]
async fn refuses_to_forward_to_itself() {
    let limits = Limits {
        connections: 4,
        exchange: Duration::from_secs(5),
        ..Limits::default()
    };
    let proxy = proxy(limits, true).await;
    let host = format!("localhost:{proxy}");
    let mut client = connect(proxy).await;
    // Every time: the connections to itself are closed again.
    for _ in 0..5 {
        let (status, _, body) = send(&mut client, "/", &[("host", &host)], "").await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(body.contains("the host is this proxy"), "{body}");
    }
}

#[tokio::test]
async fn clients_that_do_not_read_do_not_keep_others_out() {
    let limits = Limits {
        connections: 1,
        stall: Duration::from_millis(500),
        ..Limits::default()
    };
    let proxy = proxy(limits, true).await;

    // Refused, but recorded: the attestation is larger than the socket buffers.
    let size = 20_000_000;
    let mut client = connect_tls(proxy).await;
    let head = format!("POST / HTTP/1.1\r\nhost: localhost:1\r\ncontent-length: {size}\r\n\r\n");
    client.write_all(head.as_bytes()).await.unwrap();
    client.write_all(&vec![b'x'; size]).await.unwrap();
    client.flush().await.unwrap();
    let mut status = [0; 12];
    client.read_exact(&mut status).await.unwrap();
    assert_eq!(&status, b"HTTP/1.1 502");
    let attest = b"GET /__attest HTTP/1.1\r\nhost: x\r\n\r\n";
    client.write_all(attest).await.unwrap();
    client.flush().await.unwrap();

    let served = async { send(&mut connect(proxy).await, ATTEST_PATH, &[], "").await };
    let (status, ..) = timeout(Duration::from_secs(20), served).await.unwrap();
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn silent_clients_do_not_keep_others_out() {
    let limits = Limits {
        connections: 1,
        handshake: Duration::from_millis(100),
        idle: Duration::from_millis(100),
        ..Limits::default()
    };
    let proxy = proxy(limits, true).await;
    let served = async {
        let _no_handshake = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
        let _no_request = connect(proxy).await;
        send(&mut connect(proxy).await, ATTEST_PATH, &[], "").await
    };
    let (status, ..) = timeout(Duration::from_secs(10), served).await.unwrap();
    assert_eq!(status, StatusCode::OK);
}
