//! Session label v1.2 through real MPC-TLS (vendored tlsn patch), in process:
//! a TLS 1.2 server (tlsn's test certificate for `test-server.io`), the
//! notary side exactly as the `notary` binary serves it (GRD1 admission, then
//! `notarize` with the admitted start), and the prover.
//!
//! - the prover uses the notary's client random -> attestation with a
//!   `guard.session.v2` extension; the presentation, verified with stock
//!   tlsn-attestation, carries that client random in its server identity
//!   proof (CertBindingV1_2), and it re-derives from the extension;
//! - the prover uses another client random -> the notary (MPC follower)
//!   refuses the session ("client random mismatch");
//! - the server answers in chunks, each in its own TLS record -> the saved
//!   presentation discloses every response byte, chunk framing included.

use ai_passport::notary::{notarize, NotaryPolicy, NotarySignature};
use ai_passport::presentation_client_random;
use ai_passport::session_label::drand::LOCAL_TEST_SECRET;
use ai_passport::session_label::{
    request_session_start, unix_now, AccountState, Admission, BeaconSource, ChainView, LocalBeacon,
    SessionExtension, SessionLabel, SessionLog, SessionPolicy, SessionSigner, SessionStart,
    SlotState, VerifiedBeacon, EXTENSION_ID,
};
use ai_passport::setup::ProverSession;
use ai_passport::{http_response::response_body, ApiProvider, Disclosure};
use anyhow::Result;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use std::future::IntoFuture;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tlsn::attestation::presentation::Presentation;
use tlsn::attestation::CryptoProvider;
use tlsn::config::prover::ProverConfig;
use tlsn::config::tls::TlsClientConfig;
use tlsn::config::tls_commit::mpc::MpcTlsConfig;
use tlsn::connection::ServerName;
use tlsn::transcript::PartialTranscript;
use tlsn::verifier::ServerCertVerifier;
use tlsn::webpki::{CertificateDer, RootCertStore};
use tlsn::Session;
use tlsn_server_fixture_certs::{CA_CERT_DER, SERVER_CERT_DER, SERVER_DOMAIN, SERVER_KEY_DER};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

const NOTARY_KEY: [u8; 32] = [0x4e; 32];
const HOST_KEY: [u8; 32] = [0x48; 32];
const BODY: &str = "{\"guard\":\"v1.2\"}";
/// BODY with a content-length, in one write.
const SIZED: &[&str] = &[
    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 16\r\nconnection: close\r\n\r\n{\"guard\":\"v1.2\"}",
];
/// BODY in three chunks, with a header that selective disclosure censors.
const CHUNKED: &[&str] = &[
    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nrequest-id: hidden\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
    "5\r\n{\"gua\r\n",
    "7;x=y\r\nrd\":\"v1\r\n",
    "4\r\n.2\"}\r\n",
    "0\r\n\r\n",
];

fn roots() -> RootCertStore {
    RootCertStore {
        roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
    }
}

/// One TLS 1.2 HTTP exchange: read a request, write each part of `reply`, close.
async fn tls_server(sock: tokio::io::DuplexStream, reply: &[&str]) -> Result<()> {
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])?
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from(
            SERVER_CERT_DER.to_vec(),
        )],
        rustls::pki_types::PrivateKeyDer::Pkcs8(SERVER_KEY_DER.to_vec().into()),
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
    for part in reply {
        tls.write_all(part.as_bytes()).await?;
        tls.flush().await?;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tls.shutdown().await?;
    Ok(())
}

struct StaticChain(AccountState);

#[async_trait::async_trait]
impl ChainView for StaticChain {
    async fn chain_id(&self) -> Result<u64> {
        Ok(31337)
    }
    async fn block_number(&self) -> Result<u64> {
        Ok(1)
    }
    async fn session_policy(&self, _: &[u8; 20], _: u64) -> Result<Option<SessionPolicy>> {
        Ok(Some(self.0.policy()))
    }
    async fn slot_state(&self, _: &[u8; 20], _: u64) -> Result<SlotState> {
        Ok(self.0.slot_state())
    }
}

/// The local test beacon, at the current time.
struct Beacon(LocalBeacon);

#[async_trait::async_trait]
impl BeaconSource for Beacon {
    async fn latest(&self) -> Result<VerifiedBeacon> {
        self.0
            .latest_at(unix_now())
            .unwrap()
            .verify(&self.0.info.verifier()?)
    }
}

fn admission(dir: &std::path::Path) -> (Arc<Admission>, SessionSigner, LocalBeacon) {
    let notary = Arc::new(SessionSigner::new(&NOTARY_KEY).unwrap());
    let host = SessionSigner::new(&HOST_KEY).unwrap();
    let log = SessionLog::open(&dir.join("sessions.jsonl"), notary.address).unwrap();
    let chain = StaticChain(AccountState {
        session_notary: notary.address,
        session_host: host.address,
        next_slot: 7,
        ..Default::default()
    });
    let genesis = unix_now() - 30;
    let adm = Admission::new(
        Arc::new(log),
        notary,
        Arc::new(chain),
        31337,
        Arc::new(Beacon(
            LocalBeacon::new(&LOCAL_TEST_SECRET, genesis, 3).unwrap(),
        )),
    );
    (
        Arc::new(adm),
        host,
        LocalBeacon::new(&LOCAL_TEST_SECRET, genesis, 3).unwrap(),
    )
}

fn policy() -> NotaryPolicy {
    NotaryPolicy {
        max_sent_data: 4096,
        max_recv_data: 16384,
        signing_key: NOTARY_KEY,
        signatures: vec![NotarySignature::Secp256k1Eth],
        root_store: roots(),
    }
}

/// Run one labelled session. `tamper` replaces the client random the prover
/// uses; the server sends `reply`. Returns (the start, the prover's result, the notary's result).
async fn run(
    tamper: Option<[u8; 32]>,
    reply: &'static [&'static str],
    disclosure: Disclosure,
) -> (
    SessionStart,
    Result<(tlsn::attestation::Attestation, tlsn::attestation::Secrets)>,
    Result<()>,
) {
    let dir = std::env::temp_dir().join(format!(
        "guard-cr-mpc-{}-{}-{}-{disclosure:?}",
        std::process::id(),
        tamper.is_some(),
        reply.len()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (adm, host, _beacon) = admission(&dir);

    // Notary: what `notary` serves on one connection with --session-log.
    let (prover_io, notary_io) = tokio::io::duplex(1 << 23);
    let notary = tokio::spawn(async move {
        let mut io = notary_io.compat();
        let start = adm.serve(&mut io, "127.0.0.1:1").await?;
        notarize(io, &policy(), Some(&start)).await
    });

    // Prover: GRD1, then MPC-TLS with the notary's client random.
    let mut io = prover_io.compat();
    let label: SessionLabel = "31337:0x00000000000000000000000000000000000a11ce:7"
        .parse()
        .unwrap();
    let req = host.sign_request(&label, unix_now() + 60).unwrap();
    let start = request_session_start(&mut io, &req).await.unwrap();
    let cr = tamper.unwrap_or(start.checked_entropy().unwrap().client_random);

    let prover = async {
        let (driver, mut handle) =
            Session::new(Box::new(io) as Box<dyn ai_passport::notary::NotaryIo>).split();
        let driver_task = tokio::spawn(driver);
        let mpc = MpcTlsConfig::builder()
            .max_sent_data(4096)
            .max_recv_data(16384)
            .max_recv_data_online(16384)
            .build()?;
        let prover = handle
            .new_prover(ProverConfig::builder().build()?)?
            .commit_with_client_random(mpc, cr)
            .await?;
        let (server_io, server_sock) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(tls_server(server_sock, reply));
        let tls = TlsClientConfig::builder()
            .server_name(ServerName::Dns(SERVER_DOMAIN.try_into()?))
            .root_store(roots())
            .build()?;
        let (conn, prover) = prover.connect(tls, server_io.compat())?;
        let prover_task = tokio::spawn(prover.into_future());
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(conn.compat())).await?;
        tokio::spawn(connection);
        let resp = sender
            .send_request(
                hyper::Request::get("/guard")
                    .header("host", SERVER_DOMAIN)
                    .header("connection", "close")
                    .header("x-api-key", "secret")
                    .body(String::new())?,
            )
            .await?;
        let body = resp.into_body().collect().await?.to_bytes();
        assert_eq!(body, BODY.as_bytes());
        server.await??;
        ai_passport::notarise::notarise_session(
            ProverSession {
                prover_task,
                handle,
                driver_task,
                server_name: SERVER_DOMAIN.into(),
                signature: NotarySignature::Secp256k1Eth,
                session_start: Some(start.clone()),
            },
            disclosure,
            &["x-api-key"],
        )
        .await
    };
    let p = tokio::time::timeout(std::time::Duration::from_secs(600), prover)
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("prover timed out")));
    let n = tokio::time::timeout(std::time::Duration::from_secs(60), notary)
        .await
        .map(|j| j.unwrap())
        .unwrap_or_else(|_| Err(anyhow::anyhow!("notary timed out")));
    std::fs::remove_dir_all(&dir).ok();
    (start, p, n)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_client_random_is_refused_by_the_notary() {
    let t0 = Instant::now();
    let (start, prover, notary) = run(Some([0x42; 32]), SIZED, Disclosure::Selective).await;
    let n = format!("{:#}", notary.unwrap_err());
    println!("notary: {n}");
    println!("prover: {:#}", prover.as_ref().err().unwrap());
    assert!(prover.is_err());
    assert!(n.contains("client random mismatch"), "{n}");
    assert!(
        n.contains(&hex::encode(start.checked_entropy().unwrap().client_random)),
        "{n}"
    );
    println!("refused in {:?}", t0.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notary_client_random_ends_up_in_the_presentation() {
    let t0 = Instant::now();
    let (start, prover, notary) = run(None, SIZED, Disclosure::Selective).await;
    let (attestation, secrets) = prover.unwrap();
    notary.unwrap();
    let e = *start.checked_entropy().unwrap();

    // Present: identity proof + everything revealed.
    let provider = CryptoProvider::default();
    let mut tp = secrets.transcript_proof_builder();
    tp.reveal_sent(&(0..secrets.transcript().sent().len()))
        .unwrap();
    tp.reveal_recv(&(0..secrets.transcript().received().len()))
        .unwrap();
    let mut pb = attestation.presentation_builder(&provider);
    pb.identity_proof(secrets.identity_proof())
        .transcript_proof(tp.build().unwrap());
    let presentation: Presentation = pb.build().unwrap();
    // Round-trip through JSON as a verifier would receive it.
    let presentation: Presentation =
        serde_json::from_str(&serde_json::to_string(&presentation).unwrap()).unwrap();

    let cr = presentation_client_random(&presentation)
        .unwrap()
        .expect("identity proof");
    // Stock tlsn-attestation verification (server cert chain, the server's
    // signature over client_random || server_random || key, commitments).
    let verifier = CryptoProvider {
        cert: ServerCertVerifier::new(&roots()).unwrap(),
        ..Default::default()
    };
    let out = presentation.verify(&verifier).unwrap();
    let exts: Vec<_> = out
        .extensions
        .iter()
        .filter(|x| x.id == EXTENSION_ID)
        .collect();
    assert_eq!(exts.len(), 1);
    let ext = SessionExtension::abi_decode(&exts[0].value).unwrap();
    assert_eq!(ext.started, start.started);
    assert_eq!(ext.drand_round, e.drand_round);
    assert_eq!(ext.nonce, e.nonce);
    assert_eq!(cr, e.client_random, "handshake client random");
    assert_eq!(ext.client_random(), cr, "re-derived from the extension");
    let t = out.connection_info.time;
    assert!(
        ext.started.started_at <= t && t <= ext.finished_at,
        "{ext:?} time {t}"
    );
    println!(
        "presentation: {} drandRound {} clientRandom 0x{} startedAt {} connection {} finishedAt {} ({:?})",
        out.server_name.unwrap(),
        ext.drand_round,
        hex::encode(cr),
        ext.started.started_at,
        t,
        ext.finished_at,
        t0.elapsed()
    );
}

/// Notarise a CHUNKED exchange, save it, and return the transcript it shows.
async fn chunked_presentation(disclosure: Disclosure) -> PartialTranscript {
    let (_, prover, notary) = run(None, CHUNKED, disclosure).await;
    let (attestation, secrets) = prover.unwrap();
    notary.unwrap();
    let provider = ApiProvider::builder()
        .domain(SERVER_DOMAIN)
        .kind("anthropic")
        .unwrap()
        .api_key("secret")
        .build()
        .unwrap();
    let dir = std::env::temp_dir().join(format!(
        "guard-chunked-{}-{disclosure:?}",
        std::process::id()
    ));
    let path = ai_passport::save_proof::save_to_file(
        &dir,
        "chunked",
        &attestation,
        &provider,
        &secrets,
        disclosure,
    )
    .unwrap();
    let json = std::fs::read_to_string(path).unwrap();
    std::fs::remove_dir_all(&dir).ok();
    let verifier = CryptoProvider {
        cert: ServerCertVerifier::new(&roots()).unwrap(),
        ..Default::default()
    };
    let presentation: Presentation = serde_json::from_str(&json).unwrap();
    presentation.verify(&verifier).unwrap().transcript.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chunked_response_is_disclosed_with_its_framing() {
    let wire = CHUNKED.concat();
    let full = chunked_presentation(Disclosure::AllButAuthHeader).await;
    let shown = full.received_unsafe(full.len_received()).unwrap();
    assert_eq!(shown, wire.as_bytes());
    assert_eq!(full.received_authed().len(), wire.len());
    assert_eq!(response_body(&shown).unwrap(), BODY.as_bytes());
    let sent = full.sent_unsafe(full.len_sent()).unwrap();
    assert_eq!(full.len_sent() - full.sent_authed().len(), "secret".len());
    assert!(!String::from_utf8_lossy(&sent).contains("secret"));

    let selective = chunked_presentation(Disclosure::Selective).await;
    let shown = selective.received_unsafe(selective.len_received()).unwrap();
    let censored = wire.replace("hidden", "\0\0\0\0\0\0");
    assert_eq!(String::from_utf8(shown).unwrap(), censored);
}
