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
//!   refuses the session ("client random mismatch").

use ai_passport::notary::{notarize, NotaryPolicy, NotarySignature};
use ai_passport::presentation_client_random;
use ai_passport::session_label::client_acks::{
    host_use_digest, receipt_file_name, ClientRandomReceipt, HostUse,
};
use ai_passport::session_label::drand::LOCAL_TEST_SECRET;
use ai_passport::session_label::hex0x;
use ai_passport::session_label::{
    request_session_start, unix_now, AccountState, Admission, BeaconSource, ChainView, LocalBeacon,
    SessionExtension, SessionLabel, SessionLog, SessionPolicy, SessionSigner, SessionStart,
    SlotState, VerifiedBeacon, EXTENSION_ID,
};
use ai_passport::setup::ProverSession;
use ai_passport::Disclosure;
use anyhow::Result;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use std::future::IntoFuture;
use std::sync::Arc;
use std::time::Instant;
use tlsn::attestation::presentation::Presentation;
use tlsn::attestation::CryptoProvider;
use tlsn::config::prover::ProverConfig;
use tlsn::config::tls::TlsClientConfig;
use tlsn::config::tls_commit::mpc::MpcTlsConfig;
use tlsn::connection::ServerName;
use tlsn::verifier::ServerCertVerifier;
use tlsn::webpki::{CertificateDer, RootCertStore};
use tlsn::Session;
use tlsn_server_fixture_certs::{CA_CERT_DER, SERVER_CERT_DER, SERVER_DOMAIN, SERVER_KEY_DER};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

const NOTARY_KEY: [u8; 32] = [0x4e; 32];
const HOST_KEY: [u8; 32] = [0x48; 32];
const BODY: &str = "{\"guard\":\"v1.2\"}";

fn roots() -> RootCertStore {
    RootCertStore {
        roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
    }
}

/// One TLS 1.2 HTTP exchange: read a request, answer BODY, close.
async fn tls_server(sock: tokio::io::DuplexStream) -> Result<()> {
    tls_server_with(sock, true).await
}

/// `reply == false`: read the request and close (close_notify) without
/// answering: the session fails after the handshake, before any reply.
async fn tls_server_with(sock: tokio::io::DuplexStream, reply: bool) -> Result<()> {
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
    if !reply {
        tls.shutdown().await?;
        return Ok(());
    }
    let resp = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{BODY}",
        BODY.len()
    );
    tls.write_all(resp.as_bytes()).await?;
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
        replay_cache: None,
    }
}

/// Run one labelled session. `tamper` replaces the client random the prover
/// uses. Returns (the start, the prover's result, the notary's result).
async fn run(
    tamper: Option<[u8; 32]>,
) -> (
    SessionStart,
    Result<(tlsn::attestation::Attestation, tlsn::attestation::Secrets)>,
    Result<()>,
) {
    let dir = std::env::temp_dir().join(format!(
        "guard-cr-mpc-{}-{}",
        std::process::id(),
        tamper.is_some()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (adm, host, _beacon) = admission(&dir);

    // Notary: what `notary` serves on one connection with --session-log.
    let (prover_io, notary_io) = tokio::io::duplex(1 << 23);
    let notary = tokio::spawn(async move {
        let mut io = notary_io.compat();
        let start = adm.serve(&mut io, "127.0.0.1:1").await?;
        notarize(io, &policy(), Some(&start), None).await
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
        let server = tokio::spawn(tls_server(server_sock));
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
                step_start: None,
                client_acks: None,
                expect_receipt: false,
                receipt_dir: None,
            },
            Disclosure::Selective,
            &[],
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
    let (start, prover, notary) = run(Some([0x42; 32])).await;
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
    let (start, prover, notary) = run(None).await;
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

/// Session label v1.4: a PLAIN notary (no admission, no GUARD extension)
/// with the client random replay cache; the prover sets the client random.
/// Returns the prover's and the notary's results.
async fn run_plain(
    cr: [u8; 32],
    cache: Option<Arc<ai_passport::replay::ReplayCache>>,
    host_use: Option<HostUse>,
    receipt_dir: Option<std::path::PathBuf>,
) -> (
    Result<(tlsn::attestation::Attestation, tlsn::attestation::Secrets)>,
    Result<()>,
) {
    run_plain_with(cr, cache, host_use, receipt_dir, true).await
}

/// [`run_plain`]; `reply == false`: the server closes after the request
/// without answering.
async fn run_plain_with(
    cr: [u8; 32],
    cache: Option<Arc<ai_passport::replay::ReplayCache>>,
    host_use: Option<HostUse>,
    receipt_dir: Option<std::path::PathBuf>,
    reply: bool,
) -> (
    Result<(tlsn::attestation::Attestation, tlsn::attestation::Secrets)>,
    Result<()>,
) {
    let (prover_io, notary_io) = tokio::io::duplex(1 << 23);
    let notary = tokio::spawn(async move {
        let mut p = policy();
        p.replay_cache = cache;
        // As the notary binary serves it: the optional GRD4 preamble first.
        let me = SessionSigner::new(&p.signing_key)?.address;
        let (io, hu) = ai_passport::replay::accept_host_use(
            notary_io.compat(),
            p.replay_cache.as_deref(),
            &me,
        )
        .await?;
        notarize(io, &p, None, hu).await
    });
    let prover = async {
        let mut io = prover_io.compat();
        if let Some(u) = &host_use {
            ai_passport::replay::send_host_use(&mut io, u).await?;
        }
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
        let server = tokio::spawn(tls_server_with(server_sock, reply));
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
                session_start: None,
                step_start: None,
                client_acks: None,
                expect_receipt: host_use.is_some(),
                receipt_dir: receipt_dir.clone(),
            },
            Disclosure::Selective,
            &[],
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
    (p, n)
}

/// A host's `HostUse` for a v1.4 client random preimage (the notary does not
/// need valid acks: it never sees them, only their digest).
fn host_use(slot: u64, signer: &SessionSigner, host: [u8; 20]) -> HostUse {
    let notary = SessionSigner::new(&NOTARY_KEY).unwrap().address;
    let mut u = HostUse {
        chain_id: 31337,
        account: [0xa1; 20],
        slot,
        host,
        drand_round: 101,
        drand_signature: [0x95; 48],
        ack_digest: [0x22; 32],
        notary,
        signature: String::new(),
    };
    let d = host_use_digest(31337, &u.client_random(), &notary);
    u.signature = hex0x(&signer.sign_digest(&d).unwrap());
    u
}

/// v1.4: the prover's (ack-bound) client random reaches the presentation
/// through a plain notary that needs the host's HostUse (GRD4 preamble) and
/// receipts the client random once its replay cache accepted it; the same
/// client random a second time is refused (the preamble already, and inside
/// MPC-TLS before the ClientHello reaches the server); a front-runner without
/// the host key and a session without the preamble are refused; without the
/// cache the plain notary attests it again (the residual the spec names), no
/// receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_notary_replay_cache_refuses_a_repeated_client_random() {
    let dir = std::env::temp_dir().join(format!("guard-v4-replay-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cache = Arc::new(ai_passport::replay::ReplayCache::open(&dir.join("cr.txt")).unwrap());
    let host = SessionSigner::new(&HOST_KEY).unwrap();
    let u = host_use(7, &host, host.address);
    let cr = u.client_random();
    let (p, n) = run_plain(cr, Some(cache.clone()), Some(u.clone()), Some(dir.clone())).await;
    let (attestation, secrets) = p.unwrap();
    n.unwrap();
    assert_eq!(
        attestation.body.extensions().count(),
        0,
        "a plain notary adds no extension"
    );
    let provider = CryptoProvider::default();
    let mut pb = attestation.presentation_builder(&provider);
    pb.identity_proof(secrets.identity_proof());
    let presentation: Presentation = pb.build().unwrap();
    assert_eq!(presentation_client_random(&presentation).unwrap(), Some(cr));
    // The receipt: given to the prover (saved) and in the cache (feed).
    let saved: ClientRandomReceipt =
        serde_json::from_slice(&std::fs::read(dir.join(receipt_file_name(&u.label()))).unwrap())
            .unwrap();
    saved.verify().unwrap();
    assert_eq!(saved.client_random, cr);
    assert_eq!(saved.host, host.address);
    assert_eq!(
        saved.notary,
        SessionSigner::new(&NOTARY_KEY).unwrap().address
    );
    assert_eq!(cache.receipt(&cr), Some(saved));

    let (p, n) = run_plain(cr, Some(cache.clone()), Some(u.clone()), None).await;
    let n = format!("{:#}", n.unwrap_err());
    let pe = format!("{:#}", p.as_ref().err().unwrap());
    println!("second session: notary {n}; prover {pe}");
    assert!(n.contains(ai_passport::replay::REPLAYED), "{n}");
    assert!(pe.contains("notary refused the client random"), "{pe}");
    assert_eq!(cache.len(), 1);

    // A front-runner holding the preimage (released acks) but not the host
    // key: its own HostUse signature is refused, nothing recorded.
    let thief = SessionSigner::new(&[0x66; 32]).unwrap();
    let f = host_use(8, &thief, host.address);
    let (p, n) = run_plain(f.client_random(), Some(cache.clone()), Some(f), None).await;
    let n = format!("{:#}", n.unwrap_err());
    assert!(n.contains(ai_passport::replay::HOST_USE_REFUSED), "{n}");
    assert!(p.is_err());
    // No preamble at all: refused by a notary with a cache.
    let (p, n) = run_plain([0x33; 32], Some(cache.clone()), None, None).await;
    let n = format!("{:#}", n.unwrap_err());
    assert!(n.contains(ai_passport::replay::HOST_USE_REFUSED), "{n}");
    assert!(p.is_err());
    assert_eq!(cache.len(), 1);

    // Without the cache: upstream behaviour, notarised again (no receipt).
    let (p, n) = run_plain(cr, None, Some(u), None).await;
    p.unwrap();
    n.unwrap();
    std::fs::remove_dir_all(&dir).ok();
}

/// Round 3 #3: the receipt comes with the first server data, not with the
/// client random. A session whose server closes after the request without
/// answering (after the handshake, before any reply) leaves the client
/// random in the cache (no retry) but NO receipt: the notary refuses to reveal
/// the server write key at the close. With a reply, the receipt exists and
/// was signed no earlier than the handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipt_only_once_the_reply_is_decryptable() {
    let dir = std::env::temp_dir().join(format!("guard-v4-noreply-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cache = Arc::new(ai_passport::replay::ReplayCache::open(&dir.join("cr.txt")).unwrap());
    let host = SessionSigner::new(&HOST_KEY).unwrap();

    let u = host_use(9, &host, host.address);
    let cr = u.client_random();
    let (p, n) = run_plain_with(cr, Some(cache.clone()), Some(u), Some(dir.clone()), false).await;
    let ne = format!("{:#}", n.unwrap_err());
    println!(
        "no reply: notary {ne}; prover {:#}",
        p.as_ref().err().unwrap()
    );
    assert!(cache.contains(&cr), "the client random is burnt (no retry)");
    assert_eq!(cache.receipt(&cr), None, "no receipt before any reply");
    assert!(!dir
        .join(receipt_file_name(&host_use(9, &host, host.address).label()))
        .exists());

    let t0 = unix_now();
    let u = host_use(10, &host, host.address);
    let cr = u.client_random();
    let (p, n) = run_plain_with(cr, Some(cache.clone()), Some(u), Some(dir.clone()), true).await;
    p.unwrap();
    n.unwrap();
    let r = cache
        .receipt(&cr)
        .expect("receipt once the reply was decryptable");
    r.verify().unwrap();
    assert!(r.used_at >= t0, "signed after the session started");
    // A reloaded cache has both: the burnt one without, the used one with a receipt.
    drop(cache);
    let c = ai_passport::replay::ReplayCache::open(&dir.join("cr.txt")).unwrap();
    assert_eq!(c.len(), 2);
    assert!(c.receipt(&cr).is_some());
    std::fs::remove_dir_all(&dir).ok();
}
