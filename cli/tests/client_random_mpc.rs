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

mod common;

use ai_passport::notary::{
    notarize, NotaryPolicy, NotarySignature, DEFAULT_MAX_STREAMS, DEFAULT_SESSION_TIMEOUT,
};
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
use ai_passport::{http_response::response_body, ApiProvider, Disclosure};
use anyhow::Result;
use common::{Exchange, RSA_SERVER};
use std::sync::Arc;
use std::time::Instant;
use tlsn::attestation::presentation::Presentation;
use tlsn::attestation::CryptoProvider;
use tlsn::config::tls_commit::mpc::MpcTlsConfig;
use tlsn::transcript::PartialTranscript;
use tlsn::verifier::ServerCertVerifier;
use tlsn::SessionConfig;
use tlsn_server_fixture_certs::SERVER_DOMAIN;
use tokio_util::compat::TokioAsyncReadCompatExt;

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
        root_store: RSA_SERVER.roots(),
        replay_cache: None,
        max_streams: DEFAULT_MAX_STREAMS,
        session_timeout: DEFAULT_SESSION_TIMEOUT,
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
        let exchange = Exchange {
            mpc: MpcTlsConfig::builder()
                .max_sent_data(4096)
                .max_recv_data(16384)
                .max_recv_data_online(16384)
                .build()?,
            server: RSA_SERVER,
            request: hyper::Request::get("/guard")
                .header("host", SERVER_DOMAIN)
                .header("connection", "close")
                .header("x-api-key", "secret")
                .body(String::new())?,
            reply: reply.iter().map(|part| part.to_string()).collect(),
            session: SessionConfig::default(),
        };
        let (session, body) = common::exchange(io, exchange, Some(start.clone()), Some(cr)).await?;
        assert_eq!(body, BODY.as_bytes());
        ai_passport::notarise::notarise_session(session, disclosure, &["x-api-key"]).await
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
        cert: ServerCertVerifier::new(&RSA_SERVER.roots()).unwrap(),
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
        let exchange = Exchange {
            mpc: MpcTlsConfig::builder()
                .max_sent_data(4096)
                .max_recv_data(16384)
                .max_recv_data_online(16384)
                .build()?,
            server: RSA_SERVER,
            request: hyper::Request::get("/guard")
                .header("host", SERVER_DOMAIN)
                .header("connection", "close")
                .body(String::new())?,
            reply: match reply {
                true => SIZED.iter().map(|part| part.to_string()).collect(),
                false => Vec::new(),
            },
            session: SessionConfig::default(),
        };
        let (mut session, body) = common::exchange(io, exchange, None, Some(cr)).await?;
        assert_eq!(body, BODY.as_bytes());
        session.expect_receipt = host_use.is_some();
        session.receipt_dir = receipt_dir.clone();
        ai_passport::notarise::notarise_session(session, Disclosure::Selective, &[]).await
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
        cert: ServerCertVerifier::new(&RSA_SERVER.roots()).unwrap(),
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
