//! Session label v1.5 and the proven fetch through real MPC-TLS, over TCP:
//! a TLS 1.2 server (tlsn's `test-server.io` certificate) answering a
//! CoinGecko-shaped JSON with a cookie, the notary as the `notary` binary
//! serves it (`serve_guard`, then `notarize_guard` with its log), and the
//! prover's `fetch::notarised_get`.
//!
//! - step 0 (GRD1): the attestation is v1.3's (one `guard.session.v2`, no
//!   `guard.step.v1`); its hash is in the notary's log;
//! - step 1 (GRD5, `prevAttestation` = step 0's hash): `guard.step.v1`
//!   `{1, h0, admittedAt}`, client random `sha256(.. cr0 || 1 || h0)`;
//! - the presentation discloses the exact request, the response head and the
//!   extractor's part of the body (step 1, full disclosure: the whole body);
//! - the private presentation opens the whole response in every step;
//! - re-admitting step 1 is refused.

use ai_passport::disclosure::partition;
use ai_passport::fetch::{notarised_get, parse_https_url, request_bytes, Extractor, FetchOutcome};
use ai_passport::notary::{
    notarize_guard, NotaryPolicy, NotarySignature, DEFAULT_MAX_STREAMS, DEFAULT_SESSION_TIMEOUT,
};
use ai_passport::session_label::drand::LOCAL_TEST_SECRET;
use ai_passport::session_label::{
    derive_step_client_random, unix_now, AccountState, Admission, BeaconSource, ChainView,
    LocalBeacon, SessionLabel, SessionLog, SessionPolicy, SessionSigner, SessionStart, SlotState,
    VerifiedBeacon,
};
use ai_passport::{inspect_presentation, GuardSession, GuardStep, NotaryConfig, NotaryMode};
use anyhow::Result;
use serde_json::Value;
use std::ops::Range;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use tlsn::webpki::{CertificateDer, RootCertStore};
use tlsn_server_fixture_certs::{CA_CERT_DER, SERVER_CERT_DER, SERVER_DOMAIN, SERVER_KEY_DER};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::compat::TokioAsyncReadCompatExt;

const NOTARY_KEY: [u8; 32] = [0x4e; 32];
const HOST_KEY: [u8; 32] = [0x48; 32];
const BODY: &str = r#"{"ethereum": {"usd": 2500.12}}"#;

fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = c.iter().fold(0u32, |a, &b| a << 8 | b as u32) << (8 * (3 - c.len()));
        for i in 0..4 {
            s.push(if i <= c.len() {
                T[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    s
}

/// Received ranges of the hash commitments in a presentation file, sorted.
fn recv_commitments(path: &Path) -> Vec<Range<usize>> {
    fn walk(v: &Value, out: &mut Vec<Range<usize>>) {
        if v["direction"] == "Received" && v.get("hash").is_some() {
            let ranges: Vec<Range<usize>> = serde_json::from_value(v["idx"].clone()).unwrap();
            out.extend(ranges);
            return;
        }
        match v {
            Value::Object(o) => o.values().for_each(|x| walk(x, out)),
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let v: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut out = Vec::new();
    walk(&v, &mut out);
    out.sort_by_key(|r| r.start);
    out
}

/// The public presentation reveals only `extracted.recv_ranges`; the private
/// one opens the whole response, which the commitments partition.
fn check_full(o: &FetchOutcome) {
    let public = inspect_presentation(&o.presentation).unwrap();
    assert_eq!(public.recv_disclosed, o.extracted.recv_ranges);
    for file in [&o.presentation, &o.full_presentation] {
        assert_eq!(
            recv_commitments(file),
            partition(&o.extracted.recv_ranges, o.response_len)
        );
    }

    let full = inspect_presentation(&o.full_presentation).unwrap();
    assert_eq!(full.attestation_hash, o.attestation_hash);
    assert_eq!(full.sent, o.request);
    assert_eq!(full.recv_disclosed.len(), 1);
    assert_eq!(full.recv_disclosed[0], 0..o.response_len);
    let recv = String::from_utf8(full.recv).unwrap();
    assert!(recv.contains("SECRET") && recv.ends_with(BODY));
    let mode = std::fs::metadata(&o.full_presentation).unwrap().mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// The CoinGecko-shaped answer: BODY with a cookie and a content-length.
fn ok_response() -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nset-cookie: session=SECRET\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{BODY}",
        BODY.len()
    )
    .into_bytes()
}

/// The HTTPS stand-in: answers the connections' GETs with `answers` in
/// order, then with [`ok_response`].
async fn https_server(
    listener: tokio::net::TcpListener,
    expect: Vec<u8>,
    answers: Vec<Vec<u8>>,
) -> Result<()> {
    let mut answers = answers.into_iter();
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
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    loop {
        let (tcp, _) = listener.accept().await?;
        let mut tls = acceptor.accept(tcp).await?;
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tls.read(&mut buf).await?;
            anyhow::ensure!(n > 0, "client closed early");
            req.extend_from_slice(&buf[..n]);
        }
        assert_eq!(req, expect, "the request must be exactly the fixed one");
        let resp = answers.next().unwrap_or_else(ok_response);
        tls.write_all(&resp).await?;
        tls.shutdown().await?;
    }
}

/// A door in front of the notary: closes the first `drop_first` connections
/// at once (a full notary), then forwards. Returns its port.
async fn flaky_door(notary_port: u16, drop_first: usize) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut n = 0;
        loop {
            let (mut c, _) = l.accept().await.unwrap();
            n += 1;
            if n <= drop_first {
                drop(c);
                continue;
            }
            tokio::spawn(async move {
                let mut up = tokio::net::TcpStream::connect(("127.0.0.1", notary_port))
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
            });
        }
    });
    port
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

/// A notary (as `notary --session-log` serves), an HTTPS stand-in and a label.
struct Harness {
    dir: std::path::PathBuf,
    log: Arc<SessionLog>,
    label: SessionLabel,
    host: Arc<SessionSigner>,
    notary_port: u16,
    server_port: u16,
    url: ai_passport::fetch::FetchUrl,
}

impl Harness {
    async fn new(name: &str, answers: Vec<Vec<u8>>) -> Self {
        let dir =
            std::env::temp_dir().join(format!("guard-steps-mpc-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The prover's and the presentation check's root store: the fixture CA
        // (process-wide, so outside the per-test directory).
        let ca =
            std::env::temp_dir().join(format!("guard-steps-mpc-ca-{}.pem", std::process::id()));
        std::fs::write(
            &ca,
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                b64(CA_CERT_DER)
            ),
        )
        .unwrap();
        std::env::set_var(ai_passport::notary::EXTRA_ROOT_CA_ENV, &ca);

        let notary_key = Arc::new(SessionSigner::new(&NOTARY_KEY).unwrap());
        let host = Arc::new(SessionSigner::new(&HOST_KEY).unwrap());
        let log =
            Arc::new(SessionLog::open(&dir.join("sessions.jsonl"), notary_key.address).unwrap());
        let adm = Arc::new(Admission::new(
            log.clone(),
            notary_key.clone(),
            Arc::new(StaticChain(AccountState {
                session_notary: notary_key.address,
                session_host: host.address,
                next_slot: 7,
                ..Default::default()
            })),
            31337,
            Arc::new(Beacon(
                LocalBeacon::new(&LOCAL_TEST_SECRET, unix_now() - 30, 3).unwrap(),
            )),
        ));
        let policy = NotaryPolicy {
            max_sent_data: 4096,
            max_recv_data: 16384,
            signing_key: NOTARY_KEY,
            signatures: vec![NotarySignature::Secp256k1Eth],
            root_store: RootCertStore {
                roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
            },
            replay_cache: None,
            max_streams: DEFAULT_MAX_STREAMS,
            session_timeout: DEFAULT_SESSION_TIMEOUT,
        };

        // The notary, as `notary --session-log` serves each connection.
        let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let notary_port = nl.local_addr().unwrap().port();
        let a2 = adm.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, peer) = nl.accept().await.unwrap();
                let (adm, policy) = (a2.clone(), policy.clone());
                tokio::spawn(async move {
                    let mut io = tcp.compat();
                    let Ok(admitted) = adm.serve_guard(&mut io, &peer.to_string()).await else {
                        return;
                    };
                    if let Err(e) =
                        notarize_guard(io, &policy, &admitted, Some(adm.log.clone())).await
                    {
                        eprintln!("notarize: {e:#}");
                    }
                });
            }
        });

        let url = parse_https_url(&format!(
            "https://{SERVER_DOMAIN}/api/v3/simple/price?ids=ethereum&vs_currencies=usd"
        ))
        .unwrap();
        let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = sl.local_addr().unwrap().port();
        tokio::spawn(https_server(sl, request_bytes(&url), answers));

        let label: SessionLabel = "31337:0x00000000000000000000000000000000000a11ce:7"
            .parse()
            .unwrap();
        Harness {
            dir,
            log,
            label,
            host,
            notary_port,
            server_port,
            url,
        }
    }

    fn nc(&self, step: Option<GuardStep>) -> NotaryConfig {
        NotaryConfig::builder()
            .domain("127.0.0.1".to_string())
            .port(self.notary_port)
            .mode(NotaryMode::RemoteNonTLS)
            .max_total_sent(4096)
            .max_total_recv(4096)
            .signature(NotarySignature::Secp256k1Eth)
            .guard_session(Some(GuardSession {
                label: self.label,
                host_key: self.host.clone(),
                start_dir: Some(self.dir.clone()),
                allow_plaintext: true,
                drand_chain: None,
                allow_test_beacon: false,
                budget: Default::default(),
                client_acks: None,
                step,
            }))
            .build()
            .unwrap()
    }

    fn connect(&self) -> Option<(&'static str, u16)> {
        Some(("127.0.0.1", self.server_port))
    }

    fn start(&self) -> SessionStart {
        serde_json::from_slice(
            &std::fs::read(self.dir.join(self.label.session_start_file())).unwrap(),
        )
        .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fetch_steps_chain_through_mpc_tls() {
    let h = Harness::new("chain", vec![]).await;
    let (dir, log, label, url) = (h.dir.clone(), h.log.clone(), h.label, h.url.clone());
    let nc = |step| h.nc(step);
    let ex = Extractor::Json("/ethereum/usd".into());
    let connect = h.connect();

    // Step 0.
    let t = std::time::Instant::now();
    let o0 = notarised_get(
        &nc(None),
        &url,
        &ex,
        256,
        false,
        &dir.join("step-0.json"),
        &dir.join("step-0.full.json"),
        connect,
    )
    .await
    .unwrap();
    println!("step 0: {} ms", t.elapsed().as_millis());
    check_full(&o0);
    assert!(o0.extracted.ok);
    assert_eq!(o0.extracted.text, "2500.12");
    let s0 = inspect_presentation(&o0.presentation).unwrap();
    assert_eq!(s0.guard_sessions.len(), 1);
    assert!(s0.guard_steps.is_empty(), "step 0 is exactly v1.3's");
    assert_eq!(s0.attestation_hash, o0.attestation_hash);
    assert_eq!(log.attestation(&label, 0), Some(o0.attestation_hash));
    let recv = String::from_utf8_lossy(&s0.recv).to_string();
    assert!(recv.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(recv.ends_with(BODY));
    // The whole head is disclosed (a hidden header could be a framing header).
    assert!(recv.contains(
        "set-cookie: session=SECRET\r\ncontent-type: application/json\r\ncontent-length: "
    ));
    assert_eq!(s0.sent, request_bytes(&url));
    let start: SessionStart =
        serde_json::from_slice(&std::fs::read(dir.join(label.session_start_file())).unwrap())
            .unwrap();

    // Step 1, chained to step 0's attestation.
    let step1 = GuardStep {
        step: 1,
        prev_attestation: o0.attestation_hash,
        start: start.clone(),
    };
    // `2500.12`, a part of the body.
    let part = Extractor::Text { from: 21, to: 28 };
    let t = std::time::Instant::now();
    let o1 = notarised_get(
        &nc(Some(step1.clone())),
        &url,
        &part,
        256,
        true,
        &dir.join("step-1.json"),
        &dir.join("step-1.full.json"),
        connect,
    )
    .await
    .unwrap();
    println!("step 1: {} ms", t.elapsed().as_millis());
    assert_eq!(o1.extracted.text, "2500.12");
    check_full(&o1);
    let s1 = inspect_presentation(&o1.presentation).unwrap();
    assert_eq!(s1.recv_disclosed.len(), 1);
    assert_eq!(s1.recv_disclosed[0], 0..o1.response_len);
    assert_eq!(s1.guard_steps.len(), 1);
    assert_eq!(s1.guard_steps[0].step, 1);
    assert_eq!(s1.guard_steps[0].prev_attestation, o0.attestation_hash);
    assert_eq!(
        s1.client_random,
        Some(derive_step_client_random(
            &start.checked_entropy().unwrap().client_random,
            1,
            &o0.attestation_hash
        ))
    );
    assert_eq!(s1.guard_sessions[0].started, start.started);
    assert_eq!(log.attestation(&label, 1), Some(o1.attestation_hash));

    // Step 2, the same part without full disclosure: the rest of the body stays hidden.
    // Its first two connections are closed before the notary answers (audit B5): nothing
    // is consumed, and the prover retries.
    let mut nc2 = nc(Some(GuardStep {
        step: 2,
        prev_attestation: o1.attestation_hash,
        start: start.clone(),
    }));
    // A door closed for every attempt: the step fails, unconsumed.
    nc2.port = flaky_door(
        h.notary_port,
        ai_passport::setup::STEP_ADMIT_ATTEMPTS as usize,
    )
    .await;
    let e = notarised_get(
        &nc2,
        &url,
        &part,
        256,
        false,
        &dir.join("step-2x.json"),
        &dir.join("step-2x.full.json"),
        connect,
    )
    .await
    .unwrap_err();
    assert!(format!("{e:#}").contains("GRD5"), "{e:#}");
    assert!(log.steps(&label).len() == 1, "step 2 not admitted");
    nc2.port = flaky_door(h.notary_port, 2).await;
    let t = std::time::Instant::now();
    let o2 = notarised_get(
        &nc2,
        &url,
        &part,
        256,
        false,
        &dir.join("step-2.json"),
        &dir.join("step-2.full.json"),
        connect,
    )
    .await
    .unwrap();
    assert_eq!(o2.extracted.text, "2500.12");
    assert!(
        t.elapsed() >= std::time::Duration::from_secs(3),
        "two retries: 1 s + 2 s"
    );
    check_full(&o2);
    let body_at = o2.response_len - BODY.len();
    assert_eq!(
        o2.extracted.recv_ranges,
        [0..body_at, body_at + 21..body_at + 28]
    );

    // Step 1 again: refused before any MPC, and not retried (a refusal is final).
    let t = std::time::Instant::now();
    let e = notarised_get(
        &nc(Some(step1)),
        &url,
        &ex,
        256,
        false,
        &dir.join("step-1b.json"),
        &dir.join("step-1b.full.json"),
        connect,
    )
    .await
    .unwrap_err();
    assert!(format!("{e:#}").contains("step already admitted"), "{e:#}");
    assert!(t.elapsed() < std::time::Duration::from_secs(1));
    std::fs::remove_dir_all(&dir).ok();
}

/// Audit B7: ordinary answers that the strict HTTP parser (or spansy)
/// refuses are notarised like any other and become error (or ok) steps
/// through `extract`; with full disclosure only an answer that is not
/// complete (`check_complete`) is refused, after the TLS session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_responses_are_steps_not_aborts() {
    let l = |b: &str| format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{b}", b.len());
    // (name, answer, full, expected: Some((ok, text)) or None = refused)
    type Case = (&'static str, String, bool, Option<(bool, &'static str)>);
    let cases: Vec<Case> = vec![
        (
            "gzip",
            "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: 2\r\n\r\nxx".into(),
            false,
            Some((false, "unsupported response: content-encoding")),
        ),
        (
            "http/1.0",
            "HTTP/1.0 200 OK\r\ncontent-length: 9\r\n\r\n{\"p\":\"1\"}".into(),
            false,
            Some((true, "\"1\"")),
        ),
        (
            "repeated content-length",
            "HTTP/1.1 200 OK\r\ncontent-length: 9\r\ncontent-length: 9\r\n\r\n{\"p\":\"1\"}".into(),
            false,
            Some((true, "\"1\"")),
        ),
        (
            "chunk trailer",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n9\r\n{\"p\":\"1\"}\r\n0\r\nx: y\r\n\r\n".into(),
            false,
            Some((true, "\"1\"")),
        ),
        (
            "invalid JSON",
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 4\r\n\r\noops".into(),
            false,
            Some((false, "invalid JSON")),
        ),
        (
            "no length",
            "HTTP/1.1 200 OK\r\n\r\n{\"p\":\"1\"}".into(),
            false,
            Some((true, "\"1\"")),
        ),
        (
            "gzip, full disclosure",
            "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: 2\r\n\r\nxx".into(),
            true,
            Some((false, "unsupported response: content-encoding")),
        ),
        (
            "chunk trailer, full disclosure",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n9\r\n{\"p\":\"1\"}\r\n0\r\nx: y\r\n\r\n".into(),
            true,
            Some((true, "\"1\"")),
        ),
        ("plain", l(r#"{"p":"1"}"#), false, Some((true, "\"1\""))),
        // Last: a refused step leaves its admission unused.
        (
            "no length, full disclosure",
            "HTTP/1.1 200 OK\r\n\r\n{\"p\":\"1\"}".into(),
            true,
            None,
        ),
    ];
    let h = Harness::new(
        "shapes",
        cases.iter().map(|c| c.1.clone().into_bytes()).collect(),
    )
    .await;
    let ex = Extractor::Json("/p".into());
    let mut prev: Option<[u8; 32]> = None;
    for (n, (name, answer, full, expected)) in cases.iter().enumerate() {
        let step = prev.map(|p| GuardStep {
            step: n as u32,
            prev_attestation: p,
            start: h.start(),
        });
        let r = notarised_get(
            &h.nc(step),
            &h.url,
            &ex,
            256,
            *full,
            &h.dir.join(format!("step-{n}.json")),
            &h.dir.join(format!("step-{n}.full.json")),
            h.connect(),
        )
        .await;
        match expected {
            Some((ok, text)) => {
                let o = r.unwrap_or_else(|e| panic!("{name}: {e:#}"));
                assert_eq!(
                    (o.extracted.ok, o.extracted.text.as_str()),
                    (*ok, *text),
                    "{name}"
                );
                assert_eq!(o.response_len, answer.len(), "{name}");
                // The whole answer is notarised and opened by the private presentation.
                let full_p = inspect_presentation(&o.full_presentation).unwrap();
                assert_eq!(full_p.recv, answer.as_bytes(), "{name}");
                assert_eq!(
                    recv_commitments(&o.full_presentation),
                    partition(&o.extracted.recv_ranges, o.response_len),
                    "{name}"
                );
                let public = inspect_presentation(&o.presentation).unwrap();
                assert_eq!(public.recv_disclosed, o.extracted.recv_ranges, "{name}");
                assert_eq!(
                    h.log.attestation(&h.label, n as u32),
                    Some(o.attestation_hash)
                );
                prev = Some(o.attestation_hash);
            }
            None => {
                let e = r.unwrap_err();
                assert!(
                    format!("{e:#}").contains("cut short or does not show its length"),
                    "{name}: {e:#}"
                );
            }
        }
    }
    std::fs::remove_dir_all(&h.dir).ok();
}
