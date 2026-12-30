use super::commit::hold::AfterHold;
use super::commit::session::{CommitSession, Committed, Landed, Stages, Try};
use super::commit::Handshake;
pub use super::connection::PeerConnection;
use super::handshake::{Gate, Tap};
use super::notary::{
    notarize, NotaryPolicy, NotarySignature, DEFAULT_MAX_STREAMS, DEFAULT_SESSION_TIMEOUT,
    DEFAULT_SETUP_TIMEOUT,
};
use super::roots::{extra_root_certs, root_store};
use super::BoxedNotaryIo;
use crate::config::notary::{NotaryConfig, NotaryMode};
use anyhow::{Context, Result};
use dialoguer::console::style;
use futures::AsyncWriteExt;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use k256::{pkcs8::DecodePrivateKey, SecretKey};
use serde_json::json;
use std::future::IntoFuture;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tlsn::config::prover::ProverConfig;
use tlsn::config::tls::TlsClientConfig;
use tlsn::config::tls_commit::mpc::MpcTlsConfig;
use tlsn::connection::ServerName;
use tlsn::prover::{state, Prover};
use tlsn::{Mpc, Session, SessionHandle};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, info, warn};

type ProverTask = JoinHandle<tlsn::Result<Prover<state::Committed>>>;

/// Everything needed to finish notarization once the HTTP exchange is over.
pub struct ProverSession {
    pub prover_task: ProverTask,
    pub handle: SessionHandle,
    pub connection: PeerConnection<BoxedNotaryIo>,
    pub server_name: String,
    pub signature: NotarySignature,
    /// Commit-first sessions: the committed connection, and the value that
    /// the request must carry.
    pub committed: Option<Committed>,
}

pub async fn setup(
    nc: &NotaryConfig,
    domain: &str,
    port: u16,
) -> Result<(ProverSession, SendRequest<String>)> {
    setup_from(nc, domain, port, None).await
}

/// As [`setup`], on the connection `early` if there is one.
pub async fn setup_from(
    nc: &NotaryConfig,
    domain: &str,
    port: u16,
    early: Option<CommittedConnection>,
) -> Result<(ProverSession, SendRequest<String>)> {
    let (session, tls_connection) = match (&nc.commit, early) {
        (Some(c), early @ Some(_)) => setup_committed(nc, c, domain, (domain, port), early)
            .await
            .with_context(|| format!("step {}", c.step))?,
        _ => setup_tls(nc, domain, port).await?,
    };
    let hold = nc.commit.as_ref().and_then(|c| c.hold.clone());
    let tls_connection = TokioIo::new(AfterHold::new(tls_connection, hold).compat());
    let (request_sender, connection) = hyper::client::conn::http1::handshake(tls_connection)
        .await
        .context("Error establishing HTTP connection")?;
    tokio::spawn(connection);
    Ok((session, request_sender))
}

/// As [`setup`], returning the raw TLS connection (plaintext application
/// data, notarised) instead of an HTTP client: the proven fetch writes its
/// exact request bytes and reads the response to EOF itself.
pub async fn setup_tls(
    nc: &NotaryConfig,
    domain: &str,
    port: u16,
) -> Result<(ProverSession, tlsn::prover::TlsConnection)> {
    setup_tls_via(nc, domain, (domain, port)).await
}

/// As [`setup_tls`], with the TCP connection to the server made to
/// `connect` (host, port) while TLS still names and checks `domain` (tests
/// and local stand-ins whose certificate names another host).
pub async fn setup_tls_via(
    nc: &NotaryConfig,
    domain: &str,
    connect: (&str, u16),
) -> Result<(ProverSession, tlsn::prover::TlsConnection)> {
    if let Some(c) = &nc.commit {
        return setup_committed(nc, c, domain, connect, None)
            .await
            .with_context(|| format!("committing step {}", c.step));
    }
    let mpc = setup_mpc(nc, connect_notary(nc).await?).await?;

    // Open a socket to the application server.
    let socket = connect_server(connect).await?;
    let (tls_connection, prover) = mpc
        .prover
        .connect(tls_config(domain)?, Box::new(socket) as BoxedNotaryIo)
        .context("Error connecting Prover to server")?;

    Ok((
        ProverSession {
            prover_task: tokio::spawn(prover.into_future()),
            handle: mpc.handle,
            connection: mpc.connection,
            server_name: domain.to_string(),
            signature: nc.signature,
            committed: None,
        },
        tls_connection,
    ))
}

/// A notary session whose MPC setup is done, before the server is contacted.
struct MpcSession {
    prover: Prover<state::CommitAccepted<Mpc>>,
    handle: SessionHandle,
    connection: PeerConnection<BoxedNotaryIo>,
}

async fn setup_mpc(nc: &NotaryConfig, notary_io: BoxedNotaryIo) -> Result<MpcSession> {
    let mpc_config = MpcTlsConfig::builder()
        .max_sent_data(nc.max_total_sent)
        .max_recv_data(nc.max_total_recv)
        .max_recv_data_online(nc.max_decrypted_online)
        .defer_decryption_from_start(nc.defer_decryption)
        .network(nc.network_optimization)
        .build()
        .context("Error building MPC-TLS configuration")?;
    let (driver, mut handle) = Session::new(notary_io).split();
    let mut connection = PeerConnection::new("notary", tokio::spawn(driver));
    let new_prover = handle.new_prover(ProverConfig::builder().build()?)?;
    let prover = connection
        .run(async { Ok(new_prover.commit(mpc_config).await?) })
        .await
        .map_err(|e| notary_setup_error(nc, e))?;
    debug!("Prover setup complete!");
    Ok(MpcSession {
        prover,
        handle,
        connection,
    })
}

/// What a connection takes before it can be committed to.
#[derive(Clone, Copy, Debug)]
pub struct SetupTime {
    /// The set-up with the notary, which grows with the sizes in `nc`.
    pub mpc: Duration,
    /// Connecting to the server and the TLS handshake, together with the notary.
    pub handshake: Duration,
}

/// The most that [`measure_setup`] takes, longer than a notary lets a set-up take.
const MEASURE_TIMEOUT: Duration = Duration::from_secs(300);

/// Opens one connection of the size in `nc` to a server, as a committed step
/// does, sends nothing on it, drops it, and returns how long that took.
pub async fn measure_setup(nc: &NotaryConfig, domain: &str, port: u16) -> Result<SetupTime> {
    tokio::time::timeout(MEASURE_TIMEOUT, open_and_drop(nc, domain, port))
        .await
        .with_context(|| format!("no connection within {} s", MEASURE_TIMEOUT.as_secs()))?
}

async fn open_and_drop(nc: &NotaryConfig, domain: &str, port: u16) -> Result<SetupTime> {
    let started = Instant::now();
    let io = connect_notary(nc).await?;
    let mut mpc = setup_mpc(nc, io).await?;
    let set_up = started.elapsed();
    let connected = Instant::now();
    let (_tls, _prover, _gate, _) = mpc
        .connection
        .run(open_server(mpc.prover, domain, (domain, port)))
        .await?;
    Ok(SetupTime {
        mpc: set_up,
        handshake: connected.elapsed(),
    })
}

async fn connect_server(address: (&str, u16)) -> Result<Compat<TcpStream>> {
    let socket = TcpStream::connect(address)
        .await
        .context("Error connecting to server")?;
    socket.set_nodelay(true)?;
    Ok(socket.compat())
}

fn tls_config(domain: &str) -> Result<TlsClientConfig> {
    Ok(TlsClientConfig::builder()
        .server_name(ServerName::Dns(
            domain.try_into().context("invalid server DNS name")?,
        ))
        .root_store(root_store()?)
        .build()?)
}

/// A connection after its TLS handshake, with nothing sent on it. Dropping the
/// prover's task aborts it, and so closes the connection.
type Opened = (
    tlsn::prover::TlsConnection,
    AbortOnDropHandle<tlsn::Result<Prover<state::Committed>>>,
    Gate,
    Handshake,
);

async fn open_server(
    prover: Prover<state::CommitAccepted<Mpc>>,
    domain: &str,
    connect: (&str, u16),
) -> Result<Opened> {
    let (tap, handshake, gate) = Tap::new(connect_server(connect).await?);
    let (tls, prover) = prover
        .connect(tls_config(domain)?, Box::new(tap) as BoxedNotaryIo)
        .context("Error connecting Prover to server")?;
    let mut prover = AbortOnDropHandle::new(tokio::spawn(prover.into_future()));
    let Ok(handshake) = handshake.await else {
        // The handshake failed, and the prover knows why.
        (&mut prover).await??;
        anyhow::bail!("the connection to the server ended in the TLS handshake");
    };
    Ok((tls, prover, gate, handshake?))
}

/// A connection whose commitment is on the chain. Only the hold request was
/// sent on it: its random value is still to come, or to be read.
pub struct CommittedConnection {
    session: CommitSession,
    /// The most bytes it can send and receive.
    room: (usize, usize),
    prover: AbortOnDropHandle<tlsn::Result<Prover<state::Committed>>>,
    handle: SessionHandle,
    connection: PeerConnection<BoxedNotaryIo>,
    tls: tlsn::prover::TlsConnection,
    gate: Gate,
    stages: Stages,
    landed: Landed,
    /// The last one is the commitment.
    tries: Tries,
}

impl CommittedConnection {
    /// Whether it can carry the request that `nc` and `c` are for.
    fn check(&self, nc: &NotaryConfig, c: &CommitSession) -> Result<()> {
        let of = |c: &CommitSession| (c.question, c.step, c.hold.clone());
        anyhow::ensure!(
            of(&self.session) == of(c),
            "the early connection is for another request"
        );
        let (sent, received) = self.room;
        anyhow::ensure!(
            sent >= nc.max_total_sent && received >= nc.max_total_recv,
            "the early connection has room for {sent} bytes sent and {received} received, but {} and {} are needed",
            nc.max_total_sent,
            nc.max_total_recv
        );
        Ok(())
    }
}

/// Opens a connection and commits to it on L1 (see [`super::commit::session`]),
/// before the request is known. Whoever knows it goes on with [`setup_from`].
///
/// It has one try. If the block of the step before is replaced, both steps can
/// share a slot, and so a nonce. Then one of them misses it, but only once.
pub async fn connect_early(
    nc: &NotaryConfig,
    domain: &str,
    port: u16,
) -> Result<CommittedConnection> {
    let c = nc.commit.as_ref().context("not a committed session")?;
    // Servers close a connection that says nothing for longer than a page takes.
    anyhow::ensure!(c.hold.is_some(), "no hold request keeps it open");
    let mut tries = Tries::earlier(c).await?;
    try_connection(nc, c, domain, (domain, port), &mut tries)
        .await?
        .context("it missed its slot")
}

/// The tries of a step, and how many missed their slot.
#[derive(Clone)]
struct Tries {
    sent: Vec<Try>,
    misses: u32,
}

impl Tries {
    async fn earlier(c: &CommitSession) -> Result<Self> {
        let sent = c.earlier_tries().await?;
        let misses = sent.len() as u32;
        Ok(Self { sent, misses })
    }

    fn missed(&mut self, c: &CommitSession, why: &str) {
        self.misses += 1;
        warn!(
            "step {}: {why} (miss {}); no request was sent on this connection",
            c.step, self.misses
        );
    }
}

/// Opens a connection and commits to it. `None` if it missed its slot.
async fn try_connection(
    nc: &NotaryConfig,
    c: &CommitSession,
    domain: &str,
    connect: (&str, u16),
    tries: &mut Tries,
) -> Result<Option<CommittedConnection>> {
    let started = Instant::now();
    let mut mpc = setup_mpc(nc, connect_notary(nc).await?).await?;
    let mpc_setup = started.elapsed();
    let target = mpc.connection.run(c.next_target(&tries.sent)).await?;

    let connected = Instant::now();
    let open = open_server(mpc.prover, domain, connect);
    let opened = tokio::time::timeout(target.left(), mpc.connection.run(open)).await;
    let Ok(opened) = opened else {
        tries.missed(c, &format!("no TLS handshake before slot {}", target.time));
        return Ok(None);
    };
    let (mut tls, prover, gate, handshake) = opened?;
    let handshake_done = Instant::now();
    let handshake_ms = (handshake_done - connected).as_millis() as u64;
    c.event(
        "connect",
        json!({"server": domain, "setupMs": mpc_setup.as_millis() as u64, "handshakeMs": handshake_ms}),
    );
    if let Some(hold) = &c.hold {
        gate.open();
        tls.write_all(hold).await.context("the hold request")?;
    }
    let commit = c.commit(&target, handshake, &mut tries.sent);
    let Some(landed) = mpc.connection.run(commit).await? else {
        let why = format!("the block of slot {} lacks the commitment", target.time);
        tries.missed(c, &why);
        return Ok(None);
    };
    Ok(Some(CommittedConnection {
        session: c.clone(),
        room: (nc.max_total_sent, nc.max_total_recv),
        prover,
        handle: mpc.handle,
        connection: mpc.connection,
        tls,
        gate,
        stages: Stages {
            mpc_setup,
            connected,
            handshake_done,
            committed: Instant::now(),
        },
        landed,
        tries: tries.clone(),
    }))
}

/// A committed connection that may carry the request: `early`, or a new one.
/// At most the hold request was sent on it.
async fn setup_committed(
    nc: &NotaryConfig,
    c: &CommitSession,
    domain: &str,
    connect: (&str, u16),
    mut early: Option<CommittedConnection>,
) -> Result<(ProverSession, tlsn::prover::TlsConnection)> {
    anyhow::ensure!(
        c.hold.is_some(),
        "no hold request keeps the connection open until the random value is out"
    );
    let mut tries = match &early {
        Some(open) => open.tries.clone(),
        None => Tries::earlier(c).await?,
    };
    loop {
        let mut open = match early.take() {
            Some(open) => {
                open.check(nc, c)?;
                open
            }
            None => match try_connection(nc, c, domain, connect, &mut tries).await? {
                Some(open) => open,
                None => continue,
            },
        };
        let this = tries.sent.last().expect("the try that landed");
        let revealed = open
            .connection
            .run(c.reveal(this, open.landed, tries.misses, &open.stages))
            .await
            .context("the step is committed on chain and cannot be tried again")?;
        let Some(committed) = revealed else {
            tries.missed(
                c,
                "the block of the commitment was replaced by one without it",
            );
            continue;
        };
        open.gate.open();
        c.event("request", json!({}));
        let session = ProverSession {
            prover_task: open.prover.detach(),
            handle: open.handle,
            connection: open.connection,
            server_name: domain.to_string(),
            signature: nc.signature,
            committed: Some(committed),
        };
        return Ok((session, open.tls));
    }
}

async fn connect_notary(nc: &NotaryConfig) -> Result<BoxedNotaryIo> {
    match nc.mode {
        NotaryMode::Ephemeral => setup_ephemeral_notary(nc),
        NotaryMode::RemoteNonTLS | NotaryMode::RemoteTLS => {
            let tcp = TcpStream::connect((nc.domain.as_str(), nc.port))
                .await
                .with_context(|| format!("connecting to notary {}:{}", nc.domain, nc.port))?;
            tcp.set_nodelay(true)?;
            if matches!(nc.mode, NotaryMode::RemoteNonTLS) {
                return Ok(Box::new(tcp.compat()));
            }
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            // TLSN_EXTRA_ROOT_CA (local tests and demos: a throw-away CA).
            for der in extra_root_certs()? {
                roots
                    .add(rustls::pki_types::CertificateDer::from(der))
                    .context("adding an extra root CA for the notary connection")?;
            }
            let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs supports the default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
            let server_name = rustls::pki_types::ServerName::try_from(nc.domain.clone())
                .context("invalid notary DNS name")?;
            let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_config))
                .connect(server_name, tcp)
                .await
                .context("TLS handshake with notary")?;
            Ok(Box::new(tls.compat()))
        }
    }
}

/// Runs an in-process notary over a duplex pipe. For testing only: the
/// prover controls the signing key, so the attestation proves nothing to a
/// third party.
fn setup_ephemeral_notary(nc: &NotaryConfig) -> Result<BoxedNotaryIo> {
    let (prover_sock, notary_sock) = tokio::io::duplex(1 << 23);

    let signing_key_str = include_str!("../../fixtures/ephemeral_notary.key");
    let signing_key: [u8; 32] = SecretKey::from_pkcs8_pem(signing_key_str)
        .context("Failed to parse Notary key")?
        .to_bytes()
        .into();

    let policy = NotaryPolicy {
        max_sent_data: nc.max_total_sent,
        max_recv_data: nc.max_total_recv,
        signing_key,
        signatures: vec![NotarySignature::Secp256k1, NotarySignature::Secp256k1Eth],
        root_store: root_store()?,
        max_streams: DEFAULT_MAX_STREAMS,
        setup_timeout: DEFAULT_SETUP_TIMEOUT,
        session_timeout: DEFAULT_SESSION_TIMEOUT,
    };

    tokio::spawn(async move {
        if let Err(e) = notarize(notary_sock.compat(), &policy).await {
            tracing::error!("ephemeral notary failed: {e:#}");
        }
    });

    Ok(Box::new(prover_sock.compat()))
}

/// Helps the user understand why the notary setup failed and how to fix it.
fn notary_setup_error(nc: &NotaryConfig, err: anyhow::Error) -> anyhow::Error {
    info!(target: "plain",
        "{} {}",
        style("✖").red().bold(),
        style("Notary rejected the setup request").bold()
    );
    info!(target: "plain", "{}", style("   Current Configuration Requirements (bytes):").bold());
    info!(target: "plain", "{}",
        style(format!("   • Required channel sent max:   {} (bytes)", nc.max_total_sent)).dim());
    info!(target: "plain", "{}",
        style(format!("   • Required channel recv max:   {} (bytes)", nc.max_total_recv)).dim());
    info!(target: "plain", "{}", style("   How to fix:").bold());
    info!(target: "plain", "{}",
        style("   • Lower --notary-max-sent-bytes / --notary-max-recv-bytes, or raise the notary's limits.").dim());
    info!(target: "plain", "{}",
        style("   • In single mode, total sent grows ~ O(n²); in per-message mode, reduce rounds.").dim());
    err.context("notary rejected the MPC-TLS configuration")
}
