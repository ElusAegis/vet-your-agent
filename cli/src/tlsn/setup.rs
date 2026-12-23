use super::commit::hold::AfterHold;
use super::commit::run::SharedRun;
use super::commit::session::{CommitSession, Committed, Stages};
use super::commit::Handshake;
pub use super::connection::PeerConnection;
use super::handshake::{Gate, Tap};
use super::notary::{
    notarize, NotaryPolicy, NotarySignature, DEFAULT_MAX_STREAMS, DEFAULT_SESSION_TIMEOUT,
};
use super::roots::{extra_root_certs, root_store};
use super::session_label::client_acks::ClientAckBundle;
use super::session_label::drand::QUICKNET_PERIOD;
use super::session_label::step::{request_step_start, step_retryable, StepRetryable};
use super::session_label::{
    hex0x, request_session_start, save_session_start, unix_now, SessionStart, StepRequest,
    StepStart, REQUEST_VALIDITY,
};
use super::BoxedNotaryIo;
use crate::config::notary::{GuardSession, GuardStep, NotaryConfig, NotaryMode};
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
use tlsn::prover::{state, Prover, TlsConnection};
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
    /// The notary's signed SessionStart, when a GUARD label was admitted
    /// (for a v1.5 step: the slot's step-0 start).
    pub session_start: Option<SessionStart>,
    /// Session label v1.5: the notary's admission of this step (`s >= 1`).
    pub step_start: Option<StepStart>,
    /// Session label v1.4: the host's ack bundle (its client random is the
    /// ClientHello random), when the label used client-bound acks.
    pub client_acks: Option<ClientAckBundle>,
    /// v1.4: the notary sends its receipt trailer before the attestation
    /// (the session started with a host-use preamble).
    pub expect_receipt: bool,
    /// Where the notary's receipt is saved (the slot directory).
    pub receipt_dir: Option<std::path::PathBuf>,
    /// Commit-first sessions: the committed connection, and the value that
    /// the request must carry.
    pub committed: Option<Committed>,
}

pub async fn setup(
    nc: &NotaryConfig,
    domain: &str,
    port: u16,
) -> Result<(ProverSession, SendRequest<String>)> {
    let (session, tls_connection) = setup_tls(nc, domain, port).await?;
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
) -> Result<(ProverSession, TlsConnection)> {
    setup_tls_via(nc, domain, (domain, port)).await
}

/// As [`setup_tls`], with the TCP connection to the server made to
/// `connect` (host, port) while TLS still names and checks `domain` (tests
/// and local stand-ins whose certificate names another host).
pub async fn setup_tls_via(
    nc: &NotaryConfig,
    domain: &str,
    connect: (&str, u16),
) -> Result<(ProverSession, TlsConnection)> {
    if let Some(c) = &nc.commit {
        anyhow::ensure!(
            nc.guard_session.is_none(),
            "a session is either labelled by the notary or committed to by the host, not both"
        );
        return match &c.run {
            Some(run) => setup_announced(nc, c, run, domain, connect)
                .await
                .with_context(|| format!("the page connection of step {}", c.step)),
            None => setup_committed(nc, c, domain, connect)
                .await
                .with_context(|| format!("committing step {}", c.step)),
        };
    }
    // Connect to the notary and start a session over that connection.
    // v1.4: the host collects the witness acks BEFORE it connects to the
    // notary and binds them into the client random (saved, fsync'ed).
    let client_acks = match nc
        .guard_session
        .as_ref()
        .filter(|g| g.client_acks.is_some())
    {
        Some(g) => Some(collect_client_acks(g).await?),
        None => None,
    };
    let (notary_io, session_start, step_start) = match &client_acks {
        Some(b) => {
            // v1.4: the host's HostUse first (a notary with a replay cache
            // accepts the client random only with it, and receipts it).
            let g = nc
                .guard_session
                .as_ref()
                .expect("client acks need a GUARD session");
            // The HostUse is the host's authorisation to run this attempt:
            // sent only over TLS (on a plaintext link anyone on path could
            // take it, also with --allow-plaintext-notary), and only for the
            // account's notary (named in it: another notary refuses it, and a
            // receipt needs the account's).
            anyhow::ensure!(
                matches!(nc.mode, NotaryMode::RemoteTLS),
                "GUARD v1.4 {}: the host's HostUse is sent only over TLS to the notary (notary mode remote); \
                 refused for notary mode {:?}",
                g.label,
                nc.mode
            );
            let notary = session_notary(g).await?;
            let mut io = connect_notary_io(nc).await?;
            let u = super::session_label::client_acks::HostUse::sign(b, &g.host_key, notary)?;
            super::replay::send_host_use(&mut io, &u)
                .await
                .with_context(|| format!("GUARD v1.4 {}", g.label))?;
            (io, None, None)
        }
        None => connect_notary(nc).await?,
    };
    // The TLS client random, `None` for tlsn's own.
    let client_random = match (&session_start, &client_acks) {
        // v1.5: a later step of the slot, with the step's client random.
        (Some(_), _) if step_start.is_some() => step_start.as_ref().map(|s| s.client_random),
        // v1.2: the ClientHello random is the notary's (vendored tlsn patch);
        // the notary refuses any other.
        (Some(start), _) => Some(start.checked_entropy()?.client_random),
        // v1.4: the host's, derived from drand and every target's ack; a
        // plain notary takes it (with its replay cache, at most once).
        (None, Some(b)) => Some(b.client_random),
        (None, None) => None,
    };
    let mpc = setup_mpc(nc, notary_io, client_random).await?;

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
            session_start,
            step_start,
            expect_receipt: client_acks.is_some(),
            receipt_dir: nc
                .guard_session
                .as_ref()
                .and_then(|g| g.start_dir.clone())
                .filter(|_| client_acks.is_some()),
            client_acks,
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

/// `client_random`: that of the TLS handshake, `None` for tlsn's own.
async fn setup_mpc(
    nc: &NotaryConfig,
    notary_io: BoxedNotaryIo,
    client_random: Option<[u8; 32]>,
) -> Result<MpcSession> {
    let mut mpc_config = MpcTlsConfig::builder()
        .max_sent_data(nc.max_total_sent)
        .max_recv_data(nc.max_total_recv)
        .max_recv_data_online(nc.max_decrypted_online)
        .defer_decryption_from_start(nc.defer_decryption)
        .network(nc.network_optimization);
    if let Some(n) = nc.max_records {
        mpc_config = mpc_config.max_sent_records(n).max_recv_records_online(n);
    }
    let mpc_config = mpc_config
        .build()
        .context("Error building MPC-TLS configuration")?;
    let (driver, mut handle) = Session::new(notary_io).split();
    let mut connection = PeerConnection::new("notary", tokio::spawn(driver));
    let new_prover = handle.new_prover(ProverConfig::builder().build()?)?;
    let commit = async {
        Ok(match client_random {
            Some(cr) => new_prover.commit_with_client_random(mpc_config, cr).await?,
            None => new_prover.commit(mpc_config).await?,
        })
    };
    let prover = connection
        .run(commit)
        .await
        .map_err(|e| notary_setup_error(nc, e))?;
    debug!("Prover setup complete!");
    Ok(MpcSession {
        prover,
        handle,
        connection,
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

/// A TLS connection after its handshake. Only the hold request may pass before
/// the gate opens for good.
struct Opened {
    tls: TlsConnection,
    /// Aborts the prover, and so closes the connection, if dropped.
    prover: AbortOnDropHandle<tlsn::Result<Prover<state::Committed>>>,
    gate: Gate,
    handshake: Handshake,
}

async fn open_gated(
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
    Ok(Opened {
        tls,
        prover,
        gate,
        handshake: handshake?,
    })
}

/// How long a page's server may take for the TLS handshake.
const PAGE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

/// Opens a page connection of a run and announces it on the model connection,
/// whose reply gives the value for the page's request.
async fn setup_announced(
    nc: &NotaryConfig,
    c: &CommitSession,
    run: &SharedRun,
    domain: &str,
    connect: (&str, u16),
) -> Result<(ProverSession, TlsConnection)> {
    let started = Instant::now();
    let notary_io = connect_notary_io(nc).await?;
    let mut mpc = setup_mpc(nc, notary_io, None).await?;
    let mpc_setup = started.elapsed();
    let connected = Instant::now();
    let open = mpc.connection.run(open_gated(mpc.prover, domain, connect));
    let opened = tokio::time::timeout(PAGE_HANDSHAKE_TIMEOUT, open)
        .await
        .context("the page's server took too long for the TLS handshake")??;
    c.event(
        "connect",
        json!({"site": domain, "data": {
            "mpcSetupMs": mpc_setup.as_millis() as u64, "handshakeMs": connected.elapsed().as_millis() as u64,
        }}),
    );
    let announced = async { run.lock().await.announce(c, opened.handshake).await };
    let value = mpc
        .connection
        .run(announced)
        .await
        .context("announcing the page connection")?;
    opened.gate.open();
    c.event("request", json!({"site": domain}));
    let committed = Committed {
        session: c.clone(),
        handshake: opened.handshake,
        value,
        replies_logged: false,
    };
    let session = committed_session(
        nc,
        domain,
        mpc.handle,
        mpc.connection,
        opened.prover,
        committed,
    );
    Ok((session, opened.tls))
}

fn committed_session(
    nc: &NotaryConfig,
    domain: &str,
    handle: SessionHandle,
    connection: PeerConnection<BoxedNotaryIo>,
    prover: AbortOnDropHandle<tlsn::Result<Prover<state::Committed>>>,
    committed: Committed,
) -> ProverSession {
    ProverSession {
        prover_task: prover.detach(),
        handle,
        connection,
        server_name: domain.to_string(),
        signature: nc.signature,
        session_start: None,
        step_start: None,
        client_acks: None,
        expect_receipt: false,
        receipt_dir: None,
        committed: Some(committed),
    }
}

/// Opens connections until one is committed to on L1 (see
/// [`super::commit::session`]). At most the hold request was sent on it.
async fn setup_committed(
    nc: &NotaryConfig,
    c: &CommitSession,
    domain: &str,
    connect: (&str, u16),
) -> Result<(ProverSession, TlsConnection)> {
    anyhow::ensure!(
        c.hold.is_some() == c.committer.source.random().from_next_block(),
        "a hold request goes with a random value from the next block, and only with that"
    );
    let mut tries = c.earlier_tries().await?;
    let mut misses = tries.len() as u32;
    loop {
        let started = Instant::now();
        let notary_io = connect_notary_io(nc).await?;
        let mut mpc = setup_mpc(nc, notary_io, None).await?;
        let mpc_setup = started.elapsed();
        let target = mpc.connection.run(c.next_target(&tries)).await?;

        let connected = Instant::now();
        let open = open_gated(mpc.prover, domain, connect);
        let opened = tokio::time::timeout(target.left(), mpc.connection.run(open)).await;
        let Ok(opened) = opened else {
            misses += 1;
            warn!(
                "step {}: no TLS handshake before slot {} (miss {misses}); trying the next one",
                c.step, target.time
            );
            continue;
        };
        let Opened {
            mut tls,
            prover,
            gate,
            handshake,
        } = opened?;
        let stages = Stages {
            mpc_setup,
            connected,
            handshake_done: Instant::now(),
        };
        c.event("connect", json!({"site": domain}));
        if let Some(hold) = &c.hold {
            gate.open();
            tls.write_all(hold).await.context("the hold request")?;
        }
        let commit = c.commit(&target, handshake, &mut tries);
        let Some(landed) = mpc.connection.run(commit).await? else {
            misses += 1;
            warn!(
                "step {}: the block of slot {} lacks the commitment (miss {misses}); nothing was sent, trying again \
                 on a new connection",
                c.step, target.time
            );
            continue;
        };
        let this = tries.last().expect("the try that landed");
        let revealed = mpc
            .connection
            .run(c.reveal(this, landed, misses, &stages))
            .await
            .context("the step is committed on chain and cannot be tried again")?;
        let Some(committed) = revealed else {
            misses += 1;
            warn!(
                "step {}: the block of slot {} was replaced by one without the commitment (miss {misses}); no \
                 request was sent, trying again on a new connection",
                c.step, target.time
            );
            continue;
        };
        gate.open();
        c.event("request", json!({"site": domain}));
        let session = committed_session(nc, domain, mpc.handle, mpc.connection, prover, committed);
        return Ok((session, tls));
    }
}

/// v1.4: the account's `sessionNotary` (the notary the host's `HostUse`
/// names; a receipt counts only from it).
async fn session_notary(g: &GuardSession) -> Result<[u8; 20]> {
    use super::session_label::chain::{ChainView, RpcChainView};
    let c = g.client_acks.as_ref().expect("checked by the caller");
    let chain = RpcChainView::new(&c.rpc_url)?;
    let block = chain.block_number().await?;
    let p = chain
        .session_policy(&g.label.account, block)
        .await?
        .with_context(|| format!("{} is not a GuardAccount", hex0x(&g.label.account)))?;
    anyhow::ensure!(
        p.session_notary != [0; 20],
        "account {} has no session notary (aborts disabled): nothing to run a v1.4 session at",
        hex0x(&g.label.account)
    );
    Ok(p.session_notary)
}

/// Connect to the notary and, with a GUARD label, get the session admitted.
/// The notary's SessionStart is saved (fsync'ed) right here, before the MPC
/// starts: from now on the slot is burnt, and if this run dies the file is
/// what a watcher needs for `reportAbort`.
type Connected = (BoxedNotaryIo, Option<SessionStart>, Option<StepStart>);

async fn connect_notary(nc: &NotaryConfig) -> Result<Connected> {
    if nc.guard_session.is_some() && matches!(nc.mode, NotaryMode::Ephemeral) {
        anyhow::bail!(
            "a GUARD session label needs a remote notary run with --session-log, not the ephemeral one"
        );
    }
    if let Some(g) = &nc.guard_session {
        if matches!(nc.mode, NotaryMode::RemoteNonTLS) && !g.allow_plaintext {
            anyhow::bail!(
                "a GUARD session label needs TLS to the notary (notary mode remote): over plaintext an \
                 on-path attacker can replay the host's signed SessionRequest first, run its own session \
                 under the host's label and burn the slot (--allow-plaintext-notary: local tests only)"
            );
        }
    }
    if let Some(g) = &nc.guard_session {
        if matches!(nc.mode, NotaryMode::RemoteNonTLS) {
            tracing::warn!(
                "GUARD session {} over a PLAINTEXT notary connection (--allow-plaintext-notary): local tests only",
                g.label
            );
        }
        if let Some(st) = &g.step {
            // v1.5: a later step of the admitted slot: GRD5, chained to the
            // previous step's attestation. Saved (fsync'ed) as soon as
            // admitted. A connection that fails before the notary answers
            // (closed at a busy notary's door, say) consumed nothing: try
            // again on a new one (audit B5).
            let mut attempt = 1;
            let (io, s) = loop {
                match admit_step(nc, g, st).await {
                    Ok(r) => break r,
                    Err(e) if attempt < STEP_ADMIT_ATTEMPTS && step_retryable(&e) => {
                        let wait = STEP_RETRY_BACKOFF * (1 << (attempt - 1));
                        tracing::warn!(
                            "GUARD step {} of {}: {e:#}; retrying in {} ms (attempt {}/{STEP_ADMIT_ATTEMPTS})",
                            st.step,
                            g.label,
                            wait.as_millis(),
                            attempt + 1
                        );
                        tokio::time::sleep(wait).await;
                        attempt += 1;
                    }
                    Err(e) => return Err(e),
                }
            };
            info!(
                "GUARD step {} of {} admitted (clientRandom {})",
                s.step,
                g.label,
                hex0x(&s.client_random)
            );
            if let Some(dir) = &g.start_dir {
                if let Err(e) = save_json_fsync(&dir.join(s.file_name()), &s) {
                    tracing::warn!("saving the step start in {}: {e:#}", dir.display());
                }
            }
            return Ok((io, Some(st.start.clone()), Some(s)));
        }
    }
    let mut io = connect_notary_io(nc).await?;
    let Some(g) = &nc.guard_session else {
        return Ok((io, None, None));
    };
    // A chain anyone can sign rounds of proves nothing about time: refuse it
    // before the slot is requested (tests and demos opt in).
    if let Some(chain) = &g.drand_chain {
        chain.check_test_beacon(
            g.allow_test_beacon,
            "--guard-allow-test-beacon (agent: --allow-test-beacon)",
        )?;
    }
    // The time budget, before anything is requested (an admitted session
    // burns the slot): round age + session time <= the attesters' bound.
    let period = g.drand_chain.as_ref().map_or(QUICKNET_PERIOD, |c| c.period);
    g.budget.check(period)?;
    let request = g
        .host_key
        .sign_request(&g.label, unix_now() + REQUEST_VALIDITY)?;
    let start = request_session_start(&mut io, &request).await?;
    let entropy = start.checked_entropy()?;
    info!(
        "GUARD session {} admitted by notary {} (startedAt {}, drand round {}, clientRandom {})",
        g.label,
        start.notary,
        start.started.started_at,
        entropy.drand_round,
        hex0x(&entropy.client_random)
    );
    if let Some(dir) = &g.start_dir {
        // The slot is burnt either way: failing here would throw the admitted
        // session away. Keep going; the start is also on the notary's feed.
        match save_session_start(dir, &start) {
            Ok(path) => debug!("SessionStart saved to {}", path.display()),
            Err(e) => tracing::warn!(
                "GUARD session {} admitted but its SessionStart could not be saved in {}: {e:#}; \
                 continuing (fetch it from the notary's session feed)",
                g.label,
                dir.display()
            ),
        }
    }
    if let Some(chain) = &g.drand_chain {
        // Not saved-then-checked: a bad round is still a burnt slot, so the
        // start was saved above; the attester would refuse the outcome.
        let round_time = entropy
            .verify_drand(chain)
            .context("the notary's drand round")?;
        let started_at = start.started.started_at;
        anyhow::ensure!(
            round_time <= started_at + 1 && started_at - round_time.min(started_at) <= MAX_ROUND_LAG,
            "the notary admitted on drand round {} (round time {round_time}), not fresh for startedAt {started_at}",
            entropy.drand_round
        );
        if !g.budget.fits_after_admission(round_time, started_at) {
            tracing::warn!(
                "GUARD session {}: admitted on a drand round {} s old; with the expected session time ({} s) \
                 it may finish past the attesters' --max-session-age ({} s). The slot is burnt; finishing anyway",
                g.label,
                started_at.saturating_sub(round_time),
                g.budget.expected_session_secs,
                g.budget.max_session_age
            );
        }
    }
    Ok((io, Some(start), None))
}

/// Attempts at a step's admission (audit B5), and the first wait between
/// them (doubling: 1, 2, 4 s).
pub const STEP_ADMIT_ATTEMPTS: u32 = 4;
pub const STEP_RETRY_BACKOFF: Duration = Duration::from_secs(1);

/// One attempt at a step's admission on a new notary connection. A
/// connection that cannot be made is retryable.
async fn admit_step(
    nc: &NotaryConfig,
    g: &GuardSession,
    st: &GuardStep,
) -> Result<(BoxedNotaryIo, StepStart)> {
    let mut io = connect_notary_io(nc)
        .await
        .map_err(|e| anyhow::Error::new(StepRetryable(format!("{e:#}"))))?;
    let req = StepRequest::sign(
        &g.host_key,
        &g.label,
        st.step,
        st.prev_attestation,
        unix_now() + REQUEST_VALIDITY,
    )?;
    let s = request_step_start(&mut io, &req, &st.start).await?;
    Ok((io, s))
}

fn save_json_fsync<T: serde::Serialize>(path: &std::path::Path, v: &T) -> Result<()> {
    use std::io::Write;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut f = std::fs::File::create(path)?;
    f.write_all(serde_json::to_string_pretty(v)?.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

/// Session label v1.4 (guard `docs/session-witness-v4.md`): one attempt per
/// slot, persisted so that no rerun can make a second one.
///
/// * A saved complete bundle for the slot (`client-acks-...json`) is used
///   again: retrying the notary session with the same attempt is allowed (a
///   notary with a replay cache refuses it if it already ran).
/// * Else a saved signed request (`client-acks-...-request.json`) is sent
///   again, identical: a witness that counted it returns its original ack.
/// * Else: take the latest drand round, choose the targets (the `k`
///   lowest-address witnesses of the account that answer), sign a
///   `WitnessRequestV4` with a fresh attempt nonce and SAVE IT (fsync'ed)
///   before the first POST; then collect EVERY target's count-1 ack.
///
/// With every ack, the bundle is saved (fsync'ed) before the notary is
/// contacted. Without, the attempt is incomplete: the caller abandons the
/// slot (`client_acks::abandon_attempt`) and never signs a second request.
async fn collect_client_acks(g: &GuardSession) -> Result<ClientAckBundle> {
    use super::session_label::chain::{ChainView, RpcChainView};
    use super::session_label::client_acks::{
        abandon_file_name, ClientAckClient, ClientAckRequest, ACK_MODE_CLIENT,
    };
    use super::session_label::DrandClient;
    let c = g.client_acks.as_ref().expect("checked by the caller");
    if let Some(p) = &c.reuse {
        let b: ClientAckBundle = serde_json::from_slice(
            &std::fs::read(p).with_context(|| format!("reading {}", p.display()))?,
        )
        .with_context(|| format!("parsing {}", p.display()))?;
        b.check_self()?;
        anyhow::ensure!(
            b.request.label() == g.label,
            "{} is for {}, not {}",
            p.display(),
            b.request.label(),
            g.label
        );
        tracing::warn!(
            "GUARD v1.4 {}: REUSING the saved acks of {} (client random {}): attack demo / test only",
            g.label,
            p.display(),
            hex0x(&b.client_random)
        );
        if let Some(dir) = &g.start_dir {
            b.save(dir)?;
        }
        return Ok(b);
    }
    let dir = g.start_dir.as_ref().context(
        "GUARD v1.4 needs a directory to persist the signed request before it is sent (start_dir)",
    )?;
    anyhow::ensure!(
        !dir.join(abandon_file_name(&g.label)).exists(),
        "GUARD v1.4 {}: this host abandoned the slot ({}); nothing to run",
        g.label,
        abandon_file_name(&g.label)
    );
    if let Some(b) = ClientAckBundle::load(dir, &g.label)? {
        anyhow::ensure!(
            b.request.host == g.host_key.address,
            "the saved bundle is by another host"
        );
        tracing::warn!(
            "GUARD v1.4 {}: using this slot's saved complete bundle again (attempt {}, client random {}): \
             a retry of the same attempt",
            g.label,
            hex0x(&b.request.attempt_nonce),
            hex0x(&b.client_random)
        );
        return Ok(b);
    }
    if let Some(chain) = &g.drand_chain {
        chain.check_test_beacon(
            g.allow_test_beacon,
            "--guard-allow-test-beacon (agent: --allow-test-beacon)",
        )?;
    }
    let client = ClientAckClient::new(c.witnesses.clone(), c.timeout)?;
    let req = match ClientAckRequest::load(dir, &g.label)? {
        Some(r) => {
            anyhow::ensure!(
                r.host == g.host_key.address,
                "the saved request is by another host"
            );
            tracing::warn!(
                "GUARD v1.4 {}: re-sending this slot's saved request (attempt {}, issuedAt {}); a new one is \
                 never signed",
                g.label,
                hex0x(&r.attempt_nonce),
                r.issued_at
            );
            r
        }
        None => {
            let period = g.drand_chain.as_ref().map_or(QUICKNET_PERIOD, |c| c.period);
            g.budget.check(period)?;
            let chain = RpcChainView::new(&c.rpc_url)?;
            let block = chain.block_number().await?;
            let (wp, mode) = tokio::try_join!(
                chain.witness_policy(&g.label.account, block),
                chain.ack_mode(&g.label.account, block)
            )?;
            let wp = wp.unwrap_or_default();
            anyhow::ensure!(
                wp.enabled() && mode == ACK_MODE_CLIENT,
                "account {} has no client-bound witness policy (threshold {}, ackMode {mode})",
                hex0x(&g.label.account),
                wp.threshold
            );
            let drand = DrandClient::connect(&c.drand_url, g.drand_chain.clone()).await?;
            let beacon = drand.fetch(None).await.context("latest drand round")?;
            let targets = client.choose_targets(&wp).await?;
            let nonce: [u8; 32] = rand::random();
            let req = ClientAckRequest::sign(
                &g.host_key,
                &g.label,
                beacon.round,
                beacon.signature,
                nonce,
                targets,
                unix_now(),
            )?;
            // Persisted before any witness sees it: the one request of the slot.
            let p = req.save_new(dir)?;
            debug!("signed request saved to {}", p.display());
            req
        }
    };
    let t0 = std::time::Instant::now();
    let acks = client.collect(&req).await.map_err(|e| {
        e.context(format!(
            "GUARD v1.4 slot {}: the attempt is incomplete; it is never retried with a new request (a second \
             attempt is slashable): the host abandons the slot (abandonSlot)",
            g.label
        ))
    })?;
    let bundle = ClientAckBundle::new(req, acks)?;
    info!(
        "GUARD v1.4 {}: {} acks in {} ms (drand round {}, attempt {}), clientRandom {}",
        g.label,
        bundle.acks.len(),
        t0.elapsed().as_millis(),
        bundle.request.drand_round,
        hex0x(&bundle.request.attempt_nonce),
        hex0x(&bundle.client_random)
    );
    let p = bundle.save(dir)?;
    debug!("client ack bundle saved to {}", p.display());
    Ok(bundle)
}

/// How far behind startedAt the notary's drand round may be (prover check).
const MAX_ROUND_LAG: u64 = 30;

async fn connect_notary_io(nc: &NotaryConfig) -> Result<BoxedNotaryIo> {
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
        replay_cache: None,
        max_streams: DEFAULT_MAX_STREAMS,
        session_timeout: DEFAULT_SESSION_TIMEOUT,
    };

    tokio::spawn(async move {
        if let Err(e) = notarize(notary_sock.compat(), &policy, None, None).await {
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
