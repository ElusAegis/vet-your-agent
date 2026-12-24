//! Standalone TLSNotary notary for the `ai-passport` CLI.
//!
//! tlsn >= v0.1.0-alpha.13 no longer ships `notary-server`; this binary runs the
//! verifier-as-notary from `ai_passport::notary` behind a TCP (optionally TLS)
//! listener. Use it with `ai-passport prove --notary-type remote_non_tls`
//! (or `remote` when `--tls-cert/--tls-key` are given). With `--session-log`
//! (GUARD session label) TLS is required, and the notary serves only the
//! accounts its operator lists (`--allow-accounts`, `--allow-account`; M1).

use ai_passport::notary::{
    notarize, notarize_guard, root_store, NotaryPolicy, NotarySignature, DEFAULT_MAX_STREAMS,
    DEFAULT_SESSION_TIMEOUT, MAX_STREAMS_LIMIT,
};
use ai_passport::session_label::{
    parse_address, Admission, ChainInfo, ChainView, DrandClient, Refusal, RpcChainView,
    SessionLabel, SessionLog, SessionSigner, WitnessClient, FEED_MAX_LIMIT, MAX_EXPIRY_AHEAD,
};
use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use k256::{pkcs8::DecodePrivateKey, SecretKey};
use std::collections::HashMap;
use std::net::IpAddr;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::{error, info, warn};

mod doors;
mod feedgate;
mod peek;
use doors::{Account, Closed, Doors, Pass};
use peek::Request;

/// TLSNotary's public test fixture key, only with `--insecure-test-key`.
const TEST_KEY_PEM: &str = include_str!("../notary/notary.key");

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SigAlg {
    /// ECDSA secp256k1 over SHA-256 (tlsn default)
    Secp256k1,
    /// ECDSA secp256k1 over Keccak-256, r||s||v; verifiable with Solidity ecrecover
    Secp256k1eth,
}

#[derive(Parser, Debug)]
#[command(
    name = "notary",
    about = "TLSNotary notary (verifier + attestation signer)"
)]
struct Args {
    /// Address to listen on
    #[arg(long, env = "NOTARY_LISTEN", default_value = "0.0.0.0")]
    listen: String,

    /// TCP port to listen on
    #[arg(long, env = "NOTARY_PORT", default_value_t = 7047)]
    port: u16,

    /// PKCS#8 PEM secp256k1 signing key (required unless --insecure-test-key)
    #[arg(
        long,
        env = "NOTARY_SIGNING_KEY",
        required_unless_present = "insecure_test_key"
    )]
    signing_key: Option<PathBuf>,

    /// Sign with TLSNotary's PUBLIC test fixture key (notary/notary/notary.key).
    /// Anyone can forge attestations under it: tests and local demos only.
    #[arg(long, conflicts_with = "signing_key")]
    insecure_test_key: bool,

    /// Attestation signature algorithms to accept (the prover chooses one)
    #[arg(long, env = "NOTARY_SIG_ALGS", value_enum, value_delimiter = ',', default_values_t = [SigAlg::Secp256k1, SigAlg::Secp256k1eth])]
    sig_alg: Vec<SigAlg>,

    /// Maximum bytes the prover may send per session
    #[arg(long, env = "NOTARY_MAX_SENT", default_value_t = 64 * 1024)]
    max_sent: usize,

    /// Maximum bytes the prover may receive per session
    #[arg(long, env = "NOTARY_MAX_RECV", default_value_t = 64 * 1024)]
    max_recv: usize,

    /// Live streams accepted per session (512 to 4096); one more ends the
    /// session. A slow notary holds up to about 2350 at once; each can buffer
    /// 256 KiB
    #[arg(long, env = "NOTARY_MAX_STREAMS", default_value_t = DEFAULT_MAX_STREAMS, value_parser = parse_max_streams)]
    max_streams: usize,

    /// How long a session may take after its admission, in seconds,
    /// including the server's replies; a session past it fails (and its GUARD
    /// slot stays spent)
    #[arg(long, env = "NOTARY_SESSION_TIMEOUT_SECS", default_value_t = DEFAULT_SESSION_TIMEOUT.as_secs(), value_parser = clap::value_parser!(u64).range(1..))]
    session_timeout_secs: u64,

    /// TLS certificate chain (PEM). Enables TLS together with --tls-key.
    #[arg(long, env = "NOTARY_TLS_CERT", requires = "tls_key")]
    tls_cert: Option<PathBuf>,

    /// TLS private key (PEM)
    #[arg(long, env = "NOTARY_TLS_KEY", requires = "tls_cert")]
    tls_key: Option<PathBuf>,

    /// Session label v1.4 (optional): refuse every MPC-TLS session whose TLS
    /// client random this notary has seen before (the client randoms are
    /// appended to this file, fsync'ed, before the session goes on; reloaded
    /// on start). Checked inside MPC-TLS before the ClientHello reaches the
    /// server. Needs no session log: v1.4 notaries run plain TLSNotary.
    ///
    /// With the cache every session must start with the host's signed
    /// HostUse (GRD4 preamble; the v1.4 prover sends it): the client random's
    /// preimage, checked against the host in it and for this notary's
    /// address. Right before the notary first helps the prover learn server
    /// data after the handshake it signs a ClientRandomUsed receipt (appended
    /// to the cache, sent to the prover, served on --receipt-feed); a session
    /// that fails before any reply has none.
    #[arg(long, env = "NOTARY_REPLAY_CACHE")]
    replay_cache: Option<PathBuf>,

    /// Serve the replay cache's receipts over HTTP on this address (e.g.
    /// 127.0.0.1:7051): GET /v1/client-random/<0xclientRandom>,
    /// GET /v1/receipts/<chainId>/<account>/<slot>. Watchers need them for
    /// reportAbandonedUse.
    #[arg(long, env = "NOTARY_RECEIPT_FEED", requires = "replay_cache")]
    receipt_feed: Option<String>,

    /// GUARD session label v1.2: admit at most one session per
    /// (chainId, account, slot), only for the account's host and only for its
    /// current slot. Every stream must start with a host-signed GRD1 preamble.
    /// Admissions are appended to this JSON-lines log, fsync'ed before
    /// replying, and reloaded on start. SAFETY-CRITICAL STATE: one notary
    /// process per log (exclusively locked), never roll it back.
    #[arg(long, env = "NOTARY_SESSION_LOG", requires = "session_rpc")]
    session_log: Option<PathBuf>,

    /// JSON-RPC endpoint of the chain the GUARD accounts live on (required
    /// with --session-log): sessionPolicy(), paused() and nextSlot() are read
    /// with eth_call before each admission
    #[arg(long, env = "NOTARY_SESSION_RPC", requires = "session_log")]
    session_rpc: Option<String>,

    /// Serve the public feed of session starts over HTTP on this address
    /// (e.g. 127.0.0.1:7050): GET /sessions?chainId=..&account=0x..
    /// [&fromSlot=..][&limit=..] (at most 1000 per query; without fromSlot
    /// the newest ones), each start with its drand round, nonce and TLS client
    /// random,
    /// GET /sessions/<chainId>/<account>/<slot>, GET /stats. Watchers need it
    /// to report a withheld start.
    #[arg(long, env = "NOTARY_SESSION_FEED", requires = "session_log")]
    session_feed: Option<String>,

    /// How long an account's sessionPolicy() (or "not a GuardAccount") is
    /// cached, in ms (0: read it for every admission). Stale-cache
    /// stranding: a root that changes its sessionHost sees the old host
    /// admitted, and the new one refused, for up to this long; an account
    /// that just named this notary is refused for up to this long (refusals
    /// consume nothing; retry). Pause the account while rotating a host key.
    #[arg(
        long,
        env = "NOTARY_SESSION_POLICY_TTL_MS",
        default_value_t = 3000,
        requires = "session_log"
    )]
    session_policy_ttl_ms: u64,

    /// drand HTTP endpoint the notary takes each admission's round from
    /// (required with --session-log; session label v1.2): `<url>/info`,
    /// `<url>/public/latest`. Real quicknet:
    /// https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971;
    /// local demos: `drand-local`. Every round used is BLS-verified.
    #[arg(long, env = "NOTARY_DRAND_URL", requires = "session_log")]
    drand_url: Option<String>,

    /// Pin the drand chain: its /info JSON (public key, period, genesis,
    /// schemeID). The --drand-url endpoint must serve this chain. Without it
    /// the notary trusts the /info it fetches at startup (logged).
    #[arg(long, env = "NOTARY_DRAND_CHAIN", requires = "drand_url")]
    drand_chain: Option<PathBuf>,

    /// Admissions in progress per peer IP (past the in-memory checks: chain
    /// reads, drand, insert); more are refused "retry"
    #[arg(long, default_value_t = ai_passport::session_label::admission::PEER_MAX_INFLIGHT, requires = "session_log")]
    session_peer_inflight: usize,

    /// Refuse admissions while the latest drand round is older than this
    /// (default: 2 drand periods, from the chain info; quicknet: 6 s). Keep
    /// it small: the attesters refuse sessions finishing more than their
    /// --max-session-age (default 60 s) after the round, so round age +
    /// session time must fit in it, or an admitted session burns the slot
    /// and is then refused
    #[arg(long, requires = "drand_url")]
    drand_max_age_secs: Option<u64>,

    /// TESTS AND DEMOS ONLY: admit on the public local test beacon
    /// (drand-local's default key, seed 0x44..44), whose rounds anyone can
    /// sign
    #[arg(long, requires = "drand_url")]
    allow_test_beacon: bool,

    /// Connections served at once on the shared part (TLS handshake, GUARD
    /// admission and notarization), open to anyone; a connection accepted
    /// while it is full is closed at once, unless it comes from the address
    /// of a listed account's host. With --session-log each listed account
    /// has 2 reserved connections more, and 2 places for its host's
    /// connections that wait to identify while the shared part is full
    #[arg(long, env = "NOTARY_MAX_CONNECTIONS", default_value_t = 256, value_parser = clap::value_parser!(u32).range(1..))]
    max_connections: u32,

    /// How long a new connection may take to finish the TLS handshake, and
    /// (with --session-log) to send its GRD1 preamble, in ms each; idle or
    /// slow connections are closed after it
    #[arg(long, env = "NOTARY_HANDSHAKE_TIMEOUT_MS", default_value_t = 10_000)]
    handshake_timeout_ms: u64,

    /// Connections one peer IP may hold at once on the shared part
    #[arg(long, env = "NOTARY_MAX_CONNECTIONS_PER_IP", default_value_t = 32, value_parser = clap::value_parser!(u32).range(1..))]
    max_connections_per_ip: u32,

    /// The GuardAccounts this notary serves (M1: an operator-run guest
    /// list): a file with one `chainId:0xaccount` per line (`#` comments and
    /// blank lines allowed), optionally followed by its host's address:
    /// `chainId:0xaccount host=IP` (or `chainId:0xaccount@IP`; `host=` may
    /// repeat). A GUARD request for any other account is refused before
    /// anything is logged or reserved, also when it is well signed. An empty
    /// or missing list refuses every account. Read once at start; each listed
    /// account gets 2 reserved connections. A listed host address is fixed:
    /// the reserve goes only to connections from it, a new slot from any other
    /// address is refused, and it holds from start (also after a restart).
    /// Without one, the address is learned from the host's verified requests
    /// (forgotten on restart; a replayed request can move it)
    #[arg(long, env = "NOTARY_ALLOW_ACCOUNTS", requires = "session_log")]
    allow_accounts: Option<PathBuf>,

    /// One more account to serve, as `chainId:0xaccount` or
    /// `chainId:0xaccount@IP` with its host's address (repeatable; adds to
    /// --allow-accounts)
    #[arg(long = "allow-account", requires = "session_log")]
    allow_account: Vec<String>,

    /// Connections the HTTP feeds (--session-feed and --receipt-feed
    /// together) hold at once; more are closed at once. A feed connection is
    /// closed after 15 s without traffic and after 60 s in all. The feeds'
    /// places are their own: they never take the notary's (audit N7-B).
    /// LIMIT (audit N8-2): this / --feed-max-connections-per-ip addresses (16
    /// by default) can fill them and keep watchers off the feed, so they
    /// cannot report a withheld start: bind the feed to a private address
    /// and serve it through a caching mirror (docs/guard-trading.md, "Public
    /// feed")
    #[arg(long, env = "NOTARY_FEED_MAX_CONNECTIONS", default_value_t = 128, value_parser = clap::value_parser!(u32).range(1..))]
    feed_max_connections: u32,

    /// Feed connections one peer IP may hold at once (IPv6: per address).
    /// Behind a mirror, the mirror is one IP: raise this to
    /// --feed-max-connections
    #[arg(long, env = "NOTARY_FEED_MAX_CONNECTIONS_PER_IP", default_value_t = 8, value_parser = clap::value_parser!(u32).range(1..))]
    feed_max_connections_per_ip: u32,

    /// DEMOS AND TESTS ONLY: serve every account, listed or not. Unlisted
    /// accounts share the shared part and have no reserved connections, so
    /// strangers' sockets can shut out their running slots' next steps (the
    /// open-notary reserve is M2 work)
    #[arg(long, requires = "session_log")]
    open_to_all_accounts_insecure: bool,

    /// Session label v1.5: refuse step s more than this many seconds after
    /// step s-1 was admitted (step 0: startedAt), so the host cannot pick
    /// when each fetch runs within the whole slot age; 0: no bound. The gap
    /// holds step s-1's whole session (a model reply, a server answer)
    #[arg(long, env = "NOTARY_MAX_STEP_GAP_SECS", default_value_t = ai_passport::session_label::step::DEFAULT_MAX_STEP_GAP, requires = "session_log")]
    max_step_gap_secs: u64,

    /// Session label v1.3: a witness this notary can ask, as
    /// 0xADDRESS=URL (repeatable; e.g. 0xab..=http://10.0.0.5:7060). For an
    /// account with a witness policy (witnessPolicy(), threshold k > 0) the
    /// notary asks every listed witness of the account's set in parallel and
    /// admits only with k acks whose count is 1; the start is then signed as
    /// SessionStartV3 over them. Accounts without a policy are admitted as in
    /// v1.2.
    #[arg(long = "witness", requires = "session_log")]
    witnesses: Vec<String>,

    /// How long to wait for the witnesses' acks, in ms (all in parallel)
    #[arg(long, default_value_t = 3000, requires = "session_log")]
    witness_timeout_ms: u64,

    /// TESTS AND DEMOS ONLY: a MISBEHAVING notary that admits sessions for
    /// accounts with a witness policy WITHOUT asking the witnesses (it signs
    /// a SessionStartV3 over no acks). Attesters and the account refuse such
    /// starts; it exists to demonstrate that.
    #[arg(long, hide = true, requires = "session_log")]
    insecure_skip_witness_quorum: bool,

    /// LOCAL TESTS ONLY: allow --session-log without --tls-cert/--tls-key.
    /// Over plaintext an on-path attacker can forward the host's signed
    /// SessionRequest first, run its own session under the host's label,
    /// burn the slot and get the host slashed.
    #[arg(long, requires = "session_log")]
    allow_plaintext_sessions: bool,
}

/// Smallest --max-streams.
const MIN_MAX_STREAMS: usize = 512;

/// Feed requests served at once (more get 503).
const FEED_CONCURRENCY: usize = 64;

/// How long a feed request may take.
const FEED_TIMEOUT: Duration = Duration::from_secs(10);

/// Pause after a failed accept (e.g. EMFILE: out of file descriptors) before
/// accepting again, so the loop neither dies nor spins.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();

    let pem = match &args.signing_key {
        Some(path) => {
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?
        }
        None => {
            warn!("using the PUBLIC TLSNotary test key (--insecure-test-key): attestations are forgeable");
            TEST_KEY_PEM.to_string()
        }
    };
    let key = SecretKey::from_pkcs8_pem(&pem).context("parsing signing key")?;
    let pubkey = key.public_key().to_sec1_bytes();

    let policy = Arc::new(NotaryPolicy {
        max_sent_data: args.max_sent,
        max_recv_data: args.max_recv,
        signing_key: key.to_bytes().into(),
        signatures: args
            .sig_alg
            .iter()
            .map(|a| match a {
                SigAlg::Secp256k1 => NotarySignature::Secp256k1,
                SigAlg::Secp256k1eth => NotarySignature::Secp256k1Eth,
            })
            .collect(),
        root_store: root_store()?,
        replay_cache: match &args.replay_cache {
            Some(p) => {
                let c = ai_passport::replay::ReplayCache::open(p)?;
                info!(
                    "client random replay cache {} ({} entries): a client random is notarised at most once",
                    p.display(),
                    c.len()
                );
                Some(Arc::new(c))
            }
            None => None,
        },
        max_streams: args.max_streams,
        session_timeout: Duration::from_secs(args.session_timeout_secs),
    });

    if args.session_log.is_some() && args.tls_cert.is_none() {
        if !args.allow_plaintext_sessions {
            anyhow::bail!(
                "--session-log needs --tls-cert/--tls-key: over plaintext an on-path attacker can take \
                 the host's signed SessionRequest, run its own session under the host's label and burn \
                 the slot (the host gets slashed). --allow-plaintext-sessions is for local tests only."
            );
        }
        for _ in 0..3 {
            warn!(
                "!!! --allow-plaintext-sessions: GUARD sessions over PLAINTEXT. An on-path attacker can \
                 hijack the host's SessionRequest and burn its slots. LOCAL TESTS ONLY !!!"
            );
        }
    }

    if args.session_log.is_some() && args.drand_url.is_none() {
        anyhow::bail!(
            "--session-log needs --drand-url (session label v1.2: each admission takes the latest \
             drand round; local demos: run drand-local and pass --drand-url http://127.0.0.1:8081)"
        );
    }

    let guard = match (&args.session_log, &args.session_rpc) {
        (Some(path), Some(rpc)) => {
            let url = args.drand_url.as_deref().expect("checked above");
            let pinned = args
                .drand_chain
                .as_deref()
                .map(ChainInfo::from_file)
                .transpose()?;
            let pinned_given = pinned.is_some();
            let mut drand = DrandClient::connect(url, pinned)
                .await
                .with_context(|| format!("--drand-url {url}"))?;
            if let Some(secs) = args.drand_max_age_secs {
                drand = drand.with_max_age(Duration::from_secs(secs));
            }
            if !pinned_given {
                for _ in 0..3 {
                    warn!(
                        "!!! drand chain NOT PINNED (no --drand-chain): trusting whatever {url}/info serves \
                         (chain {} key {}). Whoever controls that endpoint picks the beacon. Pin the chain's \
                         /info JSON with --drand-chain !!!",
                        drand.info.hash, drand.info.public_key
                    );
                }
            }
            if drand.info.is_local_test_beacon() {
                if !args.allow_test_beacon {
                    anyhow::bail!(
                        "the drand chain at {url} is the public local test beacon (drand-local's default \
                         key, seed 0x44..44): anyone can sign its rounds, so they prove nothing about time. \
                         --allow-test-beacon is for tests and demos only"
                    );
                }
                warn!("--allow-test-beacon: admitting on the PUBLIC local test beacon (tests and demos only)");
            }
            info!(
                "drand rounds older than {} s are refused ({})",
                drand.max_age().as_secs(),
                match args.drand_max_age_secs {
                    Some(_) => "--drand-max-age-secs",
                    None => "default: 2 periods",
                }
            );
            use ai_passport::session_label::BeaconSource;
            let latest = drand
                .latest()
                .await
                .with_context(|| format!("first drand round from {url}"))?;
            info!(
                "drand chain {} (period {} s) via {url}: latest round {} verified",
                drand.info.hash, drand.info.period, latest.round
            );
            let signer = SessionSigner::new(&policy.signing_key)?;
            let chain = RpcChainView::new(rpc)?;
            let chain_id = chain
                .chain_id()
                .await
                .with_context(|| format!("--session-rpc {rpc}"))?;
            let log = SessionLog::open(path, signer.address)?;
            info!(
                "session log {} ({} started label(s)), chain {chain_id} via {rpc}, SessionStart signer 0x{}",
                path.display(),
                log.len(),
                to_hex(&signer.address)
            );
            let mut adm = Admission::new(
                Arc::new(log),
                Arc::new(signer),
                Arc::new(chain),
                chain_id,
                Arc::new(drand),
            )
            .with_policy_ttl(Duration::from_millis(args.session_policy_ttl_ms))
            .with_preamble_timeout(Duration::from_millis(args.handshake_timeout_ms))
            .with_peer_inflight(args.session_peer_inflight)
            .with_max_step_gap(Some(args.max_step_gap_secs).filter(|g| *g > 0));
            if !args.witnesses.is_empty() {
                let mut eps = std::collections::HashMap::new();
                for w in &args.witnesses {
                    let (a, u) = WitnessClient::parse_endpoint(w)?;
                    info!("witness 0x{} at {u}", to_hex(&a));
                    eps.insert(a, u);
                }
                adm = adm.with_witnesses(Arc::new(WitnessClient::new(
                    eps,
                    Duration::from_millis(args.witness_timeout_ms),
                )?));
            }
            if args.insecure_skip_witness_quorum {
                for _ in 0..3 {
                    warn!(
                        "!!! --insecure-skip-witness-quorum: this notary admits sessions WITHOUT the \
                         accounts' witness quorum (a misbehaving notary, for demos) !!!"
                    );
                }
                adm = adm.with_insecure_skip_witness_quorum();
            }
            Some(Arc::new(adm))
        }
        _ => None,
    };

    // M1: the accounts this notary serves (and reserves connections for).
    let accounts = match &guard {
        Some(adm) => Arc::new(Accounts::from_args(&args, adm.chain_id)?),
        None => Arc::new(Accounts::default()),
    };

    // Audit N7-B: the feeds' connections have their own cap (in all and per
    // IP) and timeouts, and the descriptor limit must hold the notary's
    // places, the feeds' and a margin, so no number of feed sockets can
    // leave a host's connection without a descriptor.
    let feeds = feedgate::FeedGate::new(
        args.feed_max_connections as usize,
        args.feed_max_connections_per_ip as usize,
    );
    let need = args.max_connections as u64
        + (accounts.listed.len() * (doors::RESERVE_PER_ACCOUNT + doors::WAITING_PER_ACCOUNT))
            as u64
        + if args.session_feed.is_some() || args.receipt_feed.is_some() {
            feeds.max() as u64
        } else {
            0
        }
        + feedgate::FD_MARGIN;
    let nofile = feedgate::ensure_fd_budget(need)?;
    info!(
        "file descriptors: {need} needed ({} notary connections, {} feed connections, {} own), limit {nofile}",
        args.max_connections as usize
            + accounts.listed.len() * (doors::RESERVE_PER_ACCOUNT + doors::WAITING_PER_ACCOUNT),
        feeds.max(),
        feedgate::FD_MARGIN
    );

    if let (Some(addr), Some(adm)) = (&args.session_feed, &guard) {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("--session-feed {addr}"))?;
        info!("session feed on http://{}", listener.local_addr()?);
        let app = feed::router(adm.clone());
        let listener = feedgate::FeedListener::new(listener, feeds.clone(), "session feed");
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                error!("session feed stopped: {e}");
            }
        });
    }

    if let (Some(addr), Some(cache)) = (&args.receipt_feed, &policy.replay_cache) {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("--receipt-feed {addr}"))?;
        info!("receipt feed on http://{}", listener.local_addr()?);
        let app = receipts::router(cache.clone());
        let listener = feedgate::FeedListener::new(listener, feeds.clone(), "receipt feed");
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                error!("receipt feed stopped: {e}");
            }
        });
    }

    let acceptor = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Some(tls_acceptor(cert, key)?),
        _ => None,
    };

    let listener = TcpListener::bind((args.listen.as_str(), args.port)).await?;
    info!(
        "notary listening on {}:{} (tls: {}, sig: {:?}, pubkey: 0x{})",
        args.listen,
        args.port,
        acceptor.is_some(),
        args.sig_alg,
        to_hex(&pubkey)
    );

    // The only admission point for GUARD slots: nothing a client does may
    // end this loop. Accept errors (EMFILE, ECONNABORTED, ...) are logged and
    // retried after a pause; connections past --max-connections (or past
    // --max-connections-per-ip for one IP) are closed at once, unless they
    // come from a listed account's host's address and one of its waiting
    // places is free; each listed account's verified host has 2 reserved
    // connections (`doors`); a TLS handshake or GUARD preamble slower than
    // --handshake-timeout-ms is dropped.
    let doors = Doors::new(
        args.max_connections as usize,
        args.max_connections_per_ip as usize,
        accounts.listed.iter().map(|(a, h)| (*a, h.clone())),
    );
    let reserved = doors.reserved_total();
    let handshake_timeout = Duration::from_millis(args.handshake_timeout_ms);
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                error!(
                    "accept failed: {e}; retrying in {} ms",
                    ACCEPT_BACKOFF.as_millis()
                );
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        let pass = match doors.enter(peer.ip()) {
            Ok(p) => p,
            Err(Closed::Full | Closed::NoReserve | Closed::NotHome) => {
                warn!(
                    "connection limit ({} shared, {reserved} reserved for listed accounts) reached: closing {peer}",
                    args.max_connections
                );
                drop(tcp);
                continue;
            }
            Err(Closed::PerIp) => {
                warn!(
                    "per-IP connection limit ({}) reached: closing {peer}",
                    args.max_connections_per_ip
                );
                drop(tcp);
                continue;
            }
        };
        if pass.waiting() {
            info!("{peer} waits on a listed account's place (the shared part is full)");
        }
        if let Err(e) = tcp.set_nodelay(true) {
            warn!("set_nodelay for {peer}: {e}");
        }
        let policy = policy.clone();
        let acceptor = acceptor.clone();
        let guard = guard.clone();
        let accounts = accounts.clone();
        tokio::spawn(async move {
            info!("notarization started for {peer}");
            let peer = peer.to_string();
            let conn = Conn {
                policy: &policy,
                guard: guard.as_ref(),
                peer: &peer,
                timeout: handshake_timeout,
                accounts: &accounts,
                pass,
            };
            let res = async move {
                match acceptor {
                    Some(acceptor) => {
                        match tokio::time::timeout(handshake_timeout, acceptor.accept(tcp)).await {
                            Ok(Ok(tls)) => conn.run(tls).await,
                            Ok(Err(e)) => Err(e.into()),
                            Err(_) => Err(anyhow::anyhow!(
                                "TLS handshake timed out after {} ms",
                                handshake_timeout.as_millis()
                            )),
                        }
                    }
                    None => conn.run(tcp).await,
                }
            }
            .await;
            match res {
                Ok(()) => info!("notarization finished for {peer}"),
                Err(e) => error!("notarization failed for {peer}: {e:#}"),
            }
        });
    }
}

/// One accepted connection, after the door.
struct Conn<'a> {
    policy: &'a NotaryPolicy,
    guard: Option<&'a Arc<Admission>>,
    peer: &'a str,
    timeout: Duration,
    accounts: &'a Accounts,
    /// Its place (shared, waiting or reserved), held until it ends.
    pass: Pass,
}

impl Conn<'_> {
    /// With `--session-log`: the request's account must be listed (else it
    /// is refused before admission: nothing logged, nothing reserved); a
    /// request verified as signed by a listed account's session host moves
    /// to the account's reserve before it is admitted ([`Pass::identify`];
    /// nothing moves it afterwards, so an admitted step gets its reply). A
    /// connection on a waiting place that does not get there is refused.
    async fn run<T>(self, mut io: T) -> Result<()>
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin + 'static,
    {
        let Some(adm) = self.guard else {
            return serve(io.compat(), self.policy, None, self.peer, self.timeout).await;
        };
        let mut pass = self.pass;
        let pre = peek::read(&mut io, self.timeout).await?;
        let refusal = match &pre.request {
            // Not a GUARD request: the admission refuses it, logging nothing.
            None if !pass.waiting() => None,
            None => Some("a connection on a listed account's waiting place must send its host's GRD1 or GRD5 request".to_string()),
            Some(r) => {
                let account = r.account();
                if !self.accounts.serves(&account) {
                    Some(format!(
                        "account {}:0x{} is not served by this notary (it serves only the accounts its operator lists)",
                        account.0,
                        to_hex(&account.1)
                    ))
                } else {
                    let new_slot = matches!(r, Request::Session(_));
                    // A new slot's address and full-reserve checks need no
                    // chain read: they run first, whatever the read then
                    // gives (audit N8-1).
                    let first = if new_slot {
                        pass.may_start(&account)
                    } else {
                        Ok(())
                    };
                    match first {
                        Err(why) => refuse_new_slot(adm, r, &account, why),
                        Ok(()) => match verified(adm, self.peer, r).await {
                            Verdict::Host => match pass.identify(&account, new_slot) {
                                Ok(()) => {
                                    if pass.reserved() {
                                        info!(
                                            "{} takes a reserved connection of {}:0x{}",
                                            self.peer,
                                            account.0,
                                            to_hex(&account.1)
                                        );
                                    }
                                    None
                                }
                                Err(why) if new_slot => refuse_new_slot(adm, r, &account, why),
                                Err(_) => Some(
                                    "the account's reserved connections are all in use; retry"
                                        .to_string(),
                                ),
                            },
                            // The chain read failed (the RPC, the policy
                            // pool, or this address's own admissions in
                            // progress, which a stranger controls): refused,
                            // never sent on to the shared part, where the
                            // checks above would not be made again (N8-1).
                            Verdict::Unknown(e) => Some(format!(
                                "the session policy of {}:0x{} could not be read from chain ({e}); retry",
                                account.0,
                                to_hex(&account.1)
                            )),
                            Verdict::NotHost if pass.waiting() => Some(
                                "a connection on a listed account's waiting place needs a request verified as its host's; retry"
                                    .to_string(),
                            ),
                            // Not its host's (a stranger's key, a bad
                            // signature, expired): on the shared part the
                            // admission decides, and refuses it with its
                            // reason.
                            Verdict::NotHost => None,
                        },
                    }
                }
            }
        };
        if let Some(why) = refusal {
            warn!("{why}: refusing {}", self.peer);
            peek::refuse_session(&mut io, &why).await.ok();
            anyhow::bail!("{why}");
        }
        let res = serve(
            peek::Prefixed::new(pre.bytes, io).compat(),
            self.policy,
            Some(adm),
            self.peer,
            self.timeout,
        )
        .await;
        drop(pass);
        res
    }
}

/// A `GRD1` whose label is already in the log.
fn started(adm: &Admission, r: &Request) -> bool {
    match r {
        Request::Session(r) => adm.log.get(&r.label()).is_some(),
        Request::Step(_) => false,
    }
}

/// A new slot that may not start here (`why`, from the doors): refused
/// before admission, unless its label is already started, which the
/// admission refuses itself ("already started").
fn refuse_new_slot(adm: &Admission, r: &Request, account: &Account, why: Closed) -> Option<String> {
    match why {
        _ if started(adm, r) => None,
        Closed::NotHome => Some(format!(
            "a new slot of {}:0x{} is accepted only from the host address its operator listed",
            account.0,
            to_hex(&account.1)
        )),
        _ => Some(format!(
            "a new slot of {}:0x{} is refused: both of its reserved connections are held by \
             running sessions (no place for its next steps); retry when one ends",
            account.0,
            to_hex(&account.1)
        )),
    }
}

/// What the notary can tell of a request before admitting it.
enum Verdict {
    /// Signed by its account's session host.
    Host,
    /// Not (or not fresh, or not for this notary's chain).
    NotHost,
    /// The chain read that would tell failed.
    Unknown(Refusal),
}

/// Whether `r` is signed by its account's session host, as far as the
/// notary can tell before admitting it: this notary's chain, the expiry
/// window, the signature, and the host: `sessionPolicy()` read from chain
/// for a new slot (`GRD1`; under admission's own bounds on chain reads:
/// per peer, the policy pool and its cache, audit N7-C), the host of the
/// slot's logged start for a later step (`GRD5`). A failed chain read is
/// [`Verdict::Unknown`], never "not the host" (audit N8-1). The admission
/// checks all of it again.
async fn verified(adm: &Admission, peer: &str, r: &Request) -> Verdict {
    let now = ai_passport::session_label::unix_now();
    let fresh = |chain_id: u64, expiry: u64| {
        chain_id == adm.chain_id && expiry >= now && expiry <= now + MAX_EXPIRY_AHEAD
    };
    let host = |yes: bool| if yes { Verdict::Host } else { Verdict::NotHost };
    match r {
        Request::Session(r) => {
            if !fresh(r.chain_id, r.expiry) || r.verify_signature().is_err() {
                return Verdict::NotHost;
            }
            match adm.session_host(&r.account, peer).await {
                Ok(h) => host(h == Some(r.host)),
                Err(e) => Verdict::Unknown(e),
            }
        }
        Request::Step(r) => host(
            fresh(r.chain_id, r.expiry)
                && r.verify_signature().is_ok()
                && adm
                    .log
                    .get(&r.label())
                    .is_some_and(|s| s.started.host == r.host),
        ),
    }
}

/// The accounts this notary serves (M1).
#[derive(Default)]
struct Accounts {
    /// With its host's listed addresses (empty: learned).
    listed: HashMap<Account, Vec<IpAddr>>,
    /// `--open-to-all-accounts-insecure`.
    open: bool,
}

impl Accounts {
    fn serves(&self, a: &Account) -> bool {
        self.open || self.listed.contains_key(a)
    }

    fn from_args(args: &Args, chain_id: u64) -> Result<Self> {
        let mut entries: Vec<(String, String)> = Vec::new();
        if let Some(path) = &args.allow_accounts {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("--allow-accounts {}", path.display()))?;
            for (i, line) in text.lines().enumerate() {
                let line = line.split('#').next().unwrap_or("").trim();
                if !line.is_empty() {
                    entries.push((format!("{}:{}", path.display(), i + 1), line.to_string()));
                }
            }
        }
        for a in &args.allow_account {
            entries.push(("--allow-account".into(), a.trim().to_string()));
        }
        let mut listed: HashMap<Account, Vec<IpAddr>> = HashMap::new();
        for (at, e) in entries {
            let (a, hosts) = parse_entry(&e).with_context(|| format!("{at}: {e:?}"))?;
            if a.0 != chain_id {
                warn!(
                    "{at}: {e} is for chain {}, this notary's chain is {chain_id}: it is never served",
                    a.0
                );
                continue;
            }
            let h = listed.entry(a).or_default();
            for ip in hosts {
                if !h.contains(&ip) {
                    h.push(ip);
                }
            }
        }
        let fixed = listed.values().filter(|h| !h.is_empty()).count();
        let open = args.open_to_all_accounts_insecure;
        if open {
            for _ in 0..3 {
                warn!(
                    "!!! --open-to-all-accounts-insecure: serving EVERY account. Unlisted accounts have no \
                     reserved connections: strangers' sockets can shut out their running slots' next steps. \
                     DEMOS AND TESTS ONLY !!!"
                );
            }
        } else if listed.is_empty() {
            for _ in 0..3 {
                warn!(
                    "!!! no account is listed (--allow-accounts / --allow-account): every GUARD session is \
                     refused !!!"
                );
            }
        }
        info!(
            "serving {} listed account(s){}, {} reserved connections each; {fixed} with a listed host \
             address (fixed; the others' are learned and forgotten on restart)",
            listed.len(),
            if open {
                " and every other account"
            } else {
                " only"
            },
            doors::RESERVE_PER_ACCOUNT
        );
        Ok(Self { listed, open })
    }
}

/// An allow-list entry: `chainId:0xaccount`, optionally with its host's
/// address as `chainId:0xaccount@IP` and/or `host=IP` after it (repeatable,
/// separated by spaces): `31337:0xab..cd host=203.0.113.7`.
fn parse_entry(s: &str) -> Result<(Account, Vec<IpAddr>)> {
    let mut words = s.split_whitespace();
    let first = words.next().context("expected chainId:0xaccount")?;
    let (acct, at) = match first.split_once('@') {
        Some((a, ip)) => (a, Some(ip)),
        None => (first, None),
    };
    let account = parse_account(acct)?;
    let mut hosts = Vec::new();
    let mut add = |ip: &str| -> Result<()> {
        let ip: IpAddr = ip
            .parse()
            .with_context(|| format!("host address {ip:?} (an IP address)"))?;
        hosts.push(ip.to_canonical());
        Ok(())
    };
    if let Some(ip) = at {
        add(ip)?;
    }
    for w in words {
        match w.strip_prefix("host=") {
            Some(ip) => add(ip)?,
            None => anyhow::bail!("unexpected {w:?} (expected host=IP)"),
        }
    }
    Ok((account, hosts))
}

/// `chainId:0xaccount`.
fn parse_account(s: &str) -> Result<Account> {
    let (c, a) = s.split_once(':').context("expected chainId:0xaccount")?;
    let chain_id = c.trim().parse::<u64>().context("chainId")?;
    Ok((chain_id, parse_address(a.trim())?))
}

/// With `--session-log`, admit the GRD1 label first (its start, drand round
/// and client random are logged and on the feed before the reply), then run
/// the session with the client random enforced and attest it
/// (`guard.session.v2`).
///
/// Without it (v1.4 and plain TLSNotary): a `GRD4` host-use preamble, if the
/// stream starts with one (required with --replay-cache), is read and
/// verified within `preamble_timeout`; the session then runs with the host's
/// client random and, with the cache, a receipt.
async fn serve<S: ai_passport::notary::NotaryIo>(
    mut io: S,
    policy: &NotaryPolicy,
    guard: Option<&Arc<Admission>>,
    peer: &str,
    preamble_timeout: Duration,
) -> Result<()> {
    if guard.is_none() {
        let cache = policy.replay_cache.as_deref();
        // A HostUse names the notary it is for: this notary's address.
        let me = SessionSigner::new(&policy.signing_key)?.address;
        let (io, host_use) = tokio::time::timeout(
            preamble_timeout,
            ai_passport::replay::accept_host_use(io, cache, &me),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "no session start within {} ms",
                preamble_timeout.as_millis()
            )
        })??;
        if let Some(u) = &host_use {
            info!(
                "host use for {peer}: {} host 0x{} clientRandom 0x{}",
                u.host_use.label(),
                to_hex(&u.host_use.host),
                to_hex(&u.client_random)
            );
        }
        return notarize(io, policy, None, host_use).await;
    }
    let adm = guard.expect("handled above");
    // Only reading the preamble is under a timeout (inside serve_guard,
    // --handshake-timeout-ms). GRD1: step 0 (v1.3); GRD5: a later step of
    // an admitted slot (v1.5).
    let admitted = adm.serve_guard(&mut io, peer).await?;
    let e = admitted.start.checked_entropy()?;
    match &admitted.step {
        None => info!(
            "session admitted for {peer}: {} drandRound {} clientRandom 0x{}",
            admitted.start.started,
            e.drand_round,
            to_hex(&e.client_random)
        ),
        Some(s) => info!(
            "step {} of {} admitted for {peer}: prevAttestation 0x{} clientRandom 0x{}",
            s.step,
            s.label,
            to_hex(&s.prev_attestation),
            to_hex(&s.client_random)
        ),
    }
    notarize_guard(io, policy, &admitted, Some(adm.log.clone())).await
}

/// The v1.4 receipt feed: the notary's signed ClientRandomUsed receipts.
mod receipts {
    use super::*;
    use ai_passport::replay::ReplayCache;
    use axum::extract::{Path, State};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    use axum::{Json, Router};

    pub fn router(cache: Arc<ReplayCache>) -> Router {
        Router::new()
            .route("/v1/client-random/{cr}", get(one))
            .route("/v1/receipts/{chain_id}/{account}/{slot}", get(label))
            .layer(tower_http::timeout::TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                FEED_TIMEOUT,
            ))
            .with_state(cache)
    }

    fn bad(msg: String) -> Response {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": msg})),
        )
            .into_response()
    }

    async fn one(State(c): State<Arc<ReplayCache>>, Path(cr): Path<String>) -> Response {
        let Ok(b) = hex::decode(cr.trim_start_matches("0x")) else {
            return bad("client random: hex".into());
        };
        let Ok(cr) = <[u8; 32]>::try_from(b) else {
            return bad("client random: 32 bytes".into());
        };
        match c.receipt(&cr) {
            Some(r) => Json(r).into_response(),
            None => (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "no receipt", "seen": c.contains(&cr)})),
            )
                .into_response(),
        }
    }

    async fn label(
        State(c): State<Arc<ReplayCache>>,
        Path((ch, a, n)): Path<(String, String, String)>,
    ) -> Response {
        let l: SessionLabel = match format!("{ch}:{a}:{n}").parse() {
            Ok(l) => l,
            Err(e) => return bad(format!("{e:#}")),
        };
        Json(serde_json::json!({"receipts": c.receipts_for((l.chain_id, l.account, l.slot))}))
            .into_response()
    }
}

/// The public feed of session starts (spec v1.1 D).
mod feed {
    use super::*;
    use axum::extract::{Path, Query, State};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    use axum::{Json, Router};
    use std::collections::HashMap;
    use tokio::sync::Semaphore;

    #[derive(Clone)]
    pub struct Feed {
        adm: Arc<Admission>,
        slots: Arc<Semaphore>,
    }

    type St = State<Feed>;

    pub fn router(adm: Arc<Admission>) -> Router {
        Router::new()
            .route("/sessions", get(list))
            .route("/sessions/{chain_id}/{account}/{slot}", get(one))
            .route("/sessions/{chain_id}/{account}/{slot}/steps", get(steps))
            .route("/stats", get(stats))
            .layer(tower_http::timeout::TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                FEED_TIMEOUT,
            ))
            .with_state(Feed {
                adm,
                slots: Arc::new(Semaphore::new(FEED_CONCURRENCY)),
            })
    }

    fn busy() -> Response {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "feed busy, retry"})),
        )
            .into_response()
    }

    fn bad(msg: String) -> Response {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": msg})),
        )
            .into_response()
    }

    /// GET /sessions?chainId=..&account=0x..[&fromSlot=..][&limit=..], newest
    /// last, at most limit (default and cap 1000): without fromSlot the
    /// NEWEST `limit` starts; with fromSlot the oldest `limit` starts with
    /// slot >= fromSlot (page forward with fromSlot = last slot + 1).
    async fn list(State(f): St, Query(q): Query<HashMap<String, String>>) -> Response {
        let Ok(_permit) = f.slots.try_acquire() else {
            return busy();
        };
        let chain_id = match q.get("chainId").map(|c| c.parse::<u64>()) {
            Some(Ok(c)) => c,
            _ => return bad("chainId (u64) is required".into()),
        };
        let account = match q.get("account").map(|a| parse_address(a)) {
            Some(Ok(a)) => a,
            Some(Err(e)) => return bad(format!("{e:#}")),
            None => return bad("account is required".into()),
        };
        let from_slot = match q.get("fromSlot").map(|v| v.parse::<u64>()) {
            None => None,
            Some(Ok(v)) => Some(v),
            Some(Err(_)) => return bad("fromSlot must be a u64".into()),
        };
        let limit = match q.get("limit").map(|v| v.parse::<usize>()) {
            None => FEED_MAX_LIMIT,
            Some(Ok(v)) if (1..=FEED_MAX_LIMIT).contains(&v) => v,
            _ => return bad(format!("limit must be 1..={FEED_MAX_LIMIT}")),
        };
        // The log's index is behind an RwLock that admissions hold only to
        // insert (never across their fsync), and the result is capped.
        Json(f.adm.log.starts_for(chain_id, &account, from_slot, limit)).into_response()
    }

    /// GET /sessions/<chainId>/<account>/<slot> -> the start, or 404.
    async fn one(State(f): St, Path((c, a, n)): Path<(String, String, String)>) -> Response {
        let Ok(_permit) = f.slots.try_acquire() else {
            return busy();
        };
        let label: SessionLabel = match format!("{c}:{a}:{n}").parse() {
            Ok(l) => l,
            Err(e) => return bad(format!("{e:#}")),
        };
        match f.adm.log.get(&label) {
            Some(s) => Json(s).into_response(),
            None => (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "not started"})),
            )
                .into_response(),
        }
    }

    /// GET /sessions/<chainId>/<account>/<slot>/steps -> session label
    /// v1.5: {"steps": [StepStart, ..] (steps 1.., in order),
    /// "attestations": [{"step", "attestation"}, ..]} (hash of the attestation
    /// signed for each step, 0 = the v1.3 session), or 404 if not started.
    async fn steps(State(f): St, Path((c, a, n)): Path<(String, String, String)>) -> Response {
        let Ok(_permit) = f.slots.try_acquire() else {
            return busy();
        };
        let label: SessionLabel = match format!("{c}:{a}:{n}").parse() {
            Ok(l) => l,
            Err(e) => return bad(format!("{e:#}")),
        };
        if f.adm.log.get(&label).is_none() {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "not started"})),
            )
                .into_response();
        }
        let steps = f.adm.log.steps(&label);
        let attestations: Vec<_> = (0..=steps.len() as u32)
            .filter_map(|s| {
                f.adm.log.attestation(&label, s).map(
                    |h| serde_json::json!({"step": s, "attestation": format!("0x{}", to_hex(&h))}),
                )
            })
            .collect();
        Json(serde_json::json!({"steps": steps, "attestations": attestations})).into_response()
    }

    /// GET /stats -> {"chainId", "notary", "starts", "refused",
    /// "drandMaxAgeSecs"}: the last is the round-age bound admissions use
    /// (--drand-max-age-secs or 2 periods), for the provers' time budget.
    async fn stats(State(f): St) -> Response {
        let adm = &f.adm;
        Json(serde_json::json!({
            "chainId": adm.chain_id,
            "notary": format!("0x{}", to_hex(&adm.signer.address)),
            "starts": adm.log.len(),
            "refused": adm.refused(),
            "drandMaxAgeSecs": adm.beacon.max_age().map(|d| d.as_secs()),
        }))
        .into_response()
    }
}

/// Parses --max-streams: at least the mux default (512), at most what tlsn's
/// receive window allows.
fn parse_max_streams(value: &str) -> Result<usize, String> {
    let streams: usize = value.parse().map_err(|e| format!("{e}"))?;
    if !(MIN_MAX_STREAMS..=MAX_STREAMS_LIMIT).contains(&streams) {
        return Err(format!(
            "{streams} is not in {MIN_MAX_STREAMS}..={MAX_STREAMS_LIMIT}"
        ));
    }
    Ok(streams)
}

fn tls_acceptor(cert: &PathBuf, key: &PathBuf) -> Result<TlsAcceptor> {
    let certs = rustls_pemfile::certs(&mut std::fs::read(cert)?.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .context("parsing TLS certificate")?;
    let key = rustls_pemfile::private_key(&mut std::fs::read(key)?.as_slice())?
        .context("no private key in TLS key file")?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("aws-lc-rs supports the default TLS versions")
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0x00000000000000000000000000000000000A11CE";

    #[test]
    fn allow_list_entries() {
        let (a, h) = parse_entry(&format!("31337:{A}")).unwrap();
        assert_eq!(a.0, 31337);
        assert!(h.is_empty(), "the old form: learned");
        let (_, h) = parse_entry(&format!("31337:{A} host=203.0.113.7")).unwrap();
        assert_eq!(h, vec!["203.0.113.7".parse::<IpAddr>().unwrap()]);
        let (_, h) = parse_entry(&format!("31337:{A}@10.0.0.5  host=2001:db8::1")).unwrap();
        assert_eq!(h.len(), 2);
        let (_, h) = parse_entry(&format!("31337:{A}@::ffff:10.0.0.5")).unwrap();
        assert_eq!(h, vec!["10.0.0.5".parse::<IpAddr>().unwrap()]);
        for bad in [
            format!("31337:{A} host=example.com"),
            format!("31337:{A}@"),
            format!("31337:{A} 10.0.0.5"),
            "31337:not-an-address host=10.0.0.5".to_string(),
        ] {
            assert!(parse_entry(&bad).is_err(), "{bad}");
        }
    }
}
