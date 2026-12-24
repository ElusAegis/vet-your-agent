//! Notary-side admission of a GRD1 preamble (spec v1.1 B, v1.2 I).
//!
//! Order: read the preamble (the only step under [`PREAMBLE_TIMEOUT`]);
//! check the chainId, expiry window and the host's signature; refuse a label
//! that is already started; read the account's `sessionPolicy()` and refuse
//! unless sessionNotary == this notary and sessionHost == host; only then
//! read `paused()` == false and `nextSlot()` == slot; then take the latest
//! drand round (verified, cached per period) and a fresh nonce; then
//! check-and-insert in the log (startedAt taken and the client random derived
//! under the log's lock, refused if [`ADMIT_DEADLINE`] has passed since the
//! preamble was read or if the round is then older than the beacon's
//! max age), sign and reply. Every refusal leaves the log untouched
//! (no I/O) and the slot unconsumed; it only bumps an in-memory counter.
//!
//! RPC cost of unauthenticated input. Anyone can sign a SessionRequest with
//! a key of their own, so the signature check alone does not stop strangers
//! from making the notary read the chain. Hence: `sessionPolicy()` is read
//! first and a wrong host is refused before `paused()` / `nextSlot()`; the
//! policy is cached per account for [`POLICY_TTL`] (also "not a
//! GuardAccount"), so repeated requests for one account cost no RPC; and all
//! admission RPC is bounded, in two separate pools ([`RPC_CONCURRENCY`] in
//! flight each; a request that waits longer than [`RPC_QUEUE_TIMEOUT`] is
//! refused as "notary busy", without consuming anything): policy reads,
//! which anyone can cause, and slot-state reads, which only a request signed
//! by the account's sessionHost reaches. Strangers flooding policy reads
//! cannot starve a host whose policy is cached. On top, each peer IP may have
//! at most [`PEER_MAX_INFLIGHT`] admissions past the in-memory checks ("too many
//! admissions from your address"). One admission reads `eth_blockNumber` once
//! and makes every `eth_call` at that block.
//!
//! v1.3 attempt order: with a witness policy, each attempt's `startedAt` is
//! `max(clock, the label's last attempt + 1)`, logged before the witness
//! request is signed ([`SessionLog::attempt`]), so an earlier failed attempt
//! never looks later than the start on a witness feed (recount evidence)
//! however the clock steps. One notary key = one process (and one log).
//!
//! Stale-cache stranding (by design, bounded by [`POLICY_TTL`], the notary's
//! `--session-policy-ttl-ms`): a cached policy may be up to that old. A root
//! that replaces its sessionHost has the OLD host still admitted, and the NEW
//! host refused ("is not the account's sessionHost"), for up to that long; a
//! root that points sessionNotary at this notary (or deploys the account) is
//! refused ("not this notary" / "not a GuardAccount") for up to that long.
//! Such refusals consume nothing: retry after the TTL. A root rotating a
//! compromised host key should pause the account (the pause is read live, not
//! cached) until the TTL has passed.

use super::chain::{SessionPolicy, SlotState};
use super::drand::BeaconSource;
use super::log::StepError;
use super::step::{reply_step_err, reply_step_ok, GuardAdmitted, StepRequest, STEP_MAGIC};
use super::witness::{WitnessClient, WitnessPolicy, WitnessRequest};
use super::{
    hex0x, read_frame, unix_now, write_frame, AdmitError, AdmitInput, ChainView, Reply, SessionLog,
    SessionRequest, SessionSigner, SessionStart, ADMIT_DEADLINE, ALREADY_STARTED, MAGIC,
    MAX_EXPIRY_AHEAD,
};
use anyhow::{anyhow, bail, Context, Result};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// How long a client may take to send its GRD1 preamble.
pub const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long an account's `sessionPolicy()` (or its absence) is cached.
pub const POLICY_TTL: Duration = Duration::from_secs(3);
/// Admissions reading the chain at once (all accounts together).
pub const RPC_CONCURRENCY: usize = 16;
/// How long an admission may wait for an RPC slot before it is refused.
pub const RPC_QUEUE_TIMEOUT: Duration = Duration::from_secs(5);
/// Policy cache entries kept at most (expired entries are dropped first).
const POLICY_CACHE_MAX: usize = 10_000;
/// Admissions in progress per peer IP.
pub const PEER_MAX_INFLIGHT: usize = 4;
/// Refusal text when the admission passed [`ADMIT_DEADLINE`].
pub const TOO_LATE: &str = "notary admission too slow, retry";

type PolicyEntry = (Instant, Option<SessionPolicy>, Option<WitnessPolicy>);
type LabelKey = (u64, [u8; 20], u64);

/// Why a preamble was refused. None of these consume the slot.
#[derive(Debug)]
pub enum Refusal {
    /// Malformed, unauthenticated or not allowed by the account.
    Invalid(String),
    /// The label was already started (at the given time).
    AlreadyStarted(u64),
    /// The chain could not be read.
    Chain(anyhow::Error),
    /// Too many admissions are reading the chain.
    Busy,
    /// Too many admissions from this peer at once.
    PeerBusy,
    /// The drand beacon could not be read or verified.
    Beacon(anyhow::Error),
    /// Past [`ADMIT_DEADLINE`] before the insert, or the drand round older
    /// than the beacon's max age at `startedAt`.
    TooLate,
    /// The log could not be written (nothing admitted).
    Internal(anyhow::Error),
    /// v1.3: fewer than `k` witnesses acked with count 1 (nothing admitted;
    /// the witnesses that answered have counted the request).
    NoQuorum(String),
    /// v1.3: an admission for the label is collecting witness acks.
    InProgress,
}

impl Refusal {
    /// Text sent to the prover.
    pub fn reply_text(&self) -> String {
        match self {
            Refusal::Invalid(s) => s.clone(),
            Refusal::AlreadyStarted(_) => ALREADY_STARTED.into(),
            Refusal::Chain(_) => "notary cannot read the account on-chain".into(),
            Refusal::Busy => "notary busy, retry".into(),
            Refusal::PeerBusy => "too many admissions from your address, retry".into(),
            Refusal::Beacon(_) => "notary cannot read the drand beacon, retry".into(),
            Refusal::TooLate => TOO_LATE.into(),
            Refusal::Internal(_) => "notary session log unavailable".into(),
            Refusal::NoQuorum(s) => s.clone(),
            Refusal::InProgress => format!("{ALREADY_STARTED} (admission in progress)"),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Invalid(s) => write!(f, "{s}"),
            Refusal::AlreadyStarted(t) => write!(f, "{ALREADY_STARTED} (at {t})"),
            Refusal::Chain(e) => write!(f, "chain view: {e:#}"),
            Refusal::Busy => write!(f, "admission RPC queue full"),
            Refusal::PeerBusy => write!(f, "peer has {PEER_MAX_INFLIGHT} admissions in progress"),
            Refusal::Beacon(e) => write!(f, "drand: {e:#}"),
            Refusal::TooLate => write!(
                f,
                "past the {} s admission deadline, or the drand round too old at startedAt",
                ADMIT_DEADLINE.as_secs()
            ),
            Refusal::Internal(e) => write!(f, "session log: {e:#}"),
            Refusal::NoQuorum(s) => write!(f, "{s}"),
            Refusal::InProgress => write!(f, "admission in progress for the label"),
        }
    }
}

/// Everything the notary needs to admit sessions.
pub struct Admission {
    pub log: Arc<SessionLog>,
    pub signer: Arc<SessionSigner>,
    pub chain: Arc<dyn ChainView>,
    /// The chain behind `chain` (labels for other chains are refused).
    pub chain_id: u64,
    /// The drand beacon every admission takes its round from.
    pub beacon: Arc<dyn BeaconSource>,
    refused: AtomicU64,
    /// Policy reads (anyone can cause them).
    policy_slots: Semaphore,
    /// Slot-state reads (only for requests signed by the account's host).
    slot_slots: Semaphore,
    /// Admissions in progress per peer IP.
    peers: Mutex<HashMap<String, usize>>,
    peer_inflight: usize,
    admit_deadline: Duration,
    preamble_timeout: Duration,
    /// Audit B10: `admittedAt(s) - admittedAt(s-1)` bound, s (None: none).
    max_step_gap: Option<u64>,
    policy_ttl: Duration,
    policies: Mutex<HashMap<[u8; 20], PolicyEntry>>,
    /// Source of `startedAt` (read under the log's lock; v1.3: before the
    /// witnesses are asked).
    clock: fn() -> u64,
    /// v1.3: the witnesses this notary can reach (`--witness ADDR=URL`).
    witnesses: Option<Arc<WitnessClient>>,
    /// TESTS AND DEMOS ONLY: admit without a witness quorum even when the
    /// account requires one (a misbehaving notary).
    skip_witness_quorum: bool,
    /// v1.3: labels whose admission is collecting witness acks.
    pending: Mutex<HashSet<LabelKey>>,
}

impl Admission {
    pub fn new(
        log: Arc<SessionLog>,
        signer: Arc<SessionSigner>,
        chain: Arc<dyn ChainView>,
        chain_id: u64,
        beacon: Arc<dyn BeaconSource>,
    ) -> Self {
        Self {
            log,
            signer,
            chain,
            chain_id,
            beacon,
            refused: AtomicU64::new(0),
            policy_slots: Semaphore::new(RPC_CONCURRENCY),
            slot_slots: Semaphore::new(RPC_CONCURRENCY),
            peers: Mutex::new(HashMap::new()),
            peer_inflight: PEER_MAX_INFLIGHT,
            admit_deadline: ADMIT_DEADLINE,
            preamble_timeout: PREAMBLE_TIMEOUT,
            max_step_gap: Some(super::step::DEFAULT_MAX_STEP_GAP),
            policy_ttl: POLICY_TTL,
            policies: Mutex::new(HashMap::new()),
            clock: unix_now,
            witnesses: None,
            skip_witness_quorum: false,
            pending: Mutex::new(HashSet::new()),
        }
    }

    /// v1.3: ask these witnesses for accounts with a witness policy.
    pub fn with_witnesses(mut self, client: Arc<WitnessClient>) -> Self {
        self.witnesses = Some(client);
        self
    }

    /// TESTS AND DEMOS ONLY: sign witnessed starts without asking any
    /// witness (empty quorum). Attesters and the account refuse them.
    pub fn with_insecure_skip_witness_quorum(mut self) -> Self {
        self.skip_witness_quorum = true;
        self
    }

    /// Cache policies for `ttl` (zero: no cache).
    pub fn with_policy_ttl(mut self, ttl: Duration) -> Self {
        self.policy_ttl = ttl;
        self
    }

    /// Allow `n` admissions to read the chain at once (per pool).
    pub fn with_rpc_concurrency(mut self, n: usize) -> Self {
        self.policy_slots = Semaphore::new(n.max(1));
        self.slot_slots = Semaphore::new(n.max(1));
        self
    }

    /// Allow `n` admissions in progress per peer IP (past the in-memory
    /// checks).
    pub fn with_peer_inflight(mut self, n: usize) -> Self {
        self.peer_inflight = n.max(1);
        self
    }

    /// Wait at most `d` for the GRD1 preamble (default [`PREAMBLE_TIMEOUT`]).
    pub fn with_preamble_timeout(mut self, d: Duration) -> Self {
        self.preamble_timeout = d;
        self
    }

    /// Refuse a step admitted more than `secs` after the previous one
    /// (default [`super::step::DEFAULT_MAX_STEP_GAP`]; None: no bound).
    pub fn with_max_step_gap(mut self, secs: Option<u64>) -> Self {
        self.max_step_gap = secs;
        self
    }

    /// Refuse inserts later than `d` after the preamble was read (tests).
    pub fn with_admit_deadline(mut self, d: Duration) -> Self {
        self.admit_deadline = d;
        self
    }

    /// Take `startedAt` from `clock` (tests).
    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    /// Refused preambles since start (in memory only).
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    fn refuse(&self, r: Refusal) -> Refusal {
        self.refused.fetch_add(1, Ordering::Relaxed);
        r
    }

    /// Check `req` and, if everything holds, admit it.
    pub async fn admit(
        &self,
        req: &SessionRequest,
        peer: &str,
    ) -> std::result::Result<SessionStart, Refusal> {
        self.admit_at(req, peer, unix_now(), Instant::now()).await
    }

    /// `now`: unix time for the expiry check; `received`: when the preamble
    /// was read (the insert deadline counts from it).
    pub async fn admit_at(
        &self,
        req: &SessionRequest,
        peer: &str,
        now: u64,
        received: Instant,
    ) -> std::result::Result<SessionStart, Refusal> {
        let (_peer, wpolicy) = self
            .check(req, now, peer)
            .await
            .map_err(|r| self.refuse(r))?;
        let beacon = self
            .beacon
            .latest()
            .await
            .map_err(|e| self.refuse(Refusal::Beacon(e)))?;
        let nonce: [u8; 32] = rand::random();
        let max_round_age = self.beacon.max_age().map(|d| d.as_secs());
        // v1.3: with a witness policy, fix startedAt (and the round and
        // nonce) first, then collect k count-1 acks for exactly these values.
        let (fixed_start, witnesses, _pending) = match wpolicy.filter(WitnessPolicy::enabled) {
            None => (None, None, None),
            Some(p) => {
                let pending = self.reserve(&req.label()).map_err(|r| self.refuse(r))?;
                // startedAt = max(clock, the label's last attempt + 1),
                // logged before the request is signed: the label's attempts
                // stay in order across clock steps and restarts, so an
                // earlier failed attempt never looks later than the start
                // (recount evidence) on a witness's feed.
                let (log, label, clock) = (self.log.clone(), req.label(), self.clock);
                let started_at = tokio::task::spawn_blocking(move || {
                    log.attempt(&label, clock, super::witness::WITNESS_MAX_SKEW)
                })
                .await
                .map_err(|e| Refusal::Internal(anyhow!("session log task: {e}")))
                .and_then(|r| r.map_err(admit_refusal))
                .map_err(|r| self.refuse(r))?;
                if max_round_age.is_some_and(|m| started_at.saturating_sub(beacon.round_time) > m) {
                    return Err(self.refuse(Refusal::TooLate));
                }
                let acks = if self.skip_witness_quorum {
                    tracing::warn!(
                        "--insecure-skip-witness-quorum: admitting {} WITHOUT witnesses",
                        req.label()
                    );
                    Vec::new()
                } else {
                    let client = self.witnesses.as_ref().ok_or_else(|| {
                        self.refuse(Refusal::NoQuorum(format!(
                            "{}: the account requires {} of {} witnesses and this notary has no --witness endpoints",
                            super::witness::NO_QUORUM,
                            p.threshold,
                            p.witnesses.len()
                        )))
                    })?;
                    // Signed: witnesses count only the account's notary's
                    // requests, so every count is attributable to it.
                    let wreq = WitnessRequest::sign(
                        &self.signer,
                        req.clone(),
                        started_at,
                        beacon.round,
                        beacon.signature,
                        nonce,
                    )
                    .map_err(|e| self.refuse(Refusal::Internal(e)))?;
                    client
                        .collect(&p, &wreq)
                        .await
                        .map_err(|e| self.refuse(Refusal::NoQuorum(e)))?
                };
                (Some(started_at), Some(acks), Some(pending))
            }
        };
        let input = AdmitInput {
            beacon,
            nonce,
            deadline: Some(received + self.admit_deadline),
            max_round_age,
            witnesses,
        };
        let (log, signer, label, host, peer, clock) = (
            self.log.clone(),
            self.signer.clone(),
            req.label(),
            req.host,
            peer.to_string(),
            self.clock,
        );
        let res = tokio::task::spawn_blocking(move || {
            let clock = move || fixed_start.unwrap_or_else(clock);
            log.admit(&label, &host, &peer, &signer, clock, &input)
        })
        .await
        .map_err(|e| Refusal::Internal(anyhow!("session log task: {e}")))
        .and_then(|r| r.map_err(admit_refusal));
        res.map_err(|r| self.refuse(r))
    }

    /// Reserve `label` while its witness acks are collected (released on
    /// drop): a concurrent admission for it would make the witnesses count
    /// 2 and leave neither with a quorum.
    fn reserve(
        &self,
        label: &super::SessionLabel,
    ) -> std::result::Result<PendingGuard<'_>, Refusal> {
        if self.log.started_at(label).is_some() {
            return Err(Refusal::AlreadyStarted(
                self.log.started_at(label).unwrap_or(0),
            ));
        }
        if !self.pending.lock().unwrap().insert(label.key()) {
            return Err(Refusal::InProgress);
        }
        Ok(PendingGuard {
            adm: self,
            key: label.key(),
        })
    }

    /// Count an admission in progress for `peer`'s IP (released on drop).
    fn enter_peer(&self, peer: &str) -> std::result::Result<PeerGuard<'_>, Refusal> {
        let ip = peer
            .parse::<std::net::SocketAddr>()
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|_| peer.to_string());
        let mut m = self.peers.lock().unwrap();
        let n = m.entry(ip.clone()).or_insert(0);
        if *n >= self.peer_inflight {
            return Err(Refusal::PeerBusy);
        }
        *n += 1;
        Ok(PeerGuard { adm: self, ip })
    }

    /// Everything but the insert. The in-memory checks come first; the
    /// per-peer cap covers the chain reads, the beacon and the insert.
    async fn check(
        &self,
        req: &SessionRequest,
        now: u64,
        peer: &str,
    ) -> std::result::Result<(PeerGuard<'_>, Option<WitnessPolicy>), Refusal> {
        let invalid =
            |s: String| Err::<(PeerGuard<'_>, Option<WitnessPolicy>), _>(Refusal::Invalid(s));
        if req.chain_id != self.chain_id {
            return invalid(format!(
                "chainId {} is not the notary's chain {}",
                req.chain_id, self.chain_id
            ));
        }
        if req.expiry < now {
            return invalid(format!("SessionRequest expired at {}", req.expiry));
        }
        if req.expiry > now + MAX_EXPIRY_AHEAD {
            return invalid(format!(
                "SessionRequest expiry {} is more than {MAX_EXPIRY_AHEAD} s ahead",
                req.expiry
            ));
        }
        if let Err(e) = req.verify_signature() {
            return invalid(format!("bad SessionRequest signature: {e:#}"));
        }
        let label = req.label();
        if let Some(t) = self.log.started_at(&label) {
            return Err(Refusal::AlreadyStarted(t));
        }
        let guard = self.enter_peer(peer)?;
        // The policy first (cached): a wrong host or notary costs no
        // further RPC.
        let (policy, wpolicy, mut block) = self.policy(&req.account).await?;
        let Some(policy) = policy else {
            return invalid(format!(
                "{} is not a GuardAccount (no sessionPolicy())",
                hex0x(&req.account)
            ));
        };
        if policy.session_notary != self.signer.address {
            return invalid(format!(
                "account's sessionNotary {} is not this notary {}",
                hex0x(&policy.session_notary),
                hex0x(&self.signer.address)
            ));
        }
        if policy.session_host != req.host {
            return invalid(format!(
                "host {} is not the account's sessionHost {}",
                hex0x(&req.host),
                hex0x(&policy.session_host)
            ));
        }
        // The slot state, and the witness policy unless it was just read
        // (never from the cache: a root that adds or changes witnesses
        // takes effect at the next admission, not after the policy TTL).
        let (st, wpolicy): (SlotState, Option<WitnessPolicy>) = {
            let _permit = permit(&self.slot_slots).await?;
            match block.take() {
                Some(b) => (
                    self.chain
                        .slot_state(&req.account, b)
                        .await
                        .map_err(Refusal::Chain)?,
                    wpolicy,
                ),
                None => {
                    let b = self.chain.block_number().await.map_err(Refusal::Chain)?;
                    tokio::try_join!(
                        self.chain.slot_state(&req.account, b),
                        self.chain.witness_policy(&req.account, b),
                    )
                    .map_err(Refusal::Chain)?
                }
            }
        };
        if st.paused {
            return invalid("account is paused".into());
        }
        if st.next_slot != req.slot {
            return invalid(format!(
                "slot {} is not the account's nextSlot {}",
                req.slot, st.next_slot
            ));
        }
        Ok((guard, wpolicy))
    }

    /// The account's policy: from the cache, or read at the latest block
    /// (returned with it, so that the slot state is read at the same block).
    #[allow(clippy::type_complexity)]
    async fn policy(
        &self,
        account: &[u8; 20],
    ) -> std::result::Result<(Option<SessionPolicy>, Option<WitnessPolicy>, Option<u64>), Refusal>
    {
        let now = Instant::now();
        if let Some((at, p, w)) = self.policies.lock().unwrap().get(account) {
            if now.duration_since(*at) < self.policy_ttl {
                return Ok((*p, w.clone(), None));
            }
        }
        let _permit = permit(&self.policy_slots).await?;
        let block = self.chain.block_number().await.map_err(Refusal::Chain)?;
        // Transport errors are not cached (the next request retries);
        // "not a GuardAccount" is.
        let (p, w) = tokio::try_join!(
            self.chain.session_policy(account, block),
            self.chain.witness_policy(account, block),
        )
        .map_err(Refusal::Chain)?;
        if !self.policy_ttl.is_zero() {
            let mut c = self.policies.lock().unwrap();
            if c.len() >= POLICY_CACHE_MAX {
                let ttl = self.policy_ttl;
                c.retain(|_, (at, _, _)| now.duration_since(*at) < ttl);
                if c.len() >= POLICY_CACHE_MAX {
                    c.clear();
                }
            }
            c.insert(*account, (Instant::now(), p, w.clone()));
        }
        Ok((p, w, Some(block)))
    }

    /// The account's `sessionHost` (`None`: not a GuardAccount), for a
    /// caller that checks a request before admitting it (the notary's
    /// reserve, audit N7-C). Under the same bounds as an admission's own
    /// policy read: at most `peer_inflight` at once per peer IP, the policy
    /// pool ([`RPC_CONCURRENCY`], refused [`Refusal::Busy`] after
    /// [`RPC_QUEUE_TIMEOUT`]) and the policy cache, which the admission then
    /// reuses.
    pub async fn session_host(
        &self,
        account: &[u8; 20],
        peer: &str,
    ) -> std::result::Result<Option<[u8; 20]>, Refusal> {
        let _peer = self.enter_peer(peer)?;
        let (policy, _, _) = self.policy(account).await?;
        Ok(policy.map(|p| p.session_host))
    }

    /// Serve one GRD1 preamble on `io`. The read is bounded by
    /// [`PREAMBLE_TIMEOUT`] (or [`Self::with_preamble_timeout`]); admission and reply are not. Returns the start
    /// on admission; on refusal the error reply has been sent, the stream
    /// closed and an error is returned.
    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: &mut S,
        peer: &str,
    ) -> Result<SessionStart> {
        let req = match tokio::time::timeout(self.preamble_timeout, read_request(io)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                self.refuse(Refusal::Invalid(String::new()));
                reply_err(io, &format!("invalid preamble: {e:#}"))
                    .await
                    .ok();
                return Err(e);
            }
            Err(_) => {
                self.refuse(Refusal::Invalid(String::new()));
                reply_err(io, "GRD1 preamble timed out").await.ok();
                bail!("GRD1 preamble timed out");
            }
        };
        let received = Instant::now();
        self.answer_request(io, &req, peer, received).await
    }

    async fn answer_request<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: &mut S,
        req: &SessionRequest,
        peer: &str,
        received: Instant,
    ) -> Result<SessionStart> {
        match self.admit_at(req, peer, unix_now(), received).await {
            Ok(start) => {
                let r = Reply {
                    ok: true,
                    started_at: Some(start.started.started_at),
                    signature: Some(start.signature.clone()),
                    error: None,
                    entropy: start.entropy,
                    witnessed: start.witnessed.clone(),
                };
                write_frame(io, &serde_json::to_vec(&r)?).await?;
                Ok(start)
            }
            Err(r) => {
                reply_err(io, &r.reply_text()).await.ok();
                bail!("refused {}: {r}", req.label())
            }
        }
    }

    /// Session label v1.5: check a host's `StepRequest` (chain, expiry
    /// window, signature) and admit the step in the log (see
    /// [`SessionLog::admit_step`]). Refusals consume nothing.
    pub async fn admit_step(
        &self,
        req: &StepRequest,
        peer: &str,
        now: u64,
    ) -> std::result::Result<GuardAdmitted, Refusal> {
        let invalid = |s: String| Err(self.refuse(Refusal::Invalid(s)));
        if req.chain_id != self.chain_id {
            return invalid(format!(
                "chainId {} is not the notary's chain {}",
                req.chain_id, self.chain_id
            ));
        }
        if req.expiry < now {
            return invalid(format!("StepRequest expired at {}", req.expiry));
        }
        if req.expiry > now + MAX_EXPIRY_AHEAD {
            return invalid(format!(
                "StepRequest expiry {} is more than {MAX_EXPIRY_AHEAD} s ahead",
                req.expiry
            ));
        }
        if let Err(e) = req.verify_signature() {
            return invalid(format!("bad StepRequest signature: {e:#}"));
        }
        let (log, signer, req2, peer, clock, max_gap) = (
            self.log.clone(),
            self.signer.clone(),
            req.clone(),
            peer.to_string(),
            self.clock,
            self.max_step_gap,
        );
        let res = tokio::task::spawn_blocking(move || {
            log.admit_step_within(&req2, &peer, &signer, clock, max_gap)
        })
        .await
        .map_err(|e| Refusal::Internal(anyhow!("session log task: {e}")))
        .and_then(|r| {
            r.map_err(|e| match e {
                StepError::Refused(s) => Refusal::Invalid(s),
                StepError::Internal(e) => Refusal::Internal(e),
            })
        });
        res.map_err(|r| self.refuse(r))
    }

    /// Serve one GUARD preamble on `io`: a `GRD1` session request (step 0,
    /// exactly [`Self::serve`]) or a v1.5 `GRD5` step request. Returns what
    /// was admitted; on refusal the error reply has been sent and an error
    /// is returned.
    pub async fn serve_guard<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: &mut S,
        peer: &str,
    ) -> Result<GuardAdmitted> {
        enum Pre {
            Session(SessionRequest),
            Step(StepRequest),
        }
        let read = async {
            let mut magic = [0u8; 4];
            io.read_exact(&mut magic)
                .await
                .context("reading GUARD preamble")?;
            // The magic first: a stream that is not GUARD (a bare TLS
            // ClientHello) gets this, not a frame-length error.
            if &magic != MAGIC && &magic != STEP_MAGIC {
                bail!("expected a GRD1 (session) or GRD5 (step) preamble");
            }
            let frame = read_frame(io).await?;
            if &magic == MAGIC {
                Ok(Pre::Session(
                    serde_json::from_slice(&frame).context("decoding preamble JSON")?,
                ))
            } else {
                Ok(Pre::Step(
                    serde_json::from_slice(&frame).context("decoding GRD5 preamble JSON")?,
                ))
            }
        };
        let pre = match tokio::time::timeout(self.preamble_timeout, read).await {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                self.refuse(Refusal::Invalid(String::new()));
                reply_err(io, &format!("invalid preamble: {e:#}"))
                    .await
                    .ok();
                return Err(e);
            }
            Err(_) => {
                self.refuse(Refusal::Invalid(String::new()));
                reply_err(io, "GUARD preamble timed out").await.ok();
                bail!("GUARD preamble timed out");
            }
        };
        match pre {
            Pre::Session(req) => {
                let start = self.answer_request(io, &req, peer, Instant::now()).await?;
                Ok(GuardAdmitted { start, step: None })
            }
            Pre::Step(req) => match self.admit_step(&req, peer, unix_now()).await {
                Ok(a) => {
                    reply_step_ok(io, a.step.as_ref().expect("a step")).await?;
                    Ok(a)
                }
                Err(r) => {
                    reply_step_err(io, &r.reply_text()).await.ok();
                    bail!("refused step {} of {}: {r}", req.step, req.label())
                }
            },
        }
    }
}

async fn permit(s: &Semaphore) -> std::result::Result<tokio::sync::SemaphorePermit<'_>, Refusal> {
    match tokio::time::timeout(RPC_QUEUE_TIMEOUT, s.acquire()).await {
        Ok(Ok(p)) => Ok(p),
        _ => Err(Refusal::Busy),
    }
}

fn admit_refusal(e: AdmitError) -> Refusal {
    match e {
        AdmitError::AlreadyStarted { started_at } => Refusal::AlreadyStarted(started_at),
        AdmitError::TooLate => Refusal::TooLate,
        AdmitError::Internal(e) => Refusal::Internal(e),
        AdmitError::ClockBehind { mark, now } => Refusal::Invalid(format!(
            "{} (last attempt at {mark}, clock {now})",
            super::log::CLOCK_BEHIND
        )),
    }
}

/// A label reserved while its witness acks are collected.
struct PendingGuard<'a> {
    adm: &'a Admission,
    key: LabelKey,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.adm.pending.lock().unwrap().remove(&self.key);
    }
}

/// An admission in progress for one peer IP.
struct PeerGuard<'a> {
    adm: &'a Admission,
    ip: String,
}

impl Drop for PeerGuard<'_> {
    fn drop(&mut self) {
        let mut m = self.adm.peers.lock().unwrap();
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

async fn read_request<S: AsyncRead + Unpin>(io: &mut S) -> Result<SessionRequest> {
    let mut magic = [0u8; 4];
    io.read_exact(&mut magic)
        .await
        .context("reading GRD1 preamble")?;
    if &magic != MAGIC {
        bail!("expected GRD1 session preamble");
    }
    serde_json::from_slice(&read_frame(io).await?).context("decoding preamble JSON")
}

async fn reply_err<S: AsyncWrite + Unpin>(io: &mut S, error: &str) -> Result<()> {
    let r = Reply {
        ok: false,
        started_at: None,
        signature: None,
        error: Some(error.into()),
        entropy: None,
        witnessed: None,
    };
    write_frame(io, &serde_json::to_vec(&r)?).await?;
    io.close().await.ok();
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::tests::{vector_label, HOST_KEY, NOTARY_KEY};
    use super::super::AccountState;
    use super::super::{request_session_start, LogStore, SessionLabel};
    use super::*;
    use async_trait::async_trait;
    use std::sync::atomic::AtomicUsize;
    use tokio_util::compat::TokioAsyncReadCompatExt;

    /// A chain view whose state the test sets; counts its RPC calls.
    #[derive(Default)]
    pub(crate) struct MockChain {
        pub state: Mutex<AccountState>,
        pub fail: Mutex<bool>,
        /// The account does not answer sessionPolicy().
        pub not_account: Mutex<bool>,
        /// Every call sleeps this long first.
        pub delay: Mutex<Duration>,
        /// (eth_blockNumber, sessionPolicy(), paused()+nextSlot()) calls.
        pub calls: [AtomicUsize; 3],
        /// Blocks the slot state was read at.
        pub blocks: Mutex<Vec<u64>>,
        /// v1.3 witnessPolicy() (None: the account has none).
        pub witnesses: Mutex<Option<WitnessPolicy>>,
        /// If set, only these accounts have `witnesses` (the rest: none).
        pub witness_accounts: Mutex<Option<Vec<[u8; 20]>>>,
        /// v1.4 ackMode().
        pub ack_mode: Mutex<u8>,
    }

    impl MockChain {
        async fn enter(&self, i: usize) -> Result<()> {
            self.calls[i].fetch_add(1, Ordering::SeqCst);
            let d = *self.delay.lock().unwrap();
            if !d.is_zero() {
                tokio::time::sleep(d).await;
            }
            if *self.fail.lock().unwrap() {
                bail!("rpc down");
            }
            Ok(())
        }

        pub fn calls(&self) -> [usize; 3] {
            [0, 1, 2].map(|i| self.calls[i].load(Ordering::SeqCst))
        }
    }

    #[async_trait]
    impl ChainView for MockChain {
        async fn chain_id(&self) -> Result<u64> {
            Ok(31337)
        }
        async fn block_number(&self) -> Result<u64> {
            self.enter(0).await?;
            Ok(42)
        }
        async fn session_policy(&self, _: &[u8; 20], _: u64) -> Result<Option<SessionPolicy>> {
            self.enter(1).await?;
            Ok((!*self.not_account.lock().unwrap()).then(|| self.state.lock().unwrap().policy()))
        }
        async fn slot_state(&self, _: &[u8; 20], block: u64) -> Result<SlotState> {
            self.enter(2).await?;
            self.blocks.lock().unwrap().push(block);
            Ok(self.state.lock().unwrap().slot_state())
        }
        async fn witness_policy(&self, a: &[u8; 20], _: u64) -> Result<Option<WitnessPolicy>> {
            if let Some(only) = &*self.witness_accounts.lock().unwrap() {
                if !only.contains(a) {
                    return Ok(None);
                }
            }
            Ok(self.witnesses.lock().unwrap().clone())
        }
        async fn ack_mode(&self, _: &[u8; 20], _: u64) -> Result<u8> {
            Ok(*self.ack_mode.lock().unwrap())
        }
    }

    /// The local test beacon at [`NOW`]; fails on demand.
    pub(crate) struct MockBeacon {
        pub local: crate::tlsn::session_label::LocalBeacon,
        pub fail: Mutex<bool>,
        pub max_age: Option<Duration>,
    }

    impl Default for MockBeacon {
        fn default() -> Self {
            Self {
                local: crate::tlsn::session_label::LocalBeacon::new(
                    &crate::tlsn::session_label::drand::LOCAL_TEST_SECRET,
                    NOW - 300,
                    3,
                )
                .unwrap(),
                fail: Mutex::new(false),
                max_age: None,
            }
        }
    }

    #[async_trait]
    impl BeaconSource for MockBeacon {
        async fn latest(&self) -> Result<crate::tlsn::session_label::VerifiedBeacon> {
            if *self.fail.lock().unwrap() {
                bail!("beacon down");
            }
            self.local
                .latest_at(NOW)
                .unwrap()
                .verify(&self.local.info.verifier()?)
        }

        fn max_age(&self) -> Option<Duration> {
            self.max_age
        }
    }

    #[derive(Clone, Default)]
    struct MemStore(Arc<Mutex<Vec<u8>>>);
    impl LogStore for MemStore {
        fn append(&mut self, b: &[u8]) -> std::io::Result<()> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(())
        }
        fn sync(&mut self) -> std::io::Result<()> {
            Ok(())
        }
        fn truncate(&mut self, len: u64) -> std::io::Result<()> {
            self.0.lock().unwrap().truncate(len as usize);
            Ok(())
        }
    }

    pub(crate) fn setup() -> (Admission, Arc<MockChain>, SessionSigner, MemStoreHandle) {
        let notary = Arc::new(SessionSigner::new(&NOTARY_KEY).unwrap());
        let host = SessionSigner::new(&HOST_KEY).unwrap();
        let store = MemStore::default();
        let log = SessionLog::from_parts(
            std::path::Path::new("mem"),
            notary.address,
            Box::new(store.clone()),
            "",
        )
        .unwrap();
        let chain = Arc::new(MockChain::default());
        *chain.state.lock().unwrap() = AccountState {
            session_notary: notary.address,
            session_host: host.address,
            next_slot: 7,
            ..Default::default()
        };
        (
            // No policy cache by default: the tests change the chain between
            // requests (the cache has its own test).
            Admission::new(
                Arc::new(log),
                notary,
                chain.clone(),
                31337,
                Arc::new(MockBeacon::default()),
            )
            .with_policy_ttl(Duration::ZERO)
            .with_clock(fixed_now),
            chain,
            host,
            MemStoreHandle(store.0),
        )
    }

    pub(crate) struct MemStoreHandle(Arc<Mutex<Vec<u8>>>);
    impl MemStoreHandle {
        fn len(&self) -> usize {
            self.0.lock().unwrap().len()
        }
    }

    const NOW: u64 = 1_766_000_000;

    fn fixed_now() -> u64 {
        NOW
    }

    #[tokio::test]
    async fn refusals_do_not_touch_the_log_or_consume_the_slot() {
        let (adm, chain, host, store) = setup();
        let label = vector_label();
        let ok_req = host.sign_request(&label, NOW + 60).unwrap();
        let other_host = SessionSigner::new(&[0x22; 32]).unwrap();

        // Each case: (what, request, chain state tweak)
        let mut bad_sig = ok_req.clone();
        bad_sig.expiry += 1; // signature no longer matches
        let mut forged_host = other_host.sign_request(&label, NOW + 60).unwrap();
        forged_host.host = host.address; // claims the real host, signed by another key
        type Tweak = Box<dyn Fn(&mut AccountState)>;
        let cases: Vec<(&str, SessionRequest, Tweak, &str)> = vec![
            (
                "bad signature",
                bad_sig,
                Box::new(|_| {}),
                "bad SessionRequest signature",
            ),
            (
                "forged host",
                forged_host,
                Box::new(|_| {}),
                "bad SessionRequest signature",
            ),
            (
                "expired",
                host.sign_request(&label, NOW - 1).unwrap(),
                Box::new(|_| {}),
                "expired",
            ),
            (
                "expiry too far",
                host.sign_request(&label, NOW + MAX_EXPIRY_AHEAD + 1)
                    .unwrap(),
                Box::new(|_| {}),
                "ahead",
            ),
            (
                "wrong host",
                other_host.sign_request(&label, NOW + 60).unwrap(),
                Box::new(|_| {}),
                "is not the account's sessionHost",
            ),
            (
                "wrong notary",
                ok_req.clone(),
                Box::new(|s| s.session_notary = [9; 20]),
                "sessionNotary",
            ),
            (
                "paused",
                ok_req.clone(),
                Box::new(|s| s.paused = true),
                "paused",
            ),
            (
                "slot < nextSlot",
                ok_req.clone(),
                Box::new(|s| s.next_slot = 8),
                "is not the account's nextSlot 8",
            ),
            (
                "slot > nextSlot (lookahead)",
                ok_req.clone(),
                Box::new(|s| s.next_slot = 6),
                "is not the account's nextSlot 6",
            ),
            (
                "other chain",
                host.sign_request(
                    &SessionLabel {
                        chain_id: 1,
                        ..label
                    },
                    NOW + 60,
                )
                .unwrap(),
                Box::new(|_| {}),
                "not the notary's chain",
            ),
        ];
        let good = *chain.state.lock().unwrap();
        for (i, (what, req, tweak, text)) in cases.iter().enumerate() {
            let mut st = good;
            tweak(&mut st);
            *chain.state.lock().unwrap() = st;
            let r = adm
                .admit_at(req, "p", NOW, Instant::now())
                .await
                .unwrap_err();
            assert!(
                r.reply_text().contains(text) || r.to_string().contains(text),
                "{what}: {r}"
            );
            assert_eq!(adm.refused(), i as u64 + 1, "{what}");
            assert_eq!(store.len(), 0, "{what}: the log was written");
            assert!(adm.log.is_empty(), "{what}: slot consumed");
        }
        // RPC down: refused, not consumed.
        *chain.state.lock().unwrap() = good;
        *chain.fail.lock().unwrap() = true;
        assert!(matches!(
            adm.admit_at(&ok_req, "p", NOW, Instant::now()).await,
            Err(Refusal::Chain(_))
        ));
        *chain.fail.lock().unwrap() = false;
        assert_eq!(store.len(), 0);

        // The honest request is still admitted, exactly once.
        let start = adm
            .admit_at(&ok_req, "p", NOW, Instant::now())
            .await
            .unwrap();
        assert_eq!(start.started.host, host.address);
        assert_eq!(start.recover_signer().unwrap(), adm.signer.address);
        let len = store.len();
        assert!(matches!(
            adm.admit_at(&ok_req, "p", NOW, Instant::now()).await,
            Err(Refusal::AlreadyStarted(NOW))
        ));
        assert_eq!(store.len(), len, "a refusal was logged");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_wire_admissions_admit_exactly_one() {
        let (adm, _chain, host, _store) = setup();
        let adm = Arc::new(adm);
        let req = host.sign_request(&vector_label(), unix_now() + 60).unwrap();
        // The mock chain says nextSlot = 7 and the label is slot 7.
        let mut tasks = Vec::new();
        for i in 0..50 {
            let (a, b) = tokio::io::duplex(4096);
            let adm = adm.clone();
            tokio::spawn(async move {
                let _ = adm.serve(&mut b.compat(), &format!("peer{i}")).await;
            });
            let req = req.clone();
            tasks.push(tokio::spawn(async move {
                request_session_start(&mut a.compat(), &req).await
            }));
        }
        let (mut ok, mut errs) = (Vec::new(), Vec::new());
        for t in tasks {
            match t.await.unwrap() {
                Ok(s) => ok.push(s),
                Err(e) => errs.push(format!("{e:#}")),
            }
        }
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].notary, hex0x(&adm.signer.address));
        assert_eq!(ok[0].started.host, host.address);
        assert_eq!(errs.len(), 49);
        assert!(errs.iter().all(|e| e.contains(ALREADY_STARTED)), "{errs:?}");
        assert_eq!(adm.refused(), 49);
    }

    #[tokio::test]
    async fn refuses_streams_without_magic_and_oversized_preambles() {
        let (adm, _chain, _host, store) = setup();
        for bad in [b"XXXX\0\0\0\x02{}".to_vec(), {
            let mut v = MAGIC.to_vec();
            v.extend_from_slice(&2000u32.to_be_bytes());
            v
        }] {
            let (a, b) = tokio::io::duplex(4096);
            let mut a = a.compat();
            a.write_all(&bad).await.unwrap();
            let mut b = b.compat();
            assert!(adm.serve(&mut b, "p").await.is_err());
            drop(b);
            let reply: Reply = serde_json::from_slice(&read_frame(&mut a).await.unwrap()).unwrap();
            assert!(!reply.ok);
        }
        assert!(adm.log.is_empty());
        assert_eq!(store.len(), 0);
        assert_eq!(adm.refused(), 2);
    }

    #[tokio::test]
    async fn wrong_host_costs_one_policy_read_then_nothing() {
        let (adm, chain, host, _store) = setup();
        let adm = adm.with_policy_ttl(POLICY_TTL);
        let stranger = SessionSigner::new(&[0x22; 32]).unwrap();
        let bad = stranger.sign_request(&vector_label(), NOW + 60).unwrap();
        for _ in 0..5 {
            let r = adm
                .admit_at(&bad, "p", NOW, Instant::now())
                .await
                .unwrap_err();
            assert!(r.to_string().contains("sessionHost"), "{r}");
        }
        // blockNumber + sessionPolicy once; never paused()/nextSlot().
        assert_eq!(chain.calls(), [1, 1, 0]);
        // Not a GuardAccount: cached as well.
        let other = SessionLabel {
            account: [0xee; 20],
            ..vector_label()
        };
        *chain.not_account.lock().unwrap() = true;
        for _ in 0..5 {
            let r = adm
                .admit_at(
                    &stranger.sign_request(&other, NOW + 60).unwrap(),
                    "p",
                    NOW,
                    Instant::now(),
                )
                .await
                .unwrap_err();
            assert!(r.to_string().contains("not a GuardAccount"), "{r}");
        }
        assert_eq!(chain.calls(), [2, 2, 0]);
        *chain.not_account.lock().unwrap() = false;
        // The host: the cached policy, then one block number + slot state at it.
        let ok = host.sign_request(&vector_label(), NOW + 60).unwrap();
        adm.admit_at(&ok, "p", NOW, Instant::now()).await.unwrap();
        assert_eq!(chain.calls(), [3, 2, 1]);
        // Uncached: the policy and the slot state at the same block, one
        // eth_blockNumber.
        let (adm, chain, host, _store) = setup();
        adm.admit_at(
            &host.sign_request(&vector_label(), NOW + 60).unwrap(),
            "p",
            NOW,
            Instant::now(),
        )
        .await
        .unwrap();
        assert_eq!(chain.calls(), [1, 1, 1]);
        assert_eq!(*chain.blocks.lock().unwrap(), [42]);
    }

    #[tokio::test(start_paused = true)]
    async fn rpc_semaphore_refuses_when_saturated() {
        let (adm, chain, host, _store) = setup();
        let adm = Arc::new(adm.with_rpc_concurrency(1));
        *chain.delay.lock().unwrap() = RPC_QUEUE_TIMEOUT * 2;
        let req = host.sign_request(&vector_label(), NOW + 60).unwrap();
        let (a1, r1) = (adm.clone(), req.clone());
        let first = tokio::spawn(async move { a1.admit_at(&r1, "p1", NOW, Instant::now()).await });
        tokio::task::yield_now().await;
        let second = adm.admit_at(&req, "p2", NOW, Instant::now()).await;
        assert!(matches!(second, Err(Refusal::Busy)), "{second:?}");
        assert!(first.await.unwrap().is_ok());
        assert_eq!(adm.log.len(), 1);
    }

    /// M1: an honest notary whose clock steps back between a failed attempt
    /// and its retry. Attempt 1 at T1 (logged, then no quorum) reaches one
    /// witness; the clock steps back 10 s; the retry takes T1 + 1, not the
    /// clock, so the failed attempt stays EARLIER than the start and is not
    /// recount evidence. The mark survives a restart (log reload), and a
    /// clock far behind the mark is refused before anything is signed.
    #[tokio::test]
    async fn clock_step_back_between_attempts_does_not_yield_evidence() {
        use std::sync::atomic::AtomicU64;
        static CLOCK: AtomicU64 = AtomicU64::new(NOW + 10);
        fn clock() -> u64 {
            CLOCK.load(Ordering::SeqCst)
        }
        let (adm, chain, host, store) = setup();
        *chain.witnesses.lock().unwrap() = Some(WitnessPolicy {
            witnesses: vec![[0xa1; 20], [0xa2; 20], [0xa3; 20]],
            threshold: 2,
        });
        let req = host.sign_request(&vector_label(), NOW + 60).unwrap();
        let label = req.label();
        // Attempt 1 at T1 = NOW + 10: no witness endpoints -> no quorum.
        let adm = adm.with_clock(clock);
        let e = adm
            .admit_at(&req, "p", NOW, Instant::now())
            .await
            .unwrap_err();
        assert!(matches!(e, Refusal::NoQuorum(_)), "{e}");
        assert_eq!(adm.log.last_attempt(&label), Some(NOW + 10));
        // Restart: the mark is reloaded from the log.
        let text = String::from_utf8(store.0.lock().unwrap().clone()).unwrap();
        assert!(text.contains(r#""kind":"attempt""#), "{text}");
        let log = Arc::new(
            SessionLog::from_parts(
                std::path::Path::new("mem"),
                adm.signer.address,
                Box::new(MemStore(store.0.clone())),
                &text,
            )
            .unwrap(),
        );
        assert_eq!(log.last_attempt(&label), Some(NOW + 10));
        // The clock steps back 10 s; the retry (a notary that skips the
        // quorum stands in for witnesses that answer) starts at T1 + 1.
        CLOCK.store(NOW, Ordering::SeqCst);
        let retry = Admission::new(
            log.clone(),
            adm.signer.clone(),
            chain.clone(),
            31337,
            Arc::new(MockBeacon::default()),
        )
        .with_policy_ttl(Duration::ZERO)
        .with_clock(clock)
        .with_insecure_skip_witness_quorum();
        let start = retry
            .admit_at(&req, "p", NOW, Instant::now())
            .await
            .unwrap();
        assert_eq!(start.started.started_at, NOW + 11);
        // Attempt 1 (T1 = NOW + 10) is earlier than the start: not evidence
        // (reportWitnessRecount needs a later startedAt, or the same one with
        // another round or nonce).
        assert!(NOW + 10 < start.started.started_at);
        // A started label takes no further attempt.
        assert!(matches!(
            log.attempt(&label, clock, 15),
            Err(AdmitError::AlreadyStarted { .. })
        ));
        // A clock more than the witnesses' skew behind the mark: refused,
        // nothing written.
        let other = SessionLabel { slot: 9, ..label };
        assert_eq!(log.attempt(&other, || NOW + 100, 15).unwrap(), NOW + 100);
        let before = store.0.lock().unwrap().len();
        assert!(matches!(
            log.attempt(&other, || NOW + 80, 15),
            Err(AdmitError::ClockBehind { mark, now }) if mark == NOW + 100 && now == NOW + 80
        ));
        assert_eq!(store.0.lock().unwrap().len(), before);
        // Within the lead: the mark + 1.
        assert_eq!(log.attempt(&other, || NOW + 90, 15).unwrap(), NOW + 101);
    }

    #[tokio::test]
    async fn started_at_is_taken_at_insert_time() {
        fn later() -> u64 {
            NOW + 5
        }
        let (adm, _chain, host, _store) = setup();
        let adm = adm.with_clock(later);
        let req = host.sign_request(&vector_label(), NOW + 60).unwrap();
        let st = adm.admit_at(&req, "p", NOW, Instant::now()).await.unwrap();
        assert_eq!(st.started.started_at, NOW + 5);
        assert_eq!(st.recover_signer().unwrap(), adm.signer.address);
    }

    /// The 10 s budget covers reading the preamble only: a slow chain read
    /// after a complete preamble is not cut off.
    #[tokio::test(start_paused = true)]
    async fn timeout_covers_only_the_preamble_read() {
        let (adm, chain, host, _store) = setup();
        // 3 calls (blockNumber, sessionPolicy, paused+nextSlot) x 6 s = 18 s:
        // longer than the preamble budget, shorter than the prover's.
        *chain.delay.lock().unwrap() = Duration::from_secs(6);
        let req = host
            .sign_request(&vector_label(), unix_now() + 200)
            .unwrap();
        let (a, b) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move { adm.serve(&mut b.compat(), "p").await });
        let start = request_session_start(&mut a.compat(), &req).await.unwrap();
        assert_eq!(start.started.label, vector_label());
        server.await.unwrap().unwrap();

        // A client that never finishes its preamble is cut off after 10 s.
        let (adm, _, _, _) = setup();
        let (a, b) = tokio::io::duplex(4096);
        let mut a = a.compat();
        a.write_all(MAGIC).await.unwrap();
        let err = adm.serve(&mut b.compat(), "p").await.unwrap_err();
        assert!(format!("{err:#}").contains("timed out"));
    }

    /// v1.2: the start carries a verified drand round, a nonce and the client
    /// random derived from them, in the reply and in the log line.
    #[tokio::test]
    async fn admission_carries_drand_round_nonce_and_client_random() {
        let (adm, _chain, host, store) = setup();
        let (a, b) = tokio::io::duplex(4096);
        let adm = Arc::new(adm);
        let a2 = adm.clone();
        let server = tokio::spawn(async move { a2.serve(&mut b.compat(), "p").await });
        let req = host.sign_request(&vector_label(), unix_now() + 60).unwrap();
        let start = request_session_start(&mut a.compat(), &req).await.unwrap();
        let notary_side = server.await.unwrap().unwrap();
        assert_eq!(notary_side, start);
        let e = start.checked_entropy().unwrap();
        assert_eq!(e.drand_round, 101, "latest local round at NOW");
        let line = String::from_utf8(store.0.lock().unwrap().clone()).unwrap();
        for (k, v) in [
            ("drandRound", e.drand_round.to_string()),
            ("clientRandom", format!("\"{}\"", hex0x(&e.client_random))),
            ("nonce", format!("\"{}\"", hex0x(&e.nonce))),
            (
                "drandSignature",
                format!("\"{}\"", hex0x(&e.drand_signature)),
            ),
        ] {
            assert!(line.contains(&format!("\"{k}\":{v}")), "{k} not in {line}");
        }
        // Two admissions draw different nonces.
        let (adm2, chain2, host2, _) = setup();
        chain2.state.lock().unwrap().next_slot = 8;
        let other = host2
            .sign_request(
                &SessionLabel {
                    slot: 8,
                    ..vector_label()
                },
                NOW + 60,
            )
            .unwrap();
        let s2 = adm2
            .admit_at(&other, "p", NOW, Instant::now())
            .await
            .unwrap();
        assert_ne!(s2.entropy.unwrap().nonce, e.nonce);
    }

    #[tokio::test]
    async fn beacon_failure_refuses_without_consuming() {
        let (adm, _chain, host, store) = setup();
        let beacon = Arc::new(MockBeacon::default());
        *beacon.fail.lock().unwrap() = true;
        let adm = Admission {
            beacon: beacon.clone(),
            ..adm
        };
        let req = host.sign_request(&vector_label(), NOW + 60).unwrap();
        let r = adm
            .admit_at(&req, "p", NOW, Instant::now())
            .await
            .unwrap_err();
        assert!(matches!(r, Refusal::Beacon(_)), "{r}");
        assert!(r.reply_text().contains("drand"));
        assert_eq!(store.len(), 0);
        *beacon.fail.lock().unwrap() = false;
        adm.admit_at(&req, "p", NOW, Instant::now()).await.unwrap();
    }

    /// Round-3 M-1: an admission that reaches the log lock after the
    /// deadline (counted from reading the preamble) is refused, unconsumed.
    #[tokio::test]
    async fn too_late_admission_is_refused_without_consuming() {
        let (adm, _chain, host, store) = setup();
        let req = host.sign_request(&vector_label(), NOW + 60).unwrap();
        let received = Instant::now() - ADMIT_DEADLINE - Duration::from_millis(1);
        let r = adm.admit_at(&req, "p", NOW, received).await.unwrap_err();
        assert!(matches!(r, Refusal::TooLate), "{r}");
        assert_eq!(r.reply_text(), TOO_LATE);
        assert_eq!(store.len(), 0);
        assert!(adm.log.is_empty());
        adm.admit_at(&req, "p", NOW, Instant::now()).await.unwrap();
        // A slow chain read eats the budget too.
        let (adm, chain, host, store) = setup();
        let adm = adm.with_admit_deadline(Duration::from_millis(50));
        *chain.delay.lock().unwrap() = Duration::from_millis(100);
        let r = adm
            .admit_at(
                &host.sign_request(&vector_label(), NOW + 60).unwrap(),
                "p",
                NOW,
                Instant::now(),
            )
            .await
            .unwrap_err();
        assert!(matches!(r, Refusal::TooLate), "{r}");
        assert_eq!(store.len(), 0);
    }

    /// The round age is re-checked under the log's lock with the clock that
    /// takes `startedAt`: a round fresh when fetched but older than the
    /// beacon's max age by the insert is refused TooLate, unconsumed.
    #[tokio::test]
    async fn round_too_old_at_insert_is_refused_without_consuming() {
        fn late() -> u64 {
            NOW + 7
        }
        let (adm, _chain, host, store) = setup();
        let beacon = Arc::new(MockBeacon {
            max_age: Some(Duration::from_secs(6)),
            ..Default::default()
        });
        let adm = Admission {
            beacon: beacon.clone(),
            ..adm
        }
        .with_clock(late);
        let req = host.sign_request(&vector_label(), NOW + 60).unwrap();
        let r = adm
            .admit_at(&req, "p", NOW, Instant::now())
            .await
            .unwrap_err();
        assert!(matches!(r, Refusal::TooLate), "{r}");
        assert_eq!(store.len(), 0);
        assert!(adm.log.is_empty());
        // Within the bound (startedAt = round time + 6): admitted.
        fn on_time() -> u64 {
            NOW + 6
        }
        let adm = adm.with_clock(on_time);
        let st = adm.admit_at(&req, "p", NOW, Instant::now()).await.unwrap();
        assert_eq!(st.started.started_at, NOW + 6);
    }

    /// Round-3 M-2: strangers saturating the policy-read pool do not delay a
    /// host whose policy is cached (slot-state reads have their own pool),
    /// and one peer IP cannot hold more than PEER_MAX_INFLIGHT admissions.
    #[tokio::test(start_paused = true)]
    async fn strangers_cannot_starve_the_host() {
        let (adm, chain, host, _store) = setup();
        let adm = Arc::new(
            adm.with_policy_ttl(Duration::from_secs(3600))
                .with_rpc_concurrency(2),
        );
        // Warm the host's policy cache (the honest host's first admission).
        adm.admit_at(
            &host.sign_request(&vector_label(), NOW + 60).unwrap(),
            "10.0.0.1:1",
            NOW,
            Instant::now(),
        )
        .await
        .unwrap();
        chain.state.lock().unwrap().next_slot = 8;
        // Strangers (other accounts, distinct IPs) hold every policy slot.
        *chain.delay.lock().unwrap() = Duration::from_secs(4);
        let mut strangers = Vec::new();
        for i in 0..6u8 {
            let k = SessionSigner::new(&[0x30 + i; 32]).unwrap();
            let l = SessionLabel {
                account: [0xe0 + i; 20],
                ..vector_label()
            };
            let r = k.sign_request(&l, NOW + 60).unwrap();
            let a = adm.clone();
            strangers.push(tokio::spawn(async move {
                a.admit_at(&r, &format!("10.9.9.{i}:1"), NOW, Instant::now())
                    .await
            }));
        }
        tokio::task::yield_now().await;
        let t0 = tokio::time::Instant::now();
        let req = host
            .sign_request(
                &SessionLabel {
                    slot: 8,
                    ..vector_label()
                },
                NOW + 60,
            )
            .unwrap();
        // Delay applies to the host's reads too; it must not wait behind the
        // strangers (it would be refused Busy after RPC_QUEUE_TIMEOUT).
        let st = adm.admit_at(&req, "10.0.0.1:2", NOW, Instant::now()).await;
        assert!(st.is_ok(), "{st:?}");
        // eth_blockNumber + slot state (4 s each), no queueing behind strangers.
        assert_eq!(t0.elapsed(), Duration::from_secs(8));
        let busy = futures::future::join_all(strangers)
            .await
            .into_iter()
            .filter(|r| matches!(r, Ok(Err(Refusal::Busy))))
            .count();
        assert!(busy >= 1, "the strangers' pool was not saturated");

        // Per-peer cap.
        let (adm, chain, host, _store) = setup();
        let adm = Arc::new(adm);
        *chain.delay.lock().unwrap() = Duration::from_secs(1);
        let req = host.sign_request(&vector_label(), NOW + 60).unwrap();
        let mut tasks = Vec::new();
        for port in 0..PEER_MAX_INFLIGHT {
            let (a, r) = (adm.clone(), req.clone());
            tasks.push(tokio::spawn(async move {
                a.admit_at(&r, &format!("10.1.1.1:{port}"), NOW, Instant::now())
                    .await
            }));
        }
        tokio::task::yield_now().await;
        let r = adm
            .admit_at(&req, "10.1.1.1:999", NOW, Instant::now())
            .await;
        assert!(matches!(r, Err(Refusal::PeerBusy)), "{r:?}");
        // Another IP is not affected; and the cap is released afterwards.
        let other = adm.admit_at(&req, "10.2.2.2:1", NOW, Instant::now());
        let results = futures::future::join_all(tasks).await;
        let _ = other.await;
        assert_eq!(results.len(), PEER_MAX_INFLIGHT);
        assert!(adm.peers.lock().unwrap().is_empty(), "peer counts leaked");
    }

    /// Audit N7-C: the notary's check of a listed account's host before
    /// admission reads the chain under admission's bounds: one peer holds at
    /// most PEER_MAX_INFLIGHT reads, the pool caps all peers, and the cache
    /// serves repeats.
    #[tokio::test(start_paused = true)]
    async fn session_host_reads_are_bounded_like_admission() {
        let (adm, chain, host, _store) = setup();
        let adm = Arc::new(adm.with_policy_ttl(Duration::ZERO).with_rpc_concurrency(2));
        *chain.delay.lock().unwrap() = Duration::from_secs(1);
        let account = vector_label().account;
        let mut tasks = Vec::new();
        for i in 0..40u32 {
            let a = adm.clone();
            // 30 from one address, 10 from ten others.
            let peer = if i < 30 {
                format!("10.7.7.7:{i}")
            } else {
                format!("10.8.8.{i}:1")
            };
            tasks.push(tokio::spawn(async move {
                a.session_host(&account, &peer).await
            }));
        }
        let results = futures::future::join_all(tasks).await;
        let busy = results
            .iter()
            .filter(|r| matches!(r, Ok(Err(Refusal::PeerBusy))))
            .count();
        assert_eq!(busy, 30 - PEER_MAX_INFLIGHT, "per-peer cap");
        // The other 14 share the pool of 2 (2 s per read): those that wait
        // past RPC_QUEUE_TIMEOUT are refused Busy, the rest get the host.
        let (mut ok, mut pool_busy) = (0, 0);
        for r in results {
            match r.unwrap() {
                Ok(h) => {
                    assert_eq!(h, Some(host.address));
                    ok += 1;
                }
                Err(Refusal::Busy) => pool_busy += 1,
                Err(Refusal::PeerBusy) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
        assert_eq!(ok + pool_busy, PEER_MAX_INFLIGHT + 10);
        assert!(ok >= 2 && pool_busy >= 1, "ok {ok}, busy {pool_busy}");
        assert_eq!(chain.calls()[1], ok, "{:?}", chain.calls());
        assert!(adm.peers.lock().unwrap().is_empty(), "peer counts leaked");
        // With a TTL, repeats are served from the cache admission uses.
        let (adm, chain, host, _store) = setup();
        let adm = adm.with_policy_ttl(Duration::from_secs(60));
        for _ in 0..20 {
            assert_eq!(
                adm.session_host(&account, "10.7.7.7:1").await.unwrap(),
                Some(host.address)
            );
        }
        assert_eq!(chain.calls()[1], 1);
        let req = host.sign_request(&vector_label(), NOW + 60).unwrap();
        adm.admit_at(&req, "10.7.7.7:2", NOW, Instant::now())
            .await
            .unwrap();
        assert_eq!(chain.calls()[1], 1, "admission reused the cached policy");
    }

    /// Session label v1.5 over the wire: GRD1 then GRD5 on `serve_guard`;
    /// a step request with a bad signature, an expired one, one for another
    /// chain and one with the wrong prevAttestation are refused with the
    /// reason; the prover checks the admitted step against the start.
    #[tokio::test]
    async fn step_requests_over_the_wire() {
        use super::super::step::{request_step_start, StepRequest};
        let (adm, _chain, host, _store) = setup();
        let adm = Arc::new(adm);
        let label = vector_label();
        // Step 0 through serve_guard (GRD1, exactly as serve).
        let (a, b) = tokio::io::duplex(4096);
        let a2 = adm.clone();
        let server = tokio::spawn(async move { a2.serve_guard(&mut b.compat(), "p").await });
        let req = host.sign_request(&label, unix_now() + 60).unwrap();
        let start = request_session_start(&mut a.compat(), &req).await.unwrap();
        let admitted = server.await.unwrap().unwrap();
        assert!(admitted.step.is_none());
        assert_eq!(admitted.start, start);
        let h0 = [0x42; 32];
        adm.log.record_attestation(&label, 0, &h0).unwrap();

        let try_step = |r: StepRequest| {
            let (adm, start) = (adm.clone(), start.clone());
            async move {
                let (a, b) = tokio::io::duplex(4096);
                let server =
                    tokio::spawn(async move { adm.serve_guard(&mut b.compat(), "p").await });
                let got = request_step_start(&mut a.compat(), &r, &start).await;
                (got, server.await.unwrap())
            }
        };
        let now = unix_now();
        let mut bad_sig = StepRequest::sign(&host, &label, 1, h0, now + 60).unwrap();
        bad_sig.expiry += 1;
        let other = SessionSigner::new(&[0x33; 32]).unwrap();
        let mut stranger = StepRequest::sign(&other, &label, 1, h0, now + 60).unwrap();
        stranger.host = other.address;
        let mut other_chain = label;
        other_chain.chain_id = 1;
        for (r, want) in [
            (bad_sig, "bad StepRequest signature"),
            (
                StepRequest::sign(&host, &label, 1, h0, now - 1).unwrap(),
                "expired",
            ),
            (
                StepRequest::sign(&host, &other_chain, 1, h0, now + 60).unwrap(),
                "chainId",
            ),
            (
                StepRequest::sign(&host, &label, 1, [0x43; 32], now + 60).unwrap(),
                "wrong prevAttestation",
            ),
            (stranger, "host is not the slot's host"),
            (
                StepRequest::sign(&host, &label, 2, h0, now + 60).unwrap(),
                "step skipped",
            ),
        ] {
            let (got, served) = try_step(r).await;
            let e = format!("{:#}", got.unwrap_err());
            assert!(e.contains(want), "{want}: {e}");
            assert!(served.is_err());
        }
        let (got, served) =
            try_step(StepRequest::sign(&host, &label, 1, h0, now + 60).unwrap()).await;
        let st = got.unwrap();
        assert_eq!(served.unwrap().step.unwrap(), st);
        // Once only.
        let (got, _) = try_step(StepRequest::sign(&host, &label, 1, h0, now + 60).unwrap()).await;
        assert!(format!("{:#}", got.unwrap_err()).contains("step already admitted"));
    }
}
