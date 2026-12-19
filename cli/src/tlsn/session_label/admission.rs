//! Notary-side admission of a GRD1 preamble (spec v1.1 B).
//!
//! Order: read the preamble (the only step under [`PREAMBLE_TIMEOUT`]);
//! check the chainId, expiry window and the host's signature; refuse a label
//! that is already started; read the account's `sessionPolicy()` and refuse
//! unless sessionNotary == this notary and sessionHost == host; only then
//! read `paused()` == false and `nextSlot()` == slot; then check-and-insert in
//! the log (startedAt taken under the log's lock), sign and reply. Every
//! refusal leaves the log untouched (no I/O) and the slot unconsumed; it only
//! bumps an in-memory counter.
//!
//! RPC cost of unauthenticated input. Anyone can sign a SessionRequest with
//! a key of their own, so the signature check alone does not stop strangers
//! from making the notary read the chain. Hence: `sessionPolicy()` is read
//! first and a wrong host is refused before `paused()` / `nextSlot()`; the
//! policy is cached per account for [`POLICY_TTL`] (also "not a
//! GuardAccount"), so repeated requests for one account cost no RPC; and all
//! admission RPC goes through one semaphore ([`RPC_CONCURRENCY`] in flight;
//! a request that waits longer than [`RPC_QUEUE_TIMEOUT`] is refused as
//! "notary busy", without consuming anything). One admission reads
//! `eth_blockNumber` once and makes every `eth_call` at that block.
//! A cached policy may be up to [`POLICY_TTL`] old: a root that replaces its
//! sessionHost has the old host still admitted for that long.

use super::chain::{SessionPolicy, SlotState};
use super::{
    hex0x, read_frame, unix_now, write_frame, AdmitError, ChainView, Reply, SessionLog,
    SessionRequest, SessionSigner, SessionStart, ALREADY_STARTED, MAGIC, MAX_EXPIRY_AHEAD,
};
use anyhow::{anyhow, bail, Context, Result};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::collections::HashMap;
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

type PolicyEntry = (Instant, Option<SessionPolicy>);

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
    /// The log could not be written (nothing admitted).
    Internal(anyhow::Error),
}

impl Refusal {
    /// Text sent to the prover.
    pub fn reply_text(&self) -> String {
        match self {
            Refusal::Invalid(s) => s.clone(),
            Refusal::AlreadyStarted(_) => ALREADY_STARTED.into(),
            Refusal::Chain(_) => "notary cannot read the account on-chain".into(),
            Refusal::Busy => "notary busy, retry".into(),
            Refusal::Internal(_) => "notary session log unavailable".into(),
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
            Refusal::Internal(e) => write!(f, "session log: {e:#}"),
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
    refused: AtomicU64,
    rpc_slots: Semaphore,
    policy_ttl: Duration,
    policies: Mutex<HashMap<[u8; 20], PolicyEntry>>,
    /// Source of `startedAt` (read under the log's lock).
    clock: fn() -> u64,
}

impl Admission {
    pub fn new(
        log: Arc<SessionLog>,
        signer: Arc<SessionSigner>,
        chain: Arc<dyn ChainView>,
        chain_id: u64,
    ) -> Self {
        Self {
            log,
            signer,
            chain,
            chain_id,
            refused: AtomicU64::new(0),
            rpc_slots: Semaphore::new(RPC_CONCURRENCY),
            policy_ttl: POLICY_TTL,
            policies: Mutex::new(HashMap::new()),
            clock: unix_now,
        }
    }

    /// Cache policies for `ttl` (zero: no cache).
    pub fn with_policy_ttl(mut self, ttl: Duration) -> Self {
        self.policy_ttl = ttl;
        self
    }

    /// Allow `n` admissions to read the chain at once.
    pub fn with_rpc_concurrency(mut self, n: usize) -> Self {
        self.rpc_slots = Semaphore::new(n.max(1));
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
        self.admit_at(req, peer, unix_now()).await
    }

    pub async fn admit_at(
        &self,
        req: &SessionRequest,
        peer: &str,
        now: u64,
    ) -> std::result::Result<SessionStart, Refusal> {
        self.check(req, now).await.map_err(|r| self.refuse(r))?;
        let (log, signer, label, host, peer, clock) = (
            self.log.clone(),
            self.signer.clone(),
            req.label(),
            req.host,
            peer.to_string(),
            self.clock,
        );
        let res =
            tokio::task::spawn_blocking(move || log.admit(&label, &host, &peer, &signer, clock))
                .await
                .map_err(|e| Refusal::Internal(anyhow!("session log task: {e}")))
                .and_then(|r| {
                    r.map_err(|e| match e {
                        AdmitError::AlreadyStarted { started_at } => {
                            Refusal::AlreadyStarted(started_at)
                        }
                        AdmitError::Internal(e) => Refusal::Internal(e),
                    })
                });
        res.map_err(|r| self.refuse(r))
    }

    async fn check(&self, req: &SessionRequest, now: u64) -> std::result::Result<(), Refusal> {
        let invalid = |s: String| Err(Refusal::Invalid(s));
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
        // The policy first (cached): a wrong host or notary costs no
        // further RPC.
        let (policy, mut block) = self.policy(&req.account).await?;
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
        let st: SlotState = {
            let _permit = self.rpc_permit().await?;
            let b = match block.take() {
                Some(b) => b,
                None => self.chain.block_number().await.map_err(Refusal::Chain)?,
            };
            self.chain
                .slot_state(&req.account, b)
                .await
                .map_err(Refusal::Chain)?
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
        Ok(())
    }

    async fn rpc_permit(&self) -> std::result::Result<tokio::sync::SemaphorePermit<'_>, Refusal> {
        match tokio::time::timeout(RPC_QUEUE_TIMEOUT, self.rpc_slots.acquire()).await {
            Ok(Ok(p)) => Ok(p),
            _ => Err(Refusal::Busy),
        }
    }

    /// The account's policy: from the cache, or read at the latest block
    /// (returned with it, so that the slot state is read at the same block).
    async fn policy(
        &self,
        account: &[u8; 20],
    ) -> std::result::Result<(Option<SessionPolicy>, Option<u64>), Refusal> {
        let now = Instant::now();
        if let Some((at, p)) = self.policies.lock().unwrap().get(account) {
            if now.duration_since(*at) < self.policy_ttl {
                return Ok((*p, None));
            }
        }
        let _permit = self.rpc_permit().await?;
        let block = self.chain.block_number().await.map_err(Refusal::Chain)?;
        // Transport errors are not cached (the next request retries);
        // "not a GuardAccount" is.
        let p = self
            .chain
            .session_policy(account, block)
            .await
            .map_err(Refusal::Chain)?;
        if !self.policy_ttl.is_zero() {
            let mut c = self.policies.lock().unwrap();
            if c.len() >= POLICY_CACHE_MAX {
                let ttl = self.policy_ttl;
                c.retain(|_, (at, _)| now.duration_since(*at) < ttl);
                if c.len() >= POLICY_CACHE_MAX {
                    c.clear();
                }
            }
            c.insert(*account, (Instant::now(), p));
        }
        Ok((p, Some(block)))
    }

    /// Serve one GRD1 preamble on `io`. The read is bounded by
    /// [`PREAMBLE_TIMEOUT`]; admission and reply are not. Returns the start
    /// on admission; on refusal the error reply has been sent, the stream
    /// closed and an error is returned.
    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: &mut S,
        peer: &str,
    ) -> Result<SessionStart> {
        let req = match tokio::time::timeout(PREAMBLE_TIMEOUT, read_request(io)).await {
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
        match self.admit(&req, peer).await {
            Ok(start) => {
                let r = Reply {
                    ok: true,
                    started_at: Some(start.started.started_at),
                    signature: Some(start.signature.clone()),
                    error: None,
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
            Admission::new(Arc::new(log), notary, chain.clone(), 31337)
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
            let r = adm.admit_at(req, "p", NOW).await.unwrap_err();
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
            adm.admit_at(&ok_req, "p", NOW).await,
            Err(Refusal::Chain(_))
        ));
        *chain.fail.lock().unwrap() = false;
        assert_eq!(store.len(), 0);

        // The honest request is still admitted, exactly once.
        let start = adm.admit_at(&ok_req, "p", NOW).await.unwrap();
        assert_eq!(start.started.host, host.address);
        assert_eq!(start.recover_signer().unwrap(), adm.signer.address);
        let len = store.len();
        assert!(matches!(
            adm.admit_at(&ok_req, "p", NOW).await,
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
            let r = adm.admit_at(&bad, "p", NOW).await.unwrap_err();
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
                .admit_at(&stranger.sign_request(&other, NOW + 60).unwrap(), "p", NOW)
                .await
                .unwrap_err();
            assert!(r.to_string().contains("not a GuardAccount"), "{r}");
        }
        assert_eq!(chain.calls(), [2, 2, 0]);
        *chain.not_account.lock().unwrap() = false;
        // The host: the cached policy, then one block number + slot state at it.
        let ok = host.sign_request(&vector_label(), NOW + 60).unwrap();
        adm.admit_at(&ok, "p", NOW).await.unwrap();
        assert_eq!(chain.calls(), [3, 2, 1]);
        // Uncached: the policy and the slot state at the same block, one
        // eth_blockNumber.
        let (adm, chain, host, _store) = setup();
        adm.admit_at(
            &host.sign_request(&vector_label(), NOW + 60).unwrap(),
            "p",
            NOW,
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
        let first = tokio::spawn(async move { a1.admit_at(&r1, "p1", NOW).await });
        tokio::task::yield_now().await;
        let second = adm.admit_at(&req, "p2", NOW).await;
        assert!(matches!(second, Err(Refusal::Busy)), "{second:?}");
        assert!(first.await.unwrap().is_ok());
        assert_eq!(adm.log.len(), 1);
    }

    #[tokio::test]
    async fn started_at_is_taken_at_insert_time() {
        fn later() -> u64 {
            NOW + 5
        }
        let (adm, _chain, host, _store) = setup();
        let adm = adm.with_clock(later);
        let req = host.sign_request(&vector_label(), NOW + 60).unwrap();
        let st = adm.admit_at(&req, "p", NOW).await.unwrap();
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
}
