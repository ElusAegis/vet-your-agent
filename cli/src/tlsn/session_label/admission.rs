//! Notary-side admission of a GRD1 preamble (spec v1.1 B).
//!
//! Order: read the preamble (the only step under [`PREAMBLE_TIMEOUT`]);
//! check the chainId, expiry window and the host's signature; refuse a label
//! that is already started; read the account over RPC (`sessionPolicy()`:
//! sessionNotary == this notary, sessionHost == host; `paused()` == false;
//! `nextSlot()` == slot); then check-and-insert in the log, sign and reply.
//! Every refusal leaves the log untouched (no I/O) and the slot unconsumed;
//! it only bumps an in-memory counter.

use super::{
    hex0x, read_frame, unix_now, write_frame, AccountState, AdmitError, ChainView, Reply,
    SessionLog, SessionRequest, SessionSigner, SessionStart, ALREADY_STARTED, MAGIC,
    MAX_EXPIRY_AHEAD,
};
use anyhow::{anyhow, bail, Context, Result};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// How long a client may take to send its GRD1 preamble.
pub const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a preamble was refused. None of these consume the slot.
#[derive(Debug)]
pub enum Refusal {
    /// Malformed, unauthenticated or not allowed by the account.
    Invalid(String),
    /// The label was already started (at the given time).
    AlreadyStarted(u64),
    /// The chain could not be read.
    Chain(anyhow::Error),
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
        }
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
        let (log, signer, label, host, peer) = (
            self.log.clone(),
            self.signer.clone(),
            req.label(),
            req.host,
            peer.to_string(),
        );
        let res =
            tokio::task::spawn_blocking(move || log.admit(&label, &host, &peer, &signer, now))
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
        let st: AccountState = self
            .chain
            .account_state(&req.account)
            .await
            .map_err(Refusal::Chain)?;
        if st.session_notary != self.signer.address {
            return invalid(format!(
                "account's sessionNotary {} is not this notary {}",
                hex0x(&st.session_notary),
                hex0x(&self.signer.address)
            ));
        }
        if st.session_host != req.host {
            return invalid(format!(
                "host {} is not the account's sessionHost {}",
                hex0x(&req.host),
                hex0x(&st.session_host)
            ));
        }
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
    use super::super::{request_session_start, LogStore, SessionLabel};
    use super::*;
    use async_trait::async_trait;
    use std::sync::Mutex;
    use tokio_util::compat::TokioAsyncReadCompatExt;

    /// A chain view whose state the test sets.
    #[derive(Default)]
    pub(crate) struct MockChain {
        pub state: Mutex<AccountState>,
        pub fail: Mutex<bool>,
    }

    #[async_trait]
    impl ChainView for MockChain {
        async fn chain_id(&self) -> Result<u64> {
            Ok(31337)
        }
        async fn account_state(&self, _: &[u8; 20]) -> Result<AccountState> {
            if *self.fail.lock().unwrap() {
                bail!("rpc down");
            }
            Ok(*self.state.lock().unwrap())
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
            Admission::new(Arc::new(log), notary, chain.clone(), 31337),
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

    /// The 10 s budget covers reading the preamble only: a slow chain read
    /// after a complete preamble is not cut off.
    #[tokio::test(start_paused = true)]
    async fn timeout_covers_only_the_preamble_read() {
        struct SlowChain(MockChain);
        #[async_trait]
        impl ChainView for SlowChain {
            async fn chain_id(&self) -> Result<u64> {
                Ok(31337)
            }
            async fn account_state(&self, a: &[u8; 20]) -> Result<AccountState> {
                tokio::time::sleep(PREAMBLE_TIMEOUT * 2).await;
                self.0.account_state(a).await
            }
        }
        let (adm, chain, host, _store) = setup();
        let st = *chain.state.lock().unwrap();
        let slow = MockChain::default();
        *slow.state.lock().unwrap() = st;
        let adm = Admission::new(
            adm.log.clone(),
            adm.signer.clone(),
            Arc::new(SlowChain(slow)),
            31337,
        );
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
