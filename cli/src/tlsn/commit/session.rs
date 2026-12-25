//! Commits to a connection in the block of one L1 slot `T`, and waits for the
//! random value that comes out after it.
//!
//! A commitment counts only in the block with timestamp `T`. If that block
//! lacks it, or is replaced by one that does, then no request was sent and
//! nothing is on chain, so the step starts over with a new connection. Else
//! the step is bound to that connection and never tried again.

use super::events::EventLog;
use super::random::{drand_round, Random, Source};
use super::{evidence_file, save_new, Evidence, Handshake, Opening, Timings};
use crate::eip2537::g1_eip2537;
use crate::encoding::{hex0x, keccak256};
use crate::eth::rpc::{decode_u64, selector, BlockHead, NodeError, Receipt, RpcChainView};
use crate::eth::tx::{signed_eip1559_tx, TxFees};
use crate::eth::SessionSigner;
use alloy_primitives::U256;
use anyhow::{bail, ensure, Context, Result};
use rand::TryRngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tracing::{info, warn};

const COMMIT_SIG: &str = "commit(address,uint32,bytes32,uint64)";
const COMMITTED_SIG: &str = "Committed(bytes32,address,uint256,uint32,bytes32,uint8,uint64)";
const COMMITMENTS_SIG: &str = "commitments(address,uint256,uint32)";
const RANDOMNESS_SIG: &str = "randomness(address,uint256,uint32)";
/// Gas cannot be estimated: outside block `T` the call reverts. A commitment
/// takes about 125,000, and about 300,000 once new storage costs more
/// (EIP-8037 and EIP-8038).
const COMMIT_GAS: u64 = 500_000;
/// Nonce and fees are read this long before connecting.
const FEES_LEAD: Duration = Duration::from_millis(700);
pub(super) const POLL: Duration = Duration::from_millis(200);
/// api.anthropic.com closes a connection that waits longer for its first
/// request.
const MAX_IDLE: Duration = Duration::from_secs(15);
/// How long to look for something that the chain should show.
const PATIENCE: Duration = Duration::from_secs(120);
/// The first blocks of an epoch are replaced seven times as often as others.
const EPOCH_SLOTS: u64 = 32;

/// Unix time.
pub(super) fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
}

pub(super) async fn sleep_until(unix: Duration) {
    tokio::time::sleep(unix.saturating_sub(now())).await;
}

fn word(be: &[u8]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[32 - be.len()..].copy_from_slice(be);
    w
}

/// What an account owes, as `ProviderPool.dutyOf(account)` gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Duty {
    pub question: U256,
    pub slot: u64,
    pub block_number: u64,
    pub time: u64,
    pub deadline: u64,
}

/// The duty of `account` in `pool` at `block`; `None` when nothing is owed.
pub async fn read_duty(
    chain: &RpcChainView,
    pool: &[u8; 20],
    account: &[u8; 20],
    block: u64,
) -> Result<Option<Duty>> {
    let out = chain
        .call_with(pool, "dutyOf(address)", &[word(account)], block)
        .await?;
    // (uint256 id, uint64 slot, uint64 blockNumber, uint64 time, uint64 deadline)
    ensure!(
        out.len() == 160,
        "dutyOf(address): {} bytes, expected 160",
        out.len()
    );
    let field = |i: usize| decode_u64(&out[32 * i..32 * (i + 1)]);
    let duty = Duty {
        question: U256::from_be_slice(&out[..32]),
        slot: field(1)?,
        block_number: field(2)?,
        time: field(3)?,
        deadline: field(4)?,
    };
    Ok(out.iter().any(|&b| b != 0).then_some(duty))
}

/// The operator of `account` in `pool` at `block`.
pub async fn read_operator(
    chain: &RpcChainView,
    pool: &[u8; 20],
    account: &[u8; 20],
    block: u64,
) -> Result<[u8; 20]> {
    read_address(chain, pool, "operatorOf(address)", account, block).await
}

/// The contract that `account` answers to in `pool` at `block`. Zero if it answers to none.
pub async fn read_asker(
    chain: &RpcChainView,
    pool: &[u8; 20],
    account: &[u8; 20],
    block: u64,
) -> Result<[u8; 20]> {
    read_address(chain, pool, "askerOf(address)", account, block).await
}

async fn read_address(
    chain: &RpcChainView,
    pool: &[u8; 20],
    function: &str,
    account: &[u8; 20],
    block: u64,
) -> Result<[u8; 20]> {
    let out = chain
        .call_with(pool, function, &[word(account)], block)
        .await?;
    ensure!(
        out.len() == 32 && out[..12] == [0; 12],
        "{function} did not return an address"
    );
    Ok(out[12..].try_into()?)
}

/// The L1 slots: one starts at `genesis + k * slot_secs`.
#[derive(Clone, Copy, Debug)]
pub struct SlotClock {
    /// Of the beacon chain, if R comes from the next block.
    pub genesis: u64,
    pub slot_secs: u64,
    /// The connection is opened this long before the slot it commits in.
    pub lead_secs: u64,
    /// The request leaves this long after the slot of the block that gives R
    /// starts: once most attesters have voted for that block.
    pub settle_secs: u64,
}

impl SlotClock {
    /// The first slot that leaves the lead, and time to read the fees. If R
    /// comes from the next block, not the last slot of an epoch.
    fn target(&self, now: Duration, random: Random) -> u64 {
        let earliest = now + FEES_LEAD + Duration::from_secs(self.lead_secs);
        let earliest = earliest.as_secs() + u64::from(earliest.subsec_nanos() > 0);
        let mut slots = earliest
            .saturating_sub(self.genesis)
            .div_ceil(self.slot_secs);
        if random.from_next_block() && (slots + 1).is_multiple_of(EPOCH_SLOTS) {
            slots += 1;
        }
        self.genesis + slots * self.slot_secs
    }
}

/// Where the steps of an account are committed.
pub struct Committer {
    pub chain_id: u64,
    pub account: [u8; 20],
    /// The account's operator in the provider pool; pays the transactions.
    pub operator: Arc<SessionSigner>,
    pub session_log: [u8; 20],
    pub rpc: RpcChainView,
    pub source: Source,
    pub clock: SlotClock,
    /// Least priority fee, in wei.
    pub min_priority_fee: u64,
    pub events: EventLog,
    pub last_commitment: LastCommitment,
}

/// The newest commitment on the chain: its question, its step and its slot's time.
#[derive(Debug, Default)]
pub struct LastCommitment(watch::Sender<Option<(U256, u32, u64)>>);

impl LastCommitment {
    /// Waits until `step` of `question` is committed, and returns its slot's time.
    pub async fn wait_for(&self, question: U256, step: u32) -> u64 {
        let is = |last: &Option<_>| matches!(last, Some((q, s, _)) if (*q, *s) == (question, step));
        let mut last = self.0.subscribe();
        let found = last.wait_for(is).await.expect("the sender is in `self`");
        found.expect("matched above").2
    }
}

impl std::fmt::Debug for Committer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Committer({})", hex0x(&self.account))
    }
}

/// A commit-first session to open: `NotaryConfig::commit`.
#[derive(Clone, Debug)]
pub struct CommitSession {
    pub committer: Arc<Committer>,
    pub question: U256,
    pub step: u32,
    /// The last slot time at which a commitment is still of use.
    pub last_slot_time: u64,
    /// Where the files of the step go: the slot directory.
    pub dir: PathBuf,
    /// `None` here: whoever knows the request adds it ([`super::hold::add`]).
    pub hold: Option<Vec<u8>>,
}

/// A committed connection.
#[derive(Clone, Debug)]
pub struct Committed {
    pub session: CommitSession,
    pub handshake: Handshake,
    pub value: [u8; 32],
}

/// The slot a connection is opened for, and the transaction's terms.
pub(crate) struct Target {
    pub time: u64,
    fees: TxFees,
}

impl Target {
    /// How long until the slot starts.
    pub fn left(&self) -> Duration {
        Duration::from_secs(self.time).saturating_sub(now())
    }
}

/// `commitment-<step>.try-<n>.json`, written before the transaction is sent.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Try {
    #[serde(flatten)]
    opening: Opening,
    slot_time: u64,
    tx_hash: String,
    nonce: u64,
    priority_fee: u64,
    max_fee: u64,
}

/// A commitment on chain.
#[derive(Debug)]
pub(crate) struct Landed {
    block_number: u64,
    block_hash: [u8; 32],
    gas_used: u64,
    /// The [`Random`] that the contract will use, ...
    random: u64,
    /// ... and with drand, the round.
    at: u64,
}

/// A random value, first read `at` this time.
struct Revealed {
    landed: Landed,
    randomness: [u8; 32],
    at: Instant,
    /// Of the drand round or the block.
    number: u64,
}

/// What the chain says about a [`Try`].
#[derive(Debug)]
enum Seen {
    NotYet,
    Missed,
    Refused(String),
    Landed(Landed),
}

/// When a connection reached its stages.
pub(crate) struct Stages {
    pub mpc_setup: Duration,
    pub connected: Instant,
    pub handshake_done: Instant,
    pub committed: Instant,
}

impl CommitSession {
    pub fn evidence_file(&self) -> PathBuf {
        self.dir.join(evidence_file(self.step))
    }

    /// Adds an event of this step to the run file.
    pub(crate) fn event(&self, kind: &str, fields: Value) {
        self.committer.events.log_step(kind, self.step, fields);
    }

    fn try_file(&self, n: usize) -> PathBuf {
        self.dir
            .join(format!("commitment-{}.try-{n}.json", self.step))
    }

    /// Before a connection is opened: the tries of an earlier run, none of
    /// which is on chain. An error if one is: its connection is gone.
    pub(crate) async fn earlier_tries(&self) -> Result<Vec<Try>> {
        let path = self.evidence_file();
        ensure!(
            !path.exists(),
            "step {} is committed to another connection already ({}); it is never retried",
            self.step,
            path.display()
        );
        let mut tries: Vec<Try> = Vec::new();
        while let Ok(json) = std::fs::read(self.try_file(tries.len())) {
            let t: Try = serde_json::from_slice(&json)
                .with_context(|| format!("parsing {}", self.try_file(tries.len()).display()))?;
            if self.settle(&t).await?.is_some() {
                bail!(
                    "step {} was committed by an earlier run (transaction {}), whose connection is gone; it is \
                     never retried",
                    self.step,
                    t.tx_hash
                );
            }
            tries.push(t);
        }
        Ok(tries)
    }

    /// Picks the slot and returns when it is time to connect.
    pub(crate) async fn next_target(&self, tries: &[Try]) -> Result<Target> {
        let clock = &self.committer.clock;
        loop {
            let time = clock.target(now(), self.committer.source.random());
            ensure!(
                time <= self.last_slot_time,
                "step {}: the next slot, {time}, is too late to commit in: the last one is {}",
                self.step,
                self.last_slot_time
            );
            let connect_at = Duration::from_secs(time - clock.lead_secs);
            sleep_until(connect_at - FEES_LEAD).await;
            match self.fees(tries.last()).await {
                Ok((head, fees)) => {
                    ensure!(
                        head.timestamp % clock.slot_secs == clock.genesis % clock.slot_secs,
                        "block {} has time {}, which starts no slot: check slot_genesis and slot_secs",
                        head.number,
                        head.timestamp
                    );
                    sleep_until(connect_at).await;
                    return Ok(Target { time, fees });
                }
                Err(e) => warn!("reading nonce and fees: {e:#}"),
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Replaces the last try if it still waits in the pool: it can only
    /// revert, and would hold up every later nonce.
    async fn fees(&self, last: Option<&Try>) -> Result<(BlockHead, TxFees)> {
        let c = &self.committer;
        let (head, tip, mined, pending) = tokio::try_join!(
            c.rpc.block_head(None),
            c.rpc.priority_fee(),
            c.rpc.transaction_count(&c.operator.address, "latest"),
            c.rpc.transaction_count(&c.operator.address, "pending"),
        )?;
        let priority_fee = tip.max(c.min_priority_fee);
        let mut fees = TxFees {
            nonce: pending,
            priority_fee,
            max_fee: 2 * head.base_fee + priority_fee,
            gas: COMMIT_GAS,
        };
        if let Some(t) = last.filter(|t| t.nonce >= mined) {
            // Nodes want at least 10% more for a replacement.
            let raised = |fee: u64| fee + fee.div_ceil(8);
            fees.nonce = t.nonce;
            fees.priority_fee = fees.priority_fee.max(raised(t.priority_fee));
            fees.max_fee = fees
                .max_fee
                .max(raised(t.max_fee))
                .max(2 * head.base_fee + fees.priority_fee);
        }
        Ok((head, fees))
    }

    /// Commits to `handshake` in the target's slot. `None` if the slot was
    /// missed: then the connection is of no use.
    pub(crate) async fn commit(
        &self,
        target: &Target,
        handshake: Handshake,
        tries: &mut Vec<Try>,
    ) -> Result<Option<Landed>> {
        let c = &self.committer;
        let mut salt = [0; 32];
        rand::rngs::OsRng.try_fill_bytes(&mut salt)?;
        let opening = Opening {
            chain_id: c.chain_id,
            session_log: c.session_log,
            question: self.question,
            account: c.account,
            step: self.step,
            salt,
            handshake,
        };
        let raw = signed_eip1559_tx(
            &c.operator,
            c.chain_id,
            &target.fees,
            &c.session_log,
            &calldata(&opening, target.time),
        )?;
        let this = Try {
            opening,
            slot_time: target.time,
            tx_hash: hex0x(&keccak256(&raw)),
            nonce: target.fees.nonce,
            priority_fee: target.fees.priority_fee,
            max_fee: target.fees.max_fee,
        };
        save_new(&self.try_file(tries.len()), &this)?;
        tries.push(this.clone());
        // An error does not say that no node has it: the block decides.
        if let Err(e) = c.rpc.send_raw(&raw).await {
            warn!("sending commitment {}: {e:#}", this.tx_hash);
        }
        let landed = self.settle(&this).await?;
        if let Some(landed) = &landed {
            self.event(
                "commit",
                json!({
                    "t": target.time * 1000, "block": landed.block_number, "tx": this.tx_hash,
                    "gas": landed.gas_used, "commitment": hex0x(&this.opening.commitment()),
                }),
            );
            let last = Some((self.question, self.step, target.time));
            c.last_commitment.0.send_replace(last);
        }
        Ok(landed)
    }

    /// Waits for the block of the try's slot; `None` if the slot was missed.
    async fn settle(&self, t: &Try) -> Result<Option<Landed>> {
        sleep_until(Duration::from_secs(t.slot_time)).await;
        let started = Instant::now();
        let random = self.committer.source.random();
        loop {
            match self.look(t).await {
                Ok(Seen::Landed(landed)) => {
                    ensure!(
                        landed.random == random as u64,
                        "the session log takes the random value from source {}, but the AID says {random:?}: they \
                         have other rules",
                        landed.random
                    );
                    return Ok(Some(landed));
                }
                Ok(Seen::Missed) => return Ok(None),
                Ok(Seen::Refused(why)) => {
                    bail!(
                        "the session log refused the commitment of step {} (transaction {}): {why}",
                        self.step,
                        t.tx_hash
                    )
                }
                Ok(Seen::NotYet) => {}
                Err(e) => warn!("looking for commitment {}: {e:#}", t.tx_hash),
            }
            ensure!(
                started.elapsed() < PATIENCE,
                "the chain does not show whether commitment {} is in the block at {}",
                t.tx_hash,
                t.slot_time
            );
            tokio::time::sleep(POLL).await;
        }
    }

    async fn look(&self, t: &Try) -> Result<Seen> {
        let c = &self.committer;
        let mut block = c.rpc.block_head(None).await?;
        if block.timestamp < t.slot_time {
            return Ok(Seen::NotYet);
        }
        while block.timestamp > t.slot_time {
            let before = block.number.checked_sub(1);
            let before = before.context("the first block is after the commitment's slot")?;
            block = c.rpc.block_head(Some(before)).await?;
        }
        let holds = |b: &BlockHead| {
            b.transactions
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&t.tx_hash))
        };
        if block.timestamp < t.slot_time || !holds(&block) {
            return Ok(Seen::Missed);
        }
        let Some(receipt) = c.rpc.receipt(&t.tx_hash).await? else {
            return Ok(Seen::NotYet);
        };
        if !receipt.succeeded {
            if !self.follows_a_commitment(t.slot_time, block.number).await? {
                return Ok(Seen::Missed);
            }
            let data = calldata(&t.opening, t.slot_time);
            let why = c
                .rpc
                .revert_reason(&c.operator.address, &c.session_log, &data, block.number)
                .await;
            return Ok(Seen::Refused(why.unwrap_or("it reverted".into())));
        }
        Ok(match committed_event(&receipt, &t.opening) {
            Some((random, at)) => Seen::Landed(Landed {
                block_number: block.number,
                block_hash: block.hash,
                gas_used: receipt.gas_used,
                random,
                at,
            }),
            None => Seen::Refused("no Committed event with this commitment".into()),
        })
    }

    /// Whether the step before this one was on the chain before the block at
    /// `slot_time`. An early commitment can lose it, if its block is replaced.
    async fn follows_a_commitment(&self, slot_time: u64, block: u64) -> Result<bool> {
        let Some(previous) = self.step.checked_sub(1) else {
            return Ok(true);
        };
        let c = &self.committer;
        let args = [
            word(&c.account),
            self.question.to_be_bytes(),
            word(&previous.to_be_bytes()),
        ];
        let out = c
            .rpc
            .call_with(&c.session_log, COMMITMENTS_SIG, &args, block)
            .await?;
        // (bytes22 c, uint40 time, uint32 at, uint8 random)
        ensure!(out.len() == 128, "commitments(): {} bytes", out.len());
        // In the same block it may have come second.
        Ok(out[..32] != [0; 32] && decode_u64(&out[32..64])? < slot_time)
    }

    /// Waits for the random value, and saves the evidence of the step. The
    /// request must be sent once this returns. `None` if the commitment is
    /// gone after all: then the connection is of no use.
    pub(crate) async fn reveal(
        &self,
        this: &Try,
        landed: Landed,
        misses: u32,
        stages: &Stages,
    ) -> Result<Option<Committed>> {
        let c = &self.committer;
        let connect_to_commitment = (stages.committed - stages.connected).as_millis() as u64;
        info!(
            "step {}: committed in block {} (slot {}), {connect_to_commitment} ms after connecting",
            self.step, landed.block_number, this.slot_time
        );
        let commitment = this.opening.commitment();
        let revealed = match &c.source {
            Source::Drand(drand) => {
                let beacon = drand_round(drand, landed.at, this.slot_time).await?;
                save_new(
                    &self.dir.join(format!("drand-{}.json", self.step)),
                    &json!({
                        "round": beacon.round,
                        "sigG1": hex0x(&g1_eip2537(&beacon.signature)?),
                    }),
                )?;
                Revealed {
                    landed,
                    randomness: beacon.randomness(),
                    at: Instant::now(),
                    number: beacon.round,
                }
            }
            _ => match self.next_block(this).await? {
                Some(revealed) => revealed,
                None => return Ok(None),
            },
        };
        let random = c.source.random();
        let randomness = revealed.randomness;
        let value = this.opening.value(&randomness);
        let since = |t: Instant| t.elapsed().as_millis() as u64;
        let timings = Timings {
            mpc_setup: stages.mpc_setup.as_millis() as u64,
            handshake: (stages.handshake_done - stages.connected).as_millis() as u64,
            connect_to_commitment,
            connect_to_random: (revealed.at - stages.connected).as_millis() as u64,
            connect_to_request: since(stages.connected),
            idle: since(stages.handshake_done),
        };
        let from = match random.from_next_block() {
            true => "block",
            false => "drand round",
        };
        self.event(
            "random",
            json!({
                "t": now().as_millis() as u64 - since(revealed.at),
                "source": random, "from": format!("{from} {}", revealed.number),
                "value": hex0x(&randomness), "inRequest": hex0x(&value),
            }),
        );
        save_new(
            &self.evidence_file(),
            &Evidence {
                opening: this.opening.clone(),
                commitment,
                slot_time: this.slot_time,
                random,
                randomness,
                value,
                tx_hash: this.tx_hash.clone(),
                block_number: revealed.landed.block_number,
                gas_used: revealed.landed.gas_used,
                misses,
                timings,
            },
        )?;
        info!(
            "step {}: MPC setup {} ms, handshake {} ms, random value {} ms and request {} ms after connecting, idle \
             {} ms, {misses} miss(es)",
            self.step,
            timings.mpc_setup,
            timings.handshake,
            timings.connect_to_random,
            timings.connect_to_request,
            timings.idle
        );
        if self.hold.is_none() && stages.handshake_done.elapsed() > MAX_IDLE {
            warn!(
                "the server waited more than {} s for the request; it may have closed the connection",
                MAX_IDLE.as_secs()
            );
        }
        Ok(Some(Committed {
            session: self.clone(),
            handshake: this.opening.handshake,
            value,
        }))
    }

    /// The value that comes from the blocks after the commitment's, once the
    /// request may be sent (guard `docs/SESSIONS.md` section 4, "When blocks
    /// change"). `None` if the commitment's block was replaced.
    async fn next_block(&self, this: &Try) -> Result<Option<Revealed>> {
        let started = Instant::now();
        // The value, the hashes of the two blocks, and when they were first read.
        let mut first: Option<([[u8; 32]; 3], Instant, Duration)> = None;
        loop {
            let Some(landed) = self.settle(this).await? else {
                return Ok(None);
            };
            match self.read_next_block(&this.opening, &landed).await {
                Ok(Some((next, head, randomness))) => {
                    let settled =
                        Duration::from_secs(next.timestamp + self.committer.clock.settle_secs);
                    let read = [randomness, landed.block_hash, next.hash];
                    match first {
                        // Read twice, the second time right before the request.
                        Some((same, at, seen)) if same == read => {
                            let on_time = seen <= settled || head.number > next.number;
                            if on_time && now() >= settled {
                                return Ok(Some(Revealed {
                                    landed,
                                    randomness,
                                    at,
                                    number: next.number,
                                }));
                            }
                        }
                        _ => first = Some((read, Instant::now(), now())),
                    }
                    sleep_until(settled).await;
                }
                Ok(None) => {}
                Err(e) => warn!("reading the block after the commitment: {e:#}"),
            }
            ensure!(
                started.elapsed() < PATIENCE,
                "no block gave the random value within {} s",
                PATIENCE.as_secs()
            );
            tokio::time::sleep(POLL).await;
        }
    }

    /// The block that fixes the random value (the first one after the
    /// commitment's, or the second with `Beacon`), the latest one, and the
    /// value. `None` while one of them is missing.
    async fn read_next_block(
        &self,
        o: &Opening,
        landed: &Landed,
    ) -> Result<Option<(BlockHead, BlockHead, [u8; 32])>> {
        let c = &self.committer;
        let head = c.rpc.block_head(None).await?;
        if head.number <= landed.block_number {
            return Ok(None);
        }
        let next = c.rpc.block_head(Some(landed.block_number + 1)).await?;
        if next.parent_hash != landed.block_hash {
            return Ok(None);
        }
        let (fixes, randomness) = match &c.source {
            Source::Beacon => {
                if head.number <= next.number {
                    return Ok(None);
                }
                let second = c.rpc.block_head(Some(next.number + 1)).await?;
                if second.parent_hash != next.hash {
                    return Ok(None);
                }
                let args = [
                    word(&o.account),
                    o.question.to_be_bytes(),
                    word(&o.step.to_be_bytes()),
                ];
                let call = c
                    .rpc
                    .call_with(&c.session_log, RANDOMNESS_SIG, &args, head.number);
                match call.await {
                    Err(e) if e.downcast_ref().is_some_and(NodeError::is_revert) => {
                        return Ok(None)
                    }
                    r => (second, r?.as_slice().try_into().context("randomness()")?),
                }
            }
            Source::Blockhash => {
                let hash = next.hash;
                (next, hash)
            }
            Source::Drand(_) => bail!("drand rounds come from no block"),
        };
        Ok(Some((fixes, head, randomness)))
    }
}

fn calldata(o: &Opening, slot_time: u64) -> Vec<u8> {
    let args = [
        word(&o.account),
        word(&o.step.to_be_bytes()),
        o.commitment(),
        word(&slot_time.to_be_bytes()),
    ];
    [&selector(COMMIT_SIG)[..], &args.concat()].concat()
}

/// Source and position of the random value in the `Committed` event for `o`.
fn committed_event(receipt: &Receipt, o: &Opening) -> Option<(u64, u64)> {
    let signature = hex0x(&keccak256(COMMITTED_SIG.as_bytes()));
    let run = [word(&o.account), o.question.to_be_bytes()].map(|t| hex0x(&t));
    receipt.logs.iter().find_map(|log| {
        let data = hex::decode(log.data.trim_start_matches("0x")).ok()?;
        let words: Vec<_> = data.chunks(32).collect();
        let [step, c, random, at] = words[..] else {
            return None;
        };
        (log.address.eq_ignore_ascii_case(&hex0x(&o.session_log))
            // The second topic is the AID's hash, a search key for others.
            && matches!(&log.topics[..], [s, _aid, rest @ ..] if *s == signature && *rest == run)
            && step == word(&o.step.to_be_bytes())
            && c == o.commitment())
        .then(|| Some((decode_u64(random).ok()?, decode_u64(at).ok()?)))?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_is_the_first_slot_that_leaves_the_lead() {
        let clock = SlotClock {
            genesis: 1_000,
            slot_secs: 12,
            lead_secs: 3,
            settle_secs: 4,
        };
        let target = |millis, random| clock.target(Duration::from_millis(millis), random);
        // Slots at 1000, 1012, 1024; 3.7 s are needed before one.
        for (millis, slot) in [
            (0, 1_000),
            (996_300, 1_000),
            (996_301, 1_012),
            (1_008_300, 1_012),
            (1_008_301, 1_024),
            (1_012_000, 1_024),
        ] {
            assert_eq!(target(millis, Random::Drand), slot);
            assert_eq!(target(millis, Random::Beacon), slot);
        }
        // Slot 32 is the first of an epoch: none that needs its block commits in slot 31.
        let slot = |k: u64| 1_000 + 12 * k;
        let before = |k: u64| (slot(k) - 5) * 1_000;
        for k in [30, 31, 32, 63, 64] {
            assert_eq!(target(before(k), Random::Drand), slot(k));
            let next = k + u64::from(k == 31 || k == 63);
            assert_eq!(target(before(k), Random::Beacon), slot(next));
            assert_eq!(target(before(k), Random::Blockhash), slot(next));
        }
    }
}
