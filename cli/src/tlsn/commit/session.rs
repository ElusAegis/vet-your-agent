//! Commits to a connection in the block of one L1 slot, and takes the value
//! of the request from the drand round that the contract names.
//!
//! A commitment counts only in the block with timestamp `T`. If that block
//! lacks it, nothing was sent and nothing is on chain, so the step starts
//! over with a new connection. Once it is on chain, the step is bound to that
//! connection and never tried again.

use super::{evidence_file, save_new, Evidence, Handshake, Opening, Timings};
use crate::tlsn::onchain::g1_eip2537;
use crate::tlsn::session_label::chain::{
    decode_u64, selector, signed_eip1559_tx, BlockHead, Receipt, RpcChainView, TxFees,
};
use crate::tlsn::session_label::drand::{ChainInfo, DrandClient, VerifiedBeacon, QUICKNET_HASH};
use crate::tlsn::session_label::{hex0x, keccak256, SessionSigner};
use alloy_primitives::U256;
use anyhow::{bail, ensure, Context, Result};
use rand::TryRngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

const COMMIT_SIG: &str = "commit(address,uint32,bytes32,uint64)";
const COMMITTED_SIG: &str = "Committed(address,uint256,uint32,bytes32,uint64)";
/// Gas cannot be estimated: outside block `T` the call reverts.
const COMMIT_GAS: u64 = 300_000;
/// Nonce and fees are read this long before connecting.
const FEES_LEAD: Duration = Duration::from_millis(700);
const POLL: Duration = Duration::from_millis(200);
/// api.anthropic.com closes a connection that waits longer for a request.
const MAX_IDLE: Duration = Duration::from_secs(15);
/// How late a drand round may be.
const DRAND_PATIENCE: Duration = Duration::from_secs(30);
/// A round further after the slot is one of another chain than the contract's.
const MAX_ROUND_DELAY: u64 = 60;

/// Unix time.
fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
}

async fn sleep_until(unix: Duration) {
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
    let out = chain
        .call_with(pool, "operatorOf(address)", &[word(account)], block)
        .await?;
    ensure!(
        out.len() == 32 && out[..12] == [0; 12],
        "operatorOf(address) did not return an address"
    );
    Ok(out[12..].try_into()?)
}

/// The L1 slots: one starts at `genesis + k * slot_secs`.
#[derive(Clone, Copy, Debug)]
pub struct SlotClock {
    pub genesis: u64,
    pub slot_secs: u64,
    /// The connection is opened this long before the slot it commits in.
    pub lead_secs: u64,
}

impl SlotClock {
    /// The first slot that leaves the lead, and time to read the fees.
    fn target(&self, now: Duration) -> u64 {
        let earliest = now + FEES_LEAD + Duration::from_secs(self.lead_secs);
        let earliest = earliest.as_secs() + u64::from(earliest.subsec_nanos() > 0);
        let slots = earliest
            .saturating_sub(self.genesis)
            .div_ceil(self.slot_secs);
        self.genesis + slots * self.slot_secs
    }
}

/// The drand chain `hash` served at `<url>/<hash>`.
pub async fn connect_drand(url: &str, hash: &str, allow_test_beacon: bool) -> Result<DrandClient> {
    let hash = hash.trim_start_matches("0x").to_ascii_lowercase();
    let pinned = (hash == QUICKNET_HASH).then(ChainInfo::quicknet);
    let base = format!("{}/{hash}", url.trim_end_matches('/'));
    let drand = DrandClient::connect(&base, pinned).await?;
    ensure!(
        drand.info.hash.eq_ignore_ascii_case(&hash),
        "{base} serves drand chain {}",
        drand.info.hash
    );
    drand
        .info
        .check_test_beacon(allow_test_beacon, "--allow-test-beacon")?;
    Ok(drand)
}

/// Where the steps of an account are committed.
pub struct Committer {
    pub chain_id: u64,
    pub account: [u8; 20],
    /// The account's operator in the provider pool; pays the transactions.
    pub operator: Arc<SessionSigner>,
    pub session_log: [u8; 20],
    pub rpc: RpcChainView,
    pub drand: DrandClient,
    pub clock: SlotClock,
    /// Least priority fee, in wei.
    pub min_priority_fee: u64,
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
}

/// A committed connection.
#[derive(Clone, Copy, Debug)]
pub struct Committed {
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
    gas_used: u64,
    round: u64,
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
}

impl CommitSession {
    pub fn evidence_file(&self) -> PathBuf {
        self.dir.join(evidence_file(self.step))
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
            let time = clock.target(now());
            ensure!(
                time <= self.last_slot_time,
                "step {}: no slot is left to commit in before the deadline",
                self.step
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
        self.settle(&this).await
    }

    /// Waits for the block of the try's slot; `None` if the slot was missed.
    async fn settle(&self, t: &Try) -> Result<Option<Landed>> {
        sleep_until(Duration::from_secs(t.slot_time)).await;
        loop {
            match self.look(t).await {
                Ok(Seen::Landed(landed)) => return Ok(Some(landed)),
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
                now().as_secs() <= self.last_slot_time + self.committer.clock.slot_secs,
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
            block = c.rpc.block_head(Some(block.number - 1)).await?;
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
            let data = calldata(&t.opening, t.slot_time);
            let why = c
                .rpc
                .revert_reason(&c.operator.address, &c.session_log, &data, block.number)
                .await;
            return Ok(Seen::Refused(why.unwrap_or("it reverted".into())));
        }
        Ok(match committed_round(&receipt, &t.opening) {
            Some(round) => Seen::Landed(Landed {
                block_number: block.number,
                gas_used: receipt.gas_used,
                round,
            }),
            None => Seen::Refused("no Committed event with this commitment".into()),
        })
    }

    /// Waits for the drand round, and saves the evidence of the step. The
    /// request may be sent once this returns.
    pub(crate) async fn reveal(
        &self,
        this: &Try,
        landed: Landed,
        misses: u32,
        stages: &Stages,
    ) -> Result<Committed> {
        let since = |t: Instant| t.elapsed().as_millis() as u64;
        let connect_to_commitment = since(stages.connected);
        info!(
            "step {}: committed in block {} (slot {}), {connect_to_commitment} ms after connecting; drand round {}",
            self.step, landed.block_number, this.slot_time, landed.round
        );
        let beacon = self.round(landed.round, this.slot_time).await?;
        let connect_to_drand = since(stages.connected);
        let drand_randomness = beacon.randomness();
        let value = this.opening.value(&drand_randomness);
        save_new(
            &self.dir.join(format!("drand-{}.json", self.step)),
            &json!({
                "round": beacon.round,
                "sigG1": hex0x(&g1_eip2537(&beacon.signature)?),
            }),
        )?;
        let timings = Timings {
            mpc_setup: stages.mpc_setup.as_millis() as u64,
            handshake: (stages.handshake_done - stages.connected).as_millis() as u64,
            connect_to_commitment,
            connect_to_drand,
            connect_to_request: since(stages.connected),
            idle: since(stages.handshake_done),
        };
        save_new(
            &self.evidence_file(),
            &Evidence {
                opening: this.opening.clone(),
                commitment: this.opening.commitment(),
                slot_time: this.slot_time,
                drand_round: beacon.round,
                drand_randomness,
                value,
                drand_signature: beacon.signature,
                tx_hash: this.tx_hash.clone(),
                block_number: landed.block_number,
                gas_used: landed.gas_used,
                misses,
                timings,
            },
        )?;
        info!(
            "step {}: MPC setup {} ms, handshake {} ms, drand {} ms and request {} ms after connecting, idle {} ms, \
             {misses} miss(es)",
            self.step,
            timings.mpc_setup,
            timings.handshake,
            timings.connect_to_drand,
            timings.connect_to_request,
            timings.idle
        );
        if stages.handshake_done.elapsed() > MAX_IDLE {
            warn!(
                "the server waited more than {} s for the request; it may have closed the connection",
                MAX_IDLE.as_secs()
            );
        }
        Ok(Committed {
            handshake: this.opening.handshake,
            value,
        })
    }

    async fn round(&self, round: u64, slot_time: u64) -> Result<VerifiedBeacon> {
        let drand = &self.committer.drand;
        let due = drand.info.round_time(round);
        ensure!(
            (slot_time..=slot_time + MAX_ROUND_DELAY).contains(&due),
            "drand round {round} is due at {due}, but the slot was {slot_time}: the session log uses another drand \
             chain than drand_chain_hash"
        );
        sleep_until(Duration::from_secs(due)).await;
        loop {
            match drand.fetch(Some(round)).await {
                Ok(beacon) => return Ok(beacon),
                Err(e) if now() > Duration::from_secs(due) + DRAND_PATIENCE => {
                    return Err(e.context(format!("drand round {round}")))
                }
                Err(_) => tokio::time::sleep(POLL).await,
            }
        }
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

/// The drand round in the `Committed` event for `o`.
fn committed_round(receipt: &Receipt, o: &Opening) -> Option<u64> {
    let topics = [
        keccak256(COMMITTED_SIG.as_bytes()),
        word(&o.account),
        o.question.to_be_bytes(),
    ]
    .map(|t| hex0x(&t));
    receipt.logs.iter().find_map(|log| {
        let data = hex::decode(log.data.trim_start_matches("0x")).ok()?;
        let (step, rest) = data.split_first_chunk::<32>()?;
        let (c, round) = rest.split_first_chunk::<32>()?;
        (log.address.eq_ignore_ascii_case(&hex0x(&o.session_log))
            && log.topics == topics
            && *step == word(&o.step.to_be_bytes())
            && *c == o.commitment())
        .then(|| decode_u64(round).ok())?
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
        };
        // Slots at 1000, 1012, 1024; 3.7 s are needed before one.
        for (millis, slot) in [
            (0, 1_000),
            (996_300, 1_000),
            (996_301, 1_012),
            (1_008_300, 1_012),
            (1_008_301, 1_024),
            (1_012_000, 1_024),
        ] {
            assert_eq!(clock.target(Duration::from_millis(millis)), slot);
        }
    }
}
