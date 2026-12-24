//! The `GUARD-CONTEXT` line, and the time window that it opens.

use super::eth::{hex0x, parse_b32, Address};
use super::rpc::{quantity, rpc};
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use serde_json::json;

/// The block that a slot reads.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Block {
    pub number: u64,
    pub hash: String,
    pub timestamp: u64,
}

/// The agent that a slot is of.
#[derive(Debug, Clone)]
pub struct Identity {
    pub chain_id: u64,
    pub account: Address,
    pub identity_registry: Address,
    /// uint256, canonical decimal
    pub agent_id: String,
    pub aid_hash: [u8; 32],
}

/// All `GUARD-CONTEXT` fields (see `guard-action-spec`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardContext {
    pub chain_id: u64,
    pub account: String,
    pub identity_registry: String,
    pub agent_id: String,
    pub aid_hash: String,
    pub slot: u64,
    pub not_before: u64,
    pub deadline: u64,
    /// The head of the trace.
    pub input_commitment: String,
    /// The block that the trace reads (only its number is in the line).
    pub block: Block,
}

impl GuardContext {
    pub fn new(
        agent: &Identity,
        slot: u64,
        (not_before, deadline): (u64, u64),
        block: Block,
        input_commitment: &[u8; 32],
    ) -> Self {
        Self {
            chain_id: agent.chain_id,
            account: agent.account.to_hex(),
            identity_registry: agent.identity_registry.to_hex(),
            agent_id: agent.agent_id.clone(),
            aid_hash: hex0x(&agent.aid_hash),
            slot,
            not_before,
            deadline,
            input_commitment: hex0x(input_commitment),
            block,
        }
    }

    /// A context whose line is at least as long as any other's.
    pub fn longest() -> Self {
        let word = [0xff; 32];
        let agent = Identity {
            chain_id: u64::MAX,
            account: Address([0xff; 20]),
            identity_registry: Address([0xff; 20]),
            agent_id: "9".repeat(78), // uint256
            aid_hash: word,
        };
        let block = Block {
            number: u64::MAX,
            hash: hex0x(&word),
            timestamp: u64::MAX,
        };
        Self::new(&agent, u64::MAX, (u64::MAX, u64::MAX), block, &word)
    }

    /// The exact line placed in the first user message.
    pub fn line(&self) -> String {
        format!(
            "GUARD-CONTEXT chainId={} account={} identityRegistry={} agentId={} aidHash={} slot={} notBefore={} deadline={} blockNumber={} inputCommitment={}",
            self.chain_id,
            self.account,
            self.identity_registry,
            self.agent_id,
            self.aid_hash,
            self.slot,
            self.not_before,
            self.deadline,
            self.block.number,
            self.input_commitment
        )
    }
}

pub async fn fetch_block(url: &str, number: u64) -> Result<Block> {
    let params = json!([format!("{number:#x}"), false]);
    let b = rpc(url, "eth_getBlockByNumber", params).await?;
    let number = |field: &str| quantity(&b[field]).with_context(|| format!("block.{field}"));
    let hash = b["hash"].as_str().context("block.hash missing")?;
    Ok(Block {
        number: number("number")?,
        hash: hex0x(&parse_b32(hash).context("block.hash")?),
        timestamp: number("timestamp")?,
    })
}

/// Clock slack that a verifier allows between the block and the session time.
pub const CLOCK_SLACK_SECS: u64 = 30;

/// The window of a run must be open after its block.
pub fn check_window(block: &Block, not_before: u64, deadline: u64) -> Result<()> {
    ensure!(
        deadline > block.timestamp && deadline > not_before,
        "deadline {deadline} is not after notBefore {not_before} and the block's timestamp {}",
        block.timestamp
    );
    Ok(())
}

/// Time the slot's sessions may take before proving starts.
pub const SESSION_BUDGET_SECS: u64 = 120;

/// The account's retry window (guard `GuardSessionAbort.DELIVERY_RETRY_WINDOW`): evidence delivered later than this
/// before the deadline does not excuse an abort (audit recheck C3-1), so the proof must land before it.
pub const DELIVERY_RETRY_WINDOW_SECS: u64 = 300;

/// The least `[guard] zk_proving_secs` the agent takes (audit A1, recheck 2):
/// no SP1 proof of a slot takes less, and a value of 0 or 1 would let the
/// window check pass for any window.
pub const MIN_ZK_PROVING_SECS: u64 = 60;

/// `[guard] zk_proving_secs`, if set, is at least [`MIN_ZK_PROVING_SECS`].
pub fn check_zk_proving_secs(zk_proving_secs: Option<u64>) -> Result<()> {
    let p = zk_proving_secs.unwrap_or(MIN_ZK_PROVING_SECS);
    ensure!(
        p >= MIN_ZK_PROVING_SECS,
        "[guard] zk_proving_secs = {p}: below the floor of {MIN_ZK_PROVING_SECS}s; set the proving time of the \
         machine that proves (audit A1)"
    );
    Ok(())
}

/// Every slot (audit recheck 3, N4): the window from `now` to `deadline` must
/// hold the sessions and then the account's retry window, or no failed
/// delivery can ever be excused (evidence must land before the retry window
/// opens). With a slot proof (audit A1) it must also hold two proofs (one
/// retry), or the proof lands too late. An account whose verifier is a
/// `ZkSlotVerifier` (`zk_slot`) needs `zk_proving_secs`: fail closed.
pub fn check_proving_room(
    now: u64,
    deadline: u64,
    zk_slot: bool,
    zk_proving_secs: Option<u64>,
) -> Result<()> {
    check_zk_proving_secs(zk_proving_secs)?;
    let left = deadline.saturating_sub(now);
    let least = SESSION_BUDGET_SECS + DELIVERY_RETRY_WINDOW_SECS;
    ensure!(
        left >= least,
        "decision window has {left}s left, less than {least}s ({SESSION_BUDGET_SECS}s of sessions + the account's \
         {DELIVERY_RETRY_WINDOW_SECS}s retry window): evidence could never be delivered before the retry window, \
         so no failed delivery would be excused; raise the AID's run.deadlineSecs (no session opened)"
    );
    let Some(p) = zk_proving_secs else {
        if zk_slot {
            bail!(
                "the account's verifier is a ZkSlotVerifier, so the slot needs an SP1 proof before its deadline; \
                 set [guard] zk_proving_secs (at least {MIN_ZK_PROVING_SECS}) to the proving time of the machine \
                 that proves (no session opened)"
            );
        }
        return Ok(());
    };
    let need = least.saturating_add(p.saturating_mul(2));
    ensure!(
        left >= need,
        "decision window has {left}s left, the slot proof needs {need}s ({SESSION_BUDGET_SECS}s of sessions + 2 x \
         zk_proving_secs {p}s + the {DELIVERY_RETRY_WINDOW_SECS}s retry window); raise the AID's run.deadlineSecs"
    );
    Ok(())
}

/// Check the notarised session time `t` against the window of an AID that
/// allows `deadline_secs` from the block to the deadline (spec v1.1 rule 5);
/// returns the violated rules.
pub fn check_session_time(ctx: &GuardContext, t: u64, deadline_secs: u64) -> Vec<String> {
    let ts = ctx.block.timestamp;
    let mut v = Vec::new();
    // Either way round: the time of the run can be a little earlier than its block.
    if ts.abs_diff(ctx.not_before) > deadline_secs {
        v.push(format!(
            "notBefore {} is more than {deadline_secs} s away from the block time {ts}",
            ctx.not_before
        ));
    }
    if ts > t + CLOCK_SLACK_SECS || t.saturating_sub(ts) > deadline_secs {
        v.push(format!(
            "session time {t} and block timestamp {ts} violate ts <= t + {CLOCK_SLACK_SECS} and t - ts <= {deadline_secs}"
        ));
    }
    if t > ctx.deadline || ctx.deadline - t > deadline_secs {
        v.push(format!(
            "session time {t} and deadline {} violate t <= deadline and deadline - t <= {deadline_secs}",
            ctx.deadline
        ));
    }
    v
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const TS: u64 = 1_700_000_000;

    pub fn context(not_before: u64, deadline: u64) -> GuardContext {
        let agent = Identity {
            chain_id: 31337,
            account: Address([0xaa; 20]),
            identity_registry: Address([0xbb; 20]),
            agent_id: "42".into(),
            aid_hash: [0x22; 32],
        };
        let block = Block {
            number: 7,
            hash: hex0x(&[0x11; 32]),
            timestamp: TS,
        };
        GuardContext::new(&agent, 9, (not_before, deadline), block, &[0x33; 32])
    }

    #[test]
    fn line_format() {
        let line = context(TS, TS + 600).line();
        let hex = |byte: &str, n: usize| format!("0x{}", byte.repeat(n));
        assert_eq!(
            line,
            format!(
                "GUARD-CONTEXT chainId=31337 account={} identityRegistry={} agentId=42 aidHash={} slot=9 \
                 notBefore=1700000000 deadline=1700000600 blockNumber=7 inputCommitment={}",
                hex("aa", 20),
                hex("bb", 20),
                hex("22", 32),
                hex("33", 32)
            )
        );
        assert!(GuardContext::longest().line().len() > line.len());
    }

    #[test]
    fn windows_end_after_they_start() {
        let block = context(0, 0).block;
        check_window(&block, TS - 1, TS + 600).unwrap();
        assert!(check_window(&block, TS - 1000, TS).is_err());
        assert!(check_window(&block, TS + 5, TS + 5).is_err());
    }

    #[test]
    fn proving_room() {
        // Audit recheck 3, N4: every slot needs the sessions and the retry window.
        assert!(check_proving_room(0, 120 + 300, false, None).is_ok());
        for (now, deadline) in [(0, 10), (0, 299), (0, 419), (1000, 1300)] {
            let e = check_proving_room(now, deadline, false, None).unwrap_err();
            assert!(
                e.to_string()
                    .contains("no failed delivery would be excused"),
                "{e}"
            );
        }
        assert!(check_proving_room(0, 120 + 1800 + 300, false, Some(900)).is_ok());
        assert!(check_proving_room(0, 120 + 1800 + 300, true, Some(900)).is_ok());
        let e = check_proving_room(100, 1000, true, Some(900)).unwrap_err();
        assert!(e.to_string().contains("needs 2220s"), "{e}");
        assert!(check_proving_room(0, 1000, true, Some(u64::MAX)).is_err());
    }

    /// Audit A1 (recheck 2): a ZkSlotVerifier account needs zk_proving_secs,
    /// and 0 or 1 is no proving time.
    #[test]
    fn proving_room_fails_closed() {
        let e = check_proving_room(0, 100_000, true, None).unwrap_err();
        assert!(e.to_string().contains("ZkSlotVerifier"), "{e}");
        for tiny in [0, 1, MIN_ZK_PROVING_SECS - 1] {
            let e = check_proving_room(0, 100_000, false, Some(tiny)).unwrap_err();
            assert!(e.to_string().contains("below the floor"), "{e}");
        }
        assert!(check_zk_proving_secs(Some(MIN_ZK_PROVING_SECS)).is_ok());
        assert!(check_zk_proving_secs(None).is_ok());
    }

    #[test]
    fn session_time_rules() {
        let check = |not_before, deadline, t| {
            check_session_time(&context(not_before, deadline), t, 600).is_empty()
        };
        assert!(check(TS, TS + 600, TS + 5));
        assert!(check(TS - 24, TS + 576, TS + 5));
        assert!(!check(TS, TS + 700, TS + 601)); // stale at t
        assert!(!check(TS, TS + 560, TS - 31)); // block from the future
        assert!(!check(TS, TS + 700, TS + 50)); // deadline too far
        assert!(!check(TS, TS + 100, TS + 101)); // too late
        assert!(!check(TS + 601, TS + 602, TS + 5)); // notBefore too late
    }
}
