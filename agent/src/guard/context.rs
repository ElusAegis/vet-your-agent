//! The `GUARD-CONTEXT` line and the freshness block behind `inputCommitment`.

use super::aid::AidFreshness;
use super::eth::{
    from_hex0x, hex0x, keccak256, parse_b32, parse_u256_dec, selector, u128_word, Address,
};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};

/// A block the agent saw; `inputCommitment = keccak256(abi.encode(number, hash))`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Block {
    pub number: u64,
    pub hash: String,
    pub timestamp: u64,
}

impl Block {
    pub fn new(number: u64, hash: &str, timestamp: u64) -> Result<Self> {
        Ok(Self {
            number,
            hash: hex0x(&parse_b32(hash).context("block hash")?),
            timestamp,
        })
    }

    pub fn input_commitment(&self) -> [u8; 32] {
        let mut enc = Vec::with_capacity(64);
        enc.extend_from_slice(&u128_word(self.number as u128));
        enc.extend_from_slice(&parse_b32(&self.hash).expect("validated in Block::new"));
        keccak256(&enc)
    }
}

/// All `GUARD-CONTEXT` fields (see `guard-action-spec`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardContext {
    pub chain_id: u64,
    pub account: String,
    pub identity_registry: String,
    /// uint256, canonical decimal
    pub agent_id: String,
    pub aid_hash: String,
    pub slot: u64,
    pub not_before: u64,
    pub deadline: u64,
    pub input_commitment: String,
    /// The block behind `inputCommitment` (not part of the line)
    pub block: Block,
}

impl GuardContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_id: u64,
        account: &str,
        identity_registry: &str,
        agent_id: &str,
        aid_hash: [u8; 32],
        slot: u64,
        not_before: u64,
        deadline: u64,
        block: Block,
    ) -> Result<Self> {
        // `notBefore` is the block's own time (`plan_window`), or a little earlier when the AID pins both to a docket
        // whose seed block comes after the dispute (`trace.context`).
        if deadline <= block.timestamp {
            bail!(
                "deadline {deadline} is not after the freshness block's timestamp {}",
                block.timestamp
            );
        }
        if deadline <= not_before {
            bail!("deadline {deadline} must be after notBefore {not_before}");
        }
        parse_u256_dec(agent_id).context("agentId")?;
        Ok(Self {
            chain_id,
            account: Address::parse(account).context("account")?.to_hex(),
            identity_registry: Address::parse(identity_registry)
                .context("identityRegistry")?
                .to_hex(),
            agent_id: super::eth::canonical_u256_dec(agent_id)?,
            aid_hash: hex0x(&aid_hash),
            slot,
            not_before,
            deadline,
            input_commitment: hex0x(&block.input_commitment()),
            block,
        })
    }

    /// A context whose line is at least as long as any other's.
    pub fn longest() -> Self {
        let address = Address([0xff; 20]).to_hex();
        let word = hex0x(&[0xff; 32]);
        Self {
            chain_id: u64::MAX,
            account: address.clone(),
            identity_registry: address,
            agent_id: "9".repeat(78), // uint256
            aid_hash: word.clone(),
            slot: u64::MAX,
            not_before: u64::MAX,
            deadline: u64::MAX,
            input_commitment: word.clone(),
            block: Block {
                number: u64::MAX,
                hash: word,
                timestamp: u64::MAX,
            },
        }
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

/// Clock slack the attester allows between the block and the session time.
pub const CLOCK_SLACK_SECS: u64 = 30;

/// Pick `(notBefore, deadline)` for a block with timestamp `ts` at local
/// time `now`, within the AID's freshness bounds (spec v1.1 rule 5):
/// `notBefore = ts`, `deadline = now + min(validity, maxDecisionAgeSecs)`.
/// Fails if the block is already too old (or too far in the future) for a
/// session starting now.
pub fn plan_window(
    ts: u64,
    now: u64,
    f: &AidFreshness,
    validity_secs: Option<u64>,
) -> Result<(u64, u64)> {
    if ts > now + CLOCK_SLACK_SECS {
        bail!("freshness block timestamp {ts} is more than {CLOCK_SLACK_SECS}s ahead of the local clock {now}");
    }
    if now.saturating_sub(ts) > f.max_staleness_secs {
        bail!(
            "freshness block is {}s old, more than aid.freshness.maxStalenessSecs = {}; use a newer block",
            now - ts,
            f.max_staleness_secs
        );
    }
    let age = validity_secs
        .unwrap_or(f.max_decision_age_secs)
        .clamp(1, f.max_decision_age_secs);
    let deadline = now + age;
    if deadline <= ts {
        bail!("deadline {deadline} would not be after notBefore {ts}; raise maxDecisionAgeSecs");
    }
    Ok((ts, deadline))
}

/// Time the slot's sessions may take before proving starts (slot proof mode).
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
    match zk_proving_secs {
        Some(p) if p < MIN_ZK_PROVING_SECS => bail!(
            "[guard] zk_proving_secs = {p}: below the floor of {MIN_ZK_PROVING_SECS}s; set the proving time of the \
             machine that proves (audit A1)"
        ),
        _ => Ok(()),
    }
}

/// Every slot (audit recheck 3, N4): the window from `now` to `deadline` must
/// hold the sessions and then the account's retry window, or no failed
/// delivery can ever be excused (evidence must land before the retry window
/// opens), attester path included. Slot proof mode (audit A1): it must also
/// hold two proofs (one retry), or the proof lands too late. An account whose
/// verifier is a `ZkSlotVerifier` (`zk_slot`) needs `zk_proving_secs`, traced
/// or not: fail closed.
pub fn check_proving_room(
    now: u64,
    deadline: u64,
    zk_slot: bool,
    zk_proving_secs: Option<u64>,
) -> Result<()> {
    check_zk_proving_secs(zk_proving_secs)?;
    let left = deadline.saturating_sub(now);
    let least = SESSION_BUDGET_SECS + DELIVERY_RETRY_WINDOW_SECS;
    if left < least {
        bail!(
            "decision window has {left}s left, less than {least}s ({SESSION_BUDGET_SECS}s of sessions + the account's \
             {DELIVERY_RETRY_WINDOW_SECS}s retry window): evidence could never be delivered before the retry window, \
             so no failed delivery would be excused; raise aid.freshness.maxDecisionAgeSecs / validity_secs or the \
             pinned window (no session opened)"
        );
    }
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
    let need = SESSION_BUDGET_SECS + 2 * p + DELIVERY_RETRY_WINDOW_SECS;
    if left < need {
        bail!(
            "decision window has {left}s left, the slot proof needs {need}s ({SESSION_BUDGET_SECS}s of sessions + 2 x zk_proving_secs {p}s + the {DELIVERY_RETRY_WINDOW_SECS}s retry window); raise aid.freshness.maxDecisionAgeSecs / validity_secs or the pinned window"
        );
    }
    Ok(())
}

/// Check the notarised session time `t` against the window (spec v1.1
/// rule 5); returns the violated rules.
pub fn check_session_time(ctx: &GuardContext, t: u64, f: &AidFreshness) -> Vec<String> {
    let ts = ctx.block.timestamp;
    let mut v = Vec::new();
    // Either way round: see the note in `GuardContext::new`.
    if ts.abs_diff(ctx.not_before) > f.max_staleness_secs {
        v.push(format!(
            "notBefore {} is more than maxStalenessSecs away from the block time {ts}",
            ctx.not_before
        ));
    }
    if ts > t + CLOCK_SLACK_SECS || t.saturating_sub(ts) > f.max_staleness_secs {
        v.push(format!(
            "session time {t} and block timestamp {ts} violate ts <= t + {CLOCK_SLACK_SECS} and t - ts <= {}",
            f.max_staleness_secs
        ));
    }
    if t > ctx.deadline || ctx.deadline - t > f.max_decision_age_secs {
        v.push(format!(
            "session time {t} and deadline {} violate t <= deadline and deadline - t <= {}",
            ctx.deadline, f.max_decision_age_secs
        ));
    }
    v
}

/// The JSON-RPC `error` object a node answered.
#[derive(Debug)]
pub struct RpcError {
    pub method: String,
    pub error: Value,
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: RPC error {}", self.method, self.error)
    }
}

impl std::error::Error for RpcError {}

impl RpcError {
    /// The call's execution reverted (EIP-1474 code 3, or a node's
    /// "execution reverted" / "revert" message), as opposed to a node that
    /// failed to answer (rate limit, timeout, missing state, ...).
    pub fn is_revert(&self) -> bool {
        let msg = self.error["message"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        // -32015: some nodes' "VM execution error" for a reverted call (audit recheck F6).
        matches!(self.error["code"].as_i64(), Some(3) | Some(-32015)) || msg.contains("revert")
    }
}

/// Whether `e` is a node's answer that the call reverted.
pub fn is_revert(e: &anyhow::Error) -> bool {
    e.chain()
        .find_map(|c| c.downcast_ref::<RpcError>())
        .is_some_and(RpcError::is_revert)
}

/// Minimal JSON-RPC call.
pub async fn rpc(url: &str, method: &str, params: Value) -> Result<Value> {
    let resp: Value = reqwest::Client::new()
        .post(url)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        .send()
        .await
        .with_context(|| format!("{method} request to {url}"))?
        .error_for_status()?
        .json()
        .await
        .with_context(|| format!("{method}: invalid JSON response"))?;
    if let Some(err) = resp.get("error") {
        return Err(RpcError {
            method: method.to_owned(),
            error: err.clone(),
        }
        .into());
    }
    resp.get("result")
        .cloned()
        .with_context(|| format!("{method}: no result"))
}

fn hex_u64(v: &Value, field: &str) -> Result<u64> {
    let s = v[field]
        .as_str()
        .with_context(|| format!("block.{field} missing"))?;
    u64::from_str_radix(s.trim_start_matches("0x"), 16).with_context(|| format!("block.{field}"))
}

/// Latest block via `eth_getBlockByNumber("latest", false)`.
pub async fn fetch_latest_block(url: &str) -> Result<Block> {
    let b = rpc(url, "eth_getBlockByNumber", json!(["latest", false])).await?;
    Block::new(
        hex_u64(&b, "number")?,
        b["hash"].as_str().context("block.hash missing")?,
        hex_u64(&b, "timestamp")?,
    )
}

pub async fn fetch_block(url: &str, number: u64) -> Result<Block> {
    let b = rpc(
        url,
        "eth_getBlockByNumber",
        json!([format!("{number:#x}"), false]),
    )
    .await?;
    Block::new(
        hex_u64(&b, "number")?,
        b["hash"].as_str().context("block.hash missing")?,
        hex_u64(&b, "timestamp")?,
    )
}

/// `GuardAccount.nextSlot()` of `account` (`function nextSlot() view returns (uint64)`).
pub async fn fetch_next_slot(url: &str, account: &Address) -> Result<u64> {
    let out = eth_call(url, account, &selector("nextSlot()"), "latest").await?;
    decode_u64_word(&out)
        .with_context(|| format!("nextSlot() of {} (is it a GuardAccount?)", account.to_hex()))
}

/// `eth_call` of `data` on `to`; `block` is a tag or a `0x` block number.
pub async fn eth_call(url: &str, to: &Address, data: &[u8], block: &str) -> Result<Vec<u8>> {
    let params = json!([{"to": to.to_hex(), "data": hex0x(data)}, block]);
    let out = rpc(url, "eth_call", params).await?;
    from_hex0x(out.as_str().context("eth_call: result is not a string")?)
}

fn decode_u64_word(b: &[u8]) -> Result<u64> {
    if b.len() != 32 {
        bail!("expected one ABI word, got {} bytes", b.len());
    }
    if b[..24].iter().any(|&x| x != 0) {
        bail!("value does not fit uint64");
    }
    Ok(u64::from_be_bytes(b[24..].try_into().expect("8 bytes")))
}

/// Check that the RPC endpoint serves `chain_id`.
pub async fn check_chain_id(url: &str, chain_id: u64) -> Result<()> {
    let got = rpc(url, "eth_chainId", json!([])).await?;
    let got = u64::from_str_radix(
        got.as_str()
            .context("eth_chainId")?
            .trim_start_matches("0x"),
        16,
    )?;
    if got != chain_id {
        bail!("RPC {url} serves chain {got}, configured chainId is {chain_id}");
    }
    Ok(())
}

/// Audit V7-6: the account excuses a failed delivery only when a plain key
/// sends it as the transaction itself; from a contract, a smart wallet or an
/// EIP-7702 delegated key the whole transaction reverts
/// (`DeliveryNotDirect`), so such a host could never show that it delivered.
/// Refuses `who` at `addr` unless `eth_getCode` is empty.
pub async fn check_plain_sender(url: &str, who: &str, addr: &[u8; 20]) -> Result<()> {
    let code = rpc(url, "eth_getCode", json!([hex0x(addr), "latest"])).await?;
    plain_sender(who, addr, code.as_str().context("eth_getCode")?)
}

/// [`check_plain_sender`] on the code read.
pub fn plain_sender(who: &str, addr: &[u8; 20], code: &str) -> Result<()> {
    let code = code.trim_start_matches("0x").to_ascii_lowercase();
    if code.is_empty() {
        return Ok(());
    }
    let what = match code.strip_prefix("ef0100") {
        Some(to) if to.len() == 40 => format!("an EIP-7702 delegated key (delegated to 0x{to})"),
        _ => format!(
            "a contract or smart wallet ({} bytes of code)",
            code.len() / 2
        ),
    };
    bail!(
        "{who} {} is {what}: the account excuses a failed delivery only when a plain key sends it as the \
         transaction itself (from any other sender the transaction reverts, DeliveryNotDirect), so this host \
         could never show that it delivered and every failed trade would be slashed. Use a plain key \
         (undelegated EOA) for delivery",
        hex0x(addr)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block() -> Block {
        Block::new(
            7,
            "0x1111111111111111111111111111111111111111111111111111111111111111",
            1_700_000_000,
        )
        .unwrap()
    }

    #[test]
    fn commitment_is_abi_encoded_keccak() {
        let mut enc = vec![0u8; 31];
        enc.push(7);
        enc.extend_from_slice(&[0x11; 32]);
        assert_eq!(block().input_commitment(), keccak256(&enc));
    }

    #[test]
    fn line_format() {
        let ctx = GuardContext::new(
            31337,
            "0x00000000000000000000000000000000000000AA",
            "0x00000000000000000000000000000000000000bb",
            "0042",
            [0x22; 32],
            9,
            1_700_000_000,
            1_700_000_600,
            block(),
        )
        .unwrap();
        let line = ctx.line();
        assert!(line.starts_with("GUARD-CONTEXT chainId=31337 account=0x00000000000000000000000000000000000000aa identityRegistry=0x00000000000000000000000000000000000000bb agentId=42 aidHash=0x2222"));
        assert!(line.contains(
            " slot=9 notBefore=1700000000 deadline=1700000600 blockNumber=7 inputCommitment=0x"
        ));
        assert_eq!(line.lines().count(), 1);
    }

    #[test]
    fn rejects_stale_or_inverted_windows() {
        let mk = |nb, dl| {
            GuardContext::new(
                1,
                "0x00000000000000000000000000000000000000aa",
                "0x00000000000000000000000000000000000000bb",
                "1",
                [0; 32],
                1,
                nb,
                dl,
                block(),
            )
        };
        assert!(mk(1_699_999_999, 1_800_000_000).is_ok());
        assert!(mk(1_699_999_000, 1_700_000_000).is_err());
        assert!(mk(1_700_000_000, 1_700_000_000).is_err());
    }

    fn fresh() -> AidFreshness {
        AidFreshness {
            max_staleness_secs: 120,
            max_decision_age_secs: 600,
        }
    }

    #[test]
    fn proving_room() {
        // Audit recheck 3, N4: every path needs the sessions and the retry
        // window, attester path (no proof) included.
        assert!(check_proving_room(0, 120 + 300, false, None).is_ok());
        for (now, deadline) in [(0, 10), (0, 299), (0, 419), (1000, 1300)] {
            let e = check_proving_room(now, deadline, false, None).unwrap_err();
            assert!(
                format!("{e:#}").contains("no failed delivery would be excused"),
                "{e:#}"
            );
        }
        assert!(check_proving_room(0, 120 + 1800 + 300, false, Some(900)).is_ok());
        assert!(check_proving_room(0, 120 + 1800 + 300, true, Some(900)).is_ok());
        let e = check_proving_room(100, 1000, true, Some(900))
            .unwrap_err()
            .to_string();
        assert!(e.contains("needs 2220s"), "{e}");
    }

    /// Audit A1 (recheck 2): a ZkSlotVerifier account needs zk_proving_secs,
    /// traced or not, and 0 or 1 is no proving time.
    #[test]
    fn proving_room_fails_closed() {
        let e = check_proving_room(0, 100_000, true, None).unwrap_err();
        assert!(e.to_string().contains("ZkSlotVerifier"), "{e}");
        for tiny in [0, 1, MIN_ZK_PROVING_SECS - 1] {
            let e = check_proving_room(0, 100_000, false, Some(tiny)).unwrap_err();
            assert!(e.to_string().contains("below the floor"), "{e}");
            assert!(check_zk_proving_secs(Some(tiny)).is_err());
        }
        assert!(check_zk_proving_secs(Some(MIN_ZK_PROVING_SECS)).is_ok());
        assert!(check_zk_proving_secs(None).is_ok());
    }

    #[test]
    fn window_within_freshness() {
        let f = fresh();
        assert_eq!(plan_window(1000, 1010, &f, None).unwrap(), (1000, 1610));
        assert_eq!(plan_window(1000, 1010, &f, Some(60)).unwrap(), (1000, 1070));
        assert_eq!(
            plan_window(1000, 1010, &f, Some(9999)).unwrap(),
            (1000, 1610)
        );
        assert!(plan_window(1000, 1121, &f, None).is_err()); // stale
        assert!(plan_window(1100, 1000, &f, None).is_err()); // future block
    }

    #[test]
    fn session_time_rules() {
        let f = fresh();
        let mk = |nb, dl| {
            GuardContext::new(
                1,
                "0x00000000000000000000000000000000000000aa",
                "0x00000000000000000000000000000000000000bb",
                "1",
                [0; 32],
                1,
                nb,
                dl,
                block(),
            )
            .unwrap()
        };
        let ts = 1_700_000_000;
        let ctx = mk(ts, ts + 600);
        assert!(check_session_time(&ctx, ts + 5, &f).is_empty());
        assert!(check_session_time(&mk(ts - 24, ts + 576), ts + 5, &f).is_empty());
        assert!(!check_session_time(&ctx, ts + 121, &f).is_empty()); // stale at t
        assert!(!check_session_time(&ctx, ts - 31, &f).is_empty()); // block from the future
        assert!(!check_session_time(&mk(ts, ts + 700), ts + 50, &f).is_empty()); // deadline too far
        assert!(!check_session_time(&mk(ts + 200, ts + 300), ts + 5, &f).is_empty());
        // notBefore too late
    }

    #[test]
    fn decodes_next_slot() {
        assert_eq!(decode_u64_word(&u128_word(42)).unwrap(), 42);
        assert!(decode_u64_word(&[]).is_err());
        assert!(decode_u64_word(&[0xff; 32]).is_err());
    }

    /// Audit V7-6: a plain key passes; a delegated key or a contract is
    /// refused, with the reason.
    #[test]
    fn delivery_needs_a_plain_key() {
        let a = [0x11; 20];
        plain_sender("host", &a, "0x").unwrap();
        plain_sender("host", &a, "").unwrap();
        let e = plain_sender(
            "host",
            &a,
            "0xef01002222222222222222222222222222222222222222",
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("EIP-7702 delegated key"), "{e}");
        assert!(
            e.contains("0x2222222222222222222222222222222222222222"),
            "{e}"
        );
        assert!(e.contains("DeliveryNotDirect"), "{e}");
        let e = plain_sender("delivery_address", &a, "0x6080604052")
            .unwrap_err()
            .to_string();
        assert!(e.contains("contract or smart wallet (5 bytes"), "{e}");
    }
}
