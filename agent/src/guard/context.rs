//! The `GUARD-CONTEXT` line and the freshness block behind `inputCommitment`.

use super::eth::{hex0x, keccak256, parse_b32, parse_u256_dec, u128_word, Address};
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
        if not_before < block.timestamp {
            bail!(
                "notBefore {not_before} is before the freshness block's timestamp {}",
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

    /// The exact line placed in the first user message.
    pub fn line(&self) -> String {
        format!(
            "GUARD-CONTEXT chainId={} account={} identityRegistry={} agentId={} aidHash={} slot={} notBefore={} deadline={} inputCommitment={}",
            self.chain_id,
            self.account,
            self.identity_registry,
            self.agent_id,
            self.aid_hash,
            self.slot,
            self.not_before,
            self.deadline,
            self.input_commitment
        )
    }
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
        bail!("{method}: RPC error {err}");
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
        assert!(
            line.contains(" slot=9 notBefore=1700000000 deadline=1700000600 inputCommitment=0x")
        );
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
        assert!(mk(1_699_999_999, 1_800_000_000).is_err());
        assert!(mk(1_700_000_000, 1_700_000_000).is_err());
    }
}
