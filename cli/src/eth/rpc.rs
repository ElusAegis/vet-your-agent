//! The chain over JSON-RPC, as far as a commitment needs it.

use crate::encoding::{hex0x, keccak256};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::time::Duration;

/// 4-byte function selector of a signature such as `nextSlot()`.
pub fn selector(signature: &str) -> [u8; 4] {
    keccak256(signature.as_bytes())[..4].try_into().unwrap()
}

/// The `uint64` in one ABI word.
pub fn decode_u64(b: &[u8]) -> Result<u64> {
    if b.len() != 32 {
        bail!("expected one ABI word, got {} bytes", b.len());
    }
    let (lead, value) = b.split_at(24);
    if lead.iter().any(|&x| x != 0) {
        bail!("the word exceeds uint64");
    }
    Ok(value.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
}

/// A JSON-RPC error object from the node (e.g. "execution reverted"), as
/// opposed to a transport failure.
#[derive(Debug)]
pub struct NodeError(pub Value);

impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RPC error {}", self.0)
    }
}

impl std::error::Error for NodeError {}

impl NodeError {
    fn is_revert(&self) -> bool {
        // A few nodes answer with plain text instead of an object.
        let whole = self.0.to_string();
        let message = self.0["message"].as_str().unwrap_or(&whole);
        // EIP-1474's code 3; -32015 is some nodes' "VM execution error" for a reverted call.
        matches!(self.0["code"].as_i64(), Some(3 | -32015))
            || message.to_ascii_lowercase().contains("revert")
    }
}

/// Whether `e` is a node's answer that the call reverted, as opposed to a node
/// that failed to answer (rate limit, timeout, missing state, ...).
pub fn is_revert(e: &anyhow::Error) -> bool {
    e.downcast_ref().is_some_and(NodeError::is_revert)
}

/// What a commitment needs from a block.
#[derive(Clone, Debug)]
pub struct BlockHead {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub timestamp: u64,
    pub base_fee: u64,
    /// Transaction hashes, `0x` hex.
    pub transactions: Vec<String>,
}

/// A transaction receipt.
#[derive(Clone, Debug)]
pub struct Receipt {
    pub succeeded: bool,
    pub gas_used: u64,
    pub logs: Vec<Log>,
}

/// An event; `0x` hex.
#[derive(Clone, Debug, serde::Deserialize)]
pub struct Log {
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
}

/// The chain over a JSON-RPC endpoint. Its URL may hold an access key, so no error names it.
pub struct RpcChainView {
    url: String,
    client: reqwest::Client,
}

impl RpcChainView {
    /// For reads between two steps of a run, which can't wait long for an answer.
    pub fn new(url: &str) -> Result<Self> {
        Self::with_timeout(url, Duration::from_secs(5))
    }

    pub fn with_timeout(url: &str, timeout: Duration) -> Result<Self> {
        let client = reqwest::Client::builder().timeout(timeout);
        Ok(Self {
            url: url.to_string(),
            client: client.build().context("building the RPC client")?,
        })
    }

    pub async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let resp: Value = self
            .client
            .post(&self.url)
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("{method} request to the node"))?
            .json()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("{method}: invalid JSON response"))?;
        if let Some(err) = resp.get("error") {
            return Err(anyhow::Error::new(NodeError(err.clone())).context(method.to_string()));
        }
        resp.get("result")
            .cloned()
            .with_context(|| format!("{method}: no result"))
    }

    /// The block `number`, or the latest one.
    pub async fn block_head(&self, number: Option<u64>) -> Result<BlockHead> {
        let tag = number.map_or("latest".into(), |n| format!("0x{n:x}"));
        let b = self
            .rpc("eth_getBlockByNumber", json!([tag, false]))
            .await?;
        if b.is_null() {
            bail!("the node has no block {tag}");
        }
        let transactions = b["transactions"].as_array().context("block transactions")?;
        Ok(BlockHead {
            number: hex_u64(&b["number"], "block number")?,
            hash: hex_word(&b["hash"], "block hash")?,
            parent_hash: hex_word(&b["parentHash"], "parentHash")?,
            timestamp: hex_u64(&b["timestamp"], "block timestamp")?,
            base_fee: hex_u64(&b["baseFeePerGas"], "baseFeePerGas")?,
            transactions: transactions
                .iter()
                .map(|t| t.as_str().map(str::to_string))
                .collect::<Option<_>>()
                .context("block transactions")?,
        })
    }

    /// `eth_maxPriorityFeePerGas`, in wei.
    pub async fn priority_fee(&self) -> Result<u64> {
        let what = "eth_maxPriorityFeePerGas";
        hex_u64(&self.rpc(what, json!([])).await?, what)
    }

    /// The receipt of transaction `hash`, if it is mined.
    pub async fn receipt(&self, hash: &str) -> Result<Option<Receipt>> {
        let r = self.rpc("eth_getTransactionReceipt", json!([hash])).await?;
        if r.is_null() {
            return Ok(None);
        }
        Ok(Some(Receipt {
            succeeded: r["status"].as_str() == Some("0x1"),
            gas_used: hex_u64(&r["gasUsed"], "gasUsed")?,
            logs: serde_json::from_value(r["logs"].clone()).context("receipt logs")?,
        }))
    }

    /// Why a call of `from` fails at `block`; `None` if it does not.
    pub async fn revert_reason(
        &self,
        from: &[u8; 20],
        to: &[u8; 20],
        data: &[u8],
        block: u64,
    ) -> Option<String> {
        let call = json!({"from": hex0x(from), "to": hex0x(to), "data": hex0x(data)});
        let r = self
            .rpc("eth_call", json!([call, format!("0x{block:x}")]))
            .await;
        r.err().map(|e| format!("{e:#}"))
    }

    /// `eth_call` of `signature` with ABI-encoded arguments at `block`.
    pub async fn call_with(
        &self,
        to: &[u8; 20],
        signature: &str,
        args: &[[u8; 32]],
        block: u64,
    ) -> Result<Vec<u8>> {
        let data = [&selector(signature)[..], &args.concat()].concat();
        let out = self
            .rpc(
                "eth_call",
                json!([
                    {"to": hex0x(to), "data": hex0x(&data)},
                    format!("0x{block:x}")
                ]),
            )
            .await
            .with_context(|| format!("{signature} on {}", hex0x(to)))?;
        let s = out.as_str().context("eth_call: result is not a string")?;
        hex::decode(s.trim_start_matches("0x")).context("eth_call: result hex")
    }

    /// `eth_blockNumber`.
    pub async fn block_number(&self) -> Result<u64> {
        let what = "eth_blockNumber";
        hex_u64(&self.rpc(what, json!([])).await?, what)
    }

    /// `eth_getTransactionCount(address, tag)` (`latest` or `pending`).
    pub async fn transaction_count(&self, a: &[u8; 20], tag: &str) -> Result<u64> {
        hex_u64(
            &self
                .rpc("eth_getTransactionCount", json!([hex0x(a), tag]))
                .await?,
            "eth_getTransactionCount",
        )
    }

    /// Broadcast a signed transaction.
    pub async fn send_raw(&self, raw: &[u8]) -> Result<()> {
        let hash = self
            .rpc("eth_sendRawTransaction", json!([hex0x(raw)]))
            .await?;
        let hash = hash.as_str().context("eth_sendRawTransaction: no hash")?;
        let signed = hex0x(&keccak256(raw));
        if !hash.eq_ignore_ascii_case(&signed) {
            bail!("eth_sendRawTransaction returned {hash}, the signed transaction is {signed}");
        }
        Ok(())
    }
}

fn hex_word(v: &Value, what: &str) -> Result<[u8; 32]> {
    let s = v.as_str().with_context(|| format!("{what}: no string"))?;
    let bytes = hex::decode(s.trim_start_matches("0x")).with_context(|| what.to_string())?;
    <[u8; 32]>::try_from(bytes).map_err(|b| anyhow!("{what}: {} bytes", b.len()))
}

fn hex_u64(v: &Value, what: &str) -> Result<u64> {
    let s = v
        .as_str()
        .with_context(|| format!("{what}: not a string"))?;
    u64::from_str_radix(s.trim_start_matches("0x"), 16).with_context(|| what.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_word_is_a_uint64_or_an_error() {
        let mut word = [0u8; 32];
        word[30] = 1;
        assert_eq!(decode_u64(&word).unwrap(), 256);
        word[23] = 1;
        assert!(decode_u64(&word).is_err());
        assert!(decode_u64(&word[1..]).is_err());
    }

    #[test]
    fn a_revert_is_told_from_a_failure() {
        let revert = |code: i64, message: &str| {
            let error = NodeError(json!({"code": code, "message": message}));
            is_revert(&anyhow::Error::new(error).context("eth_call").context("x"))
        };
        for (code, msg) in [
            (3, "execution reverted"),
            (-32000, "execution reverted"),
            (-32603, "VM Exception while processing transaction: revert"),
            (-32015, "VM execution error."),
        ] {
            assert!(revert(code, msg), "{msg}");
        }
        for (code, msg) in [
            (-32005, "limit exceeded"),
            (429, "Too Many Requests"),
            (-32000, "header not found"),
        ] {
            assert!(!revert(code, msg), "{msg}");
        }
        assert!(NodeError(json!("execution reverted")).is_revert());
    }

    #[tokio::test]
    async fn errors_do_not_name_the_url() {
        let view = RpcChainView::new("http://127.0.0.1:1/v2/access-key").unwrap();
        let e = view.block_number().await.unwrap_err();
        let shown = format!("{e:#} {e:?}");
        assert!(shown.contains("eth_blockNumber"), "{shown}");
        assert!(!shown.contains("access-key"), "{shown}");
    }
}
