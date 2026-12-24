//! JSON-RPC to an Ethereum node.

use super::eth::{from_hex0x, hex0x, selector, uint_of, word_at, Address};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::time::Duration;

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
    fn is_revert(&self) -> bool {
        let msg = self.error["message"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        // -32015: some nodes' "VM execution error" for a reverted call.
        matches!(self.error["code"].as_i64(), Some(3) | Some(-32015)) || msg.contains("revert")
    }
}

/// Whether `e` is a node's answer that the call reverted.
pub fn is_revert(e: &anyhow::Error) -> bool {
    e.chain()
        .find_map(|c| c.downcast_ref::<RpcError>())
        .is_some_and(RpcError::is_revert)
}

/// How long the node may take for one answer.
const RPC_TIMEOUT: Duration = Duration::from_secs(20);

/// Minimal JSON-RPC call. Errors leave out the URL, which may hold an API key.
pub async fn rpc(url: &str, method: &str, params: Value) -> Result<Value> {
    let resp: Value = reqwest::Client::new()
        .post(url)
        .timeout(RPC_TIMEOUT)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("{method} request to the node"))?
        .json()
        .await
        .map_err(reqwest::Error::without_url)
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

/// A `0x` quantity.
pub fn quantity(v: &Value) -> Option<u64> {
    u64::from_str_radix(v.as_str()?.trim_start_matches("0x"), 16).ok()
}

/// `eth_call` of `data` on `to`; `block` is a tag or a `0x` block number.
pub async fn eth_call(url: &str, to: &Address, data: &[u8], block: &str) -> Result<Vec<u8>> {
    let params = json!([{"to": to.to_hex(), "data": hex0x(data)}, block]);
    let out = rpc(url, "eth_call", params).await?;
    from_hex0x(out.as_str().context("eth_call: result is not a string")?)
}

/// [`eth_call`] at block `block`.
pub async fn eth_call_at(url: &str, to: &Address, data: &[u8], block: u64) -> Result<Vec<u8>> {
    eth_call(url, to, data, &format!("{block:#x}")).await
}

/// `GuardAccount.nextSlot()` of `account` (`function nextSlot() view returns (uint64)`).
pub async fn fetch_next_slot(url: &str, account: &Address) -> Result<u64> {
    let out = eth_call(url, account, &selector("nextSlot()"), "latest").await?;
    let slot = match out.len() {
        32 => uint_of(&word_at(&out, 0)?, 64),
        n => Err(anyhow::anyhow!("expected one ABI word, got {n} bytes")),
    };
    slot.with_context(|| format!("nextSlot() of {} (is it a GuardAccount?)", account.to_hex()))
}

/// Check that the RPC endpoint serves `chain_id`.
pub async fn check_chain_id(url: &str, chain_id: u64) -> Result<()> {
    let got = quantity(&rpc(url, "eth_chainId", json!([])).await?).context("eth_chainId")?;
    ensure!(
        got == chain_id,
        "the RPC endpoint serves chain {got}, configured chainId is {chain_id}"
    );
    Ok(())
}

/// The account excuses a failed delivery only when a plain key
/// sends it as the transaction itself; from a contract, a smart wallet or an
/// EIP-7702 delegated key the whole transaction reverts
/// (`DeliveryNotDirect`), so such a host could never show that it delivered.
/// Refuses `who` at `addr` unless `eth_getCode` is empty.
pub async fn check_plain_sender(url: &str, who: &str, addr: &[u8; 20]) -> Result<()> {
    let code = rpc(url, "eth_getCode", json!([hex0x(addr), "latest"])).await?;
    plain_sender(who, addr, code.as_str().context("eth_getCode")?)
}

/// [`check_plain_sender`] on the code read.
fn plain_sender(who: &str, addr: &[u8; 20], code: &str) -> Result<()> {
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
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    /// Return data by contract and call data, both in hex.
    pub type Calls = Arc<Mutex<HashMap<(String, String), Vec<u8>>>>;

    /// A JSON-RPC node answering eth_call from a table (any block) and
    /// eth_getLogs with `logs`; it records the block tags it was asked for.
    pub async fn fake_node(calls: Calls, logs: Value, blocks: Arc<Mutex<Vec<String>>>) -> String {
        node(move |req| {
            let p = &req["params"];
            match req["method"].as_str().unwrap() {
                "eth_call" => {
                    blocks.lock().unwrap().push(p[1].as_str().unwrap().into());
                    let text = |k| p[0][k].as_str().unwrap().to_ascii_lowercase();
                    let key = (text("to"), text("data"));
                    match calls.lock().unwrap().get(&key) {
                        Some(r) => json!({"result": hex0x(r)}),
                        None => json!({"error":
                            {"code": 3, "message": format!("execution reverted {key:?}")}}),
                    }
                }
                "eth_getLogs" => json!({"result": logs}),
                m => panic!("unexpected {m}"),
            }
        })
        .await
    }

    /// A JSON-RPC node that answers with `answer`.
    pub async fn node(answer: impl Fn(Value) -> Value + Send + Sync + 'static) -> String {
        use axum::{routing::post, Json};
        let answer = Arc::new(answer);
        let app = axum::Router::new().route(
            "/",
            post(move |Json(req): Json<Value>| async move { Json(answer(req)) }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{a}/")
    }

    #[test]
    fn a_revert_is_told_from_a_failure() {
        let revert = |code: i64, message: &str| {
            let e: anyhow::Error = RpcError {
                method: "eth_call".into(),
                error: json!({"code": code, "message": message}),
            }
            .into();
            is_revert(&e.context("x"))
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
    }

    /// A plain key passes; a delegated key or a contract is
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
