//! What the notary reads from the chain before admitting a session: the
//! account's `sessionPolicy()`, `paused()` and `nextSlot()` (spec v1.1 B),
//! over plain JSON-RPC `eth_call` with hand-encoded selectors, all at one
//! block (`eth_blockNumber` read once per admission).

use super::{hex0x, keccak256};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::time::Duration;

/// The parts of a GuardAccount the notary checks (policy and slot state).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountState {
    pub session_notary: [u8; 20],
    pub session_host: [u8; 20],
    pub abort_grace: u64,
    pub abort_penalty: u128,
    pub reporter_reward: u128,
    pub paused: bool,
    pub next_slot: u64,
}

/// `sessionPolicy()` of a GuardAccount.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionPolicy {
    pub session_notary: [u8; 20],
    pub session_host: [u8; 20],
    pub abort_grace: u64,
    pub abort_penalty: u128,
    pub reporter_reward: u128,
}

/// `paused()` and `nextSlot()` of a GuardAccount.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotState {
    pub paused: bool,
    pub next_slot: u64,
}

impl AccountState {
    pub fn policy(&self) -> SessionPolicy {
        SessionPolicy {
            session_notary: self.session_notary,
            session_host: self.session_host,
            abort_grace: self.abort_grace,
            abort_penalty: self.abort_penalty,
            reporter_reward: self.reporter_reward,
        }
    }

    pub fn slot_state(&self) -> SlotState {
        SlotState {
            paused: self.paused,
            next_slot: self.next_slot,
        }
    }

    pub fn from_parts(p: SessionPolicy, s: SlotState) -> Self {
        Self {
            session_notary: p.session_notary,
            session_host: p.session_host,
            abort_grace: p.abort_grace,
            abort_penalty: p.abort_penalty,
            reporter_reward: p.reporter_reward,
            paused: s.paused,
            next_slot: s.next_slot,
        }
    }
}

/// Read-only view of the chain the notary serves. Every read of one
/// admission is made at one block (`block_number()` read once).
#[async_trait]
pub trait ChainView: Send + Sync {
    /// `eth_chainId`.
    async fn chain_id(&self) -> Result<u64>;
    /// `eth_blockNumber`.
    async fn block_number(&self) -> Result<u64>;
    /// `sessionPolicy()` at `block`; `None` only if the address has no code
    /// (empty `0x` return data) or the call reverts: not a GuardAccount
    /// (cached by the admission). Malformed return data and every other RPC
    /// error are errors (not cached: the next request retries).
    async fn session_policy(&self, account: &[u8; 20], block: u64)
        -> Result<Option<SessionPolicy>>;
    /// `paused()` and `nextSlot()` at `block`.
    async fn slot_state(&self, account: &[u8; 20], block: u64) -> Result<SlotState>;
    /// `witnessPolicy()` at `block` (session label v1.3); `None` when the
    /// account has no such function (a v1.2 module: no witnesses). Default:
    /// `None` (views without witnesses).
    async fn witness_policy(
        &self,
        _account: &[u8; 20],
        _block: u64,
    ) -> Result<Option<super::witness::WitnessPolicy>> {
        Ok(None)
    }

    /// `ackMode()` at `block` (session label v1.4: 1 = client-bound acks);
    /// 0 when the account has no such function. Default: 0.
    async fn ack_mode(&self, _account: &[u8; 20], _block: u64) -> Result<u8> {
        Ok(0)
    }

    /// Everything at the latest block (tests, tools).
    async fn account_state(&self, account: &[u8; 20]) -> Result<AccountState> {
        let block = self.block_number().await?;
        let p = self
            .session_policy(account, block)
            .await?
            .with_context(|| format!("{} is not a GuardAccount", hex0x(account)))?;
        Ok(AccountState::from_parts(
            p,
            self.slot_state(account, block).await?,
        ))
    }
}

/// 4-byte function selector of a signature such as `nextSlot()`.
pub fn selector(signature: &str) -> [u8; 4] {
    keccak256(signature.as_bytes())[..4].try_into().unwrap()
}

pub const SESSION_POLICY_SIG: &str = "sessionPolicy()";
pub const NEXT_SLOT_SIG: &str = "nextSlot()";
pub const PAUSED_SIG: &str = "paused()";
pub const WITNESS_POLICY_SIG: &str = "witnessPolicy()";
pub const ACK_MODE_SIG: &str = "ackMode()";

fn word(b: &[u8], i: usize) -> Result<&[u8]> {
    b.get(i * 32..(i + 1) * 32)
        .with_context(|| format!("return data too short for word {i}"))
}

fn uint(b: &[u8], i: usize, bits: usize) -> Result<u128> {
    let w = word(b, i)?;
    let lead = 32 - bits / 8;
    if w[..lead].iter().any(|&x| x != 0) {
        bail!("word {i} exceeds uint{bits}");
    }
    let mut v = [0u8; 16];
    v[16 - bits / 8..].copy_from_slice(&w[lead..]);
    Ok(u128::from_be_bytes(v))
}

fn address(b: &[u8], i: usize) -> Result<[u8; 20]> {
    let w = word(b, i)?;
    if w[..12].iter().any(|&x| x != 0) {
        bail!("word {i} is not an address");
    }
    Ok(w[12..].try_into().unwrap())
}

/// Decode `sessionPolicy() returns (address, address, uint64, uint128, uint128)`.
pub fn decode_session_policy(b: &[u8]) -> Result<SessionPolicy> {
    if b.len() != 160 {
        bail!("sessionPolicy(): expected 160 bytes, got {}", b.len());
    }
    Ok(SessionPolicy {
        session_notary: address(b, 0)?,
        session_host: address(b, 1)?,
        abort_grace: uint(b, 2, 64)? as u64,
        abort_penalty: uint(b, 3, 128)?,
        reporter_reward: uint(b, 4, 128)?,
    })
}

pub fn decode_u64(b: &[u8]) -> Result<u64> {
    if b.len() != 32 {
        bail!("expected one ABI word, got {} bytes", b.len());
    }
    Ok(uint(b, 0, 64)? as u64)
}

pub fn decode_bool(b: &[u8]) -> Result<bool> {
    if b.len() != 32 {
        bail!("expected one ABI word, got {} bytes", b.len());
    }
    match uint(b, 0, 8)? {
        0 => Ok(false),
        1 => Ok(true),
        v => bail!("not a bool: {v}"),
    }
}

/// A JSON-RPC error object from the node (e.g. "execution reverted"), as
/// opposed to a transport failure.
#[derive(Debug)]
pub struct NodeError(pub String);

impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RPC error {}", self.0)
    }
}

impl std::error::Error for NodeError {}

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

/// [`ChainView`] over a JSON-RPC endpoint.
#[derive(Debug)]
pub struct RpcChainView {
    url: String,
    client: reqwest::Client,
}

impl RpcChainView {
    pub fn new(url: &str) -> Result<Self> {
        Self::with_client(
            url,
            reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .context("building the RPC client")?,
        )
    }

    /// Over a caller-built client (e.g. one with `.no_proxy()` in tests).
    pub fn with_client(url: &str, client: reqwest::Client) -> Result<Self> {
        Ok(Self {
            url: url.to_string(),
            client,
        })
    }

    async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let resp: Value = self
            .client
            .post(&self.url)
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send()
            .await
            .with_context(|| format!("{method} request to {}", self.url))?
            .error_for_status()?
            .json()
            .await
            .with_context(|| format!("{method}: invalid JSON response"))?;
        if let Some(err) = resp.get("error") {
            return Err(anyhow::Error::new(NodeError(err.to_string())).context(method.to_string()));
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

    /// `eth_call` of a no-argument function at `block`.
    pub async fn call(&self, to: &[u8; 20], signature: &str, block: u64) -> Result<Vec<u8>> {
        self.call_with(to, signature, &[], block).await
    }

    /// As [`Self::call`], with ABI-encoded arguments.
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
}

/// Minimal RLP (byte strings and lists) for a legacy EIP-155 transaction.
fn rlp_bytes(b: &[u8], out: &mut Vec<u8>) {
    if b.len() == 1 && b[0] < 0x80 {
        out.push(b[0]);
    } else {
        rlp_len(b.len(), 0x80, out);
        out.extend_from_slice(b);
    }
}

fn rlp_len(n: usize, base: u8, out: &mut Vec<u8>) {
    if n < 56 {
        out.push(base + n as u8);
    } else {
        let be = n.to_be_bytes();
        let be = &be[be.iter().position(|&x| x != 0).unwrap_or(be.len() - 1)..];
        out.push(base + 55 + be.len() as u8);
        out.extend_from_slice(be);
    }
}

/// A big-endian integer without leading zeros (zero is the empty string).
fn rlp_uint(be: &[u8], out: &mut Vec<u8>) {
    let i = be.iter().position(|&x| x != 0).unwrap_or(be.len());
    rlp_bytes(&be[i..], out);
}

fn rlp_list(items: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(items.len() + 9);
    rlp_len(items.len(), 0xc0, &mut out);
    out.extend_from_slice(items);
    out
}

/// A signed legacy (EIP-155) transaction calling `to` with `value` and `data`.
#[allow(clippy::too_many_arguments)]
pub fn signed_legacy_tx(
    signer: &super::SessionSigner,
    chain_id: u64,
    nonce: u64,
    gas_price: u128,
    gas: u64,
    to: &[u8; 20],
    value: u128,
    data: &[u8],
) -> Result<Vec<u8>> {
    let head = |out: &mut Vec<u8>| {
        rlp_uint(&nonce.to_be_bytes(), out);
        rlp_uint(&gas_price.to_be_bytes(), out);
        rlp_uint(&gas.to_be_bytes(), out);
        rlp_bytes(to, out);
        rlp_uint(&value.to_be_bytes(), out);
        rlp_bytes(data, out);
    };
    let mut unsigned = Vec::new();
    head(&mut unsigned);
    rlp_uint(&chain_id.to_be_bytes(), &mut unsigned);
    rlp_uint(&[], &mut unsigned);
    rlp_uint(&[], &mut unsigned);
    let sig = signer.sign_digest(&keccak256(&rlp_list(&unsigned)))?;
    let v = chain_id
        .checked_mul(2)
        .and_then(|x| x.checked_add(35 + (sig[64] - 27) as u64))
        .context("chain id too large")?;
    let mut signed = Vec::new();
    head(&mut signed);
    rlp_uint(&v.to_be_bytes(), &mut signed);
    rlp_uint(&sig[..32], &mut signed);
    rlp_uint(&sig[32..64], &mut signed);
    Ok(rlp_list(&signed))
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

/// Nonce, fees (wei) and gas limit of an EIP-1559 transaction.
#[derive(Clone, Copy, Debug)]
pub struct TxFees {
    pub nonce: u64,
    pub priority_fee: u64,
    pub max_fee: u64,
    pub gas: u64,
}

/// A signed EIP-1559 transaction calling `to` with `data`, without value or
/// access list.
pub fn signed_eip1559_tx(
    signer: &super::SessionSigner,
    chain_id: u64,
    fees: &TxFees,
    to: &[u8; 20],
    data: &[u8],
) -> Result<Vec<u8>> {
    let mut fields = Vec::new();
    for n in [
        chain_id,
        fees.nonce,
        fees.priority_fee,
        fees.max_fee,
        fees.gas,
    ] {
        rlp_uint(&n.to_be_bytes(), &mut fields);
    }
    rlp_bytes(to, &mut fields);
    rlp_uint(&[], &mut fields);
    rlp_bytes(data, &mut fields);
    fields.extend(rlp_list(&[]));
    let typed = |fields: &[u8]| [&[2], &rlp_list(fields)[..]].concat();
    let sig = signer.sign_digest(&keccak256(&typed(&fields)))?;
    rlp_uint(&[sig[64] - 27], &mut fields);
    rlp_uint(&sig[..32], &mut fields);
    rlp_uint(&sig[32..64], &mut fields);
    Ok(typed(&fields))
}

/// A sent transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentTx {
    pub hash: String,
    pub nonce: u64,
    pub gas_price: u128,
}

/// A signed transaction not yet broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedTx {
    pub sent: SentTx,
    pub raw: Vec<u8>,
}

impl RpcChainView {
    /// Send a transaction from `signer` (its own key pays the gas) calling
    /// `to` with `data`, and wait up to `wait` for its receipt. Returns the
    /// transaction hash; fails if it reverted (`eth_estimateGas` reverting
    /// fails first, nothing is sent).
    pub async fn send_call(
        &self,
        signer: &super::SessionSigner,
        to: &[u8; 20],
        data: &[u8],
        wait: Duration,
    ) -> Result<String> {
        let tx = self.send_raw_call(signer, to, data, None, 0).await?;
        self.wait_receipt(&tx.hash, wait).await?;
        Ok(tx.hash)
    }

    /// `eth_gasPrice`.
    pub async fn gas_price(&self) -> Result<u128> {
        let gp = self.rpc("eth_gasPrice", json!([])).await?;
        u128::from_str_radix(
            gp.as_str()
                .context("eth_gasPrice: not a string")?
                .trim_start_matches("0x"),
            16,
        )
        .context("eth_gasPrice")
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

    /// Sign and send (no wait). `nonce`: `None` = the pending count; a lower
    /// one REPLACES a pending transaction (it needs a higher gas price).
    /// The gas price is `max(eth_gasPrice, min_gas_price)`.
    pub async fn send_raw_call(
        &self,
        signer: &super::SessionSigner,
        to: &[u8; 20],
        data: &[u8],
        nonce: Option<u64>,
        min_gas_price: u128,
    ) -> Result<SentTx> {
        let tx = self
            .prepare_raw_call(signer, to, data, nonce, min_gas_price)
            .await?;
        self.send_prepared(&tx).await?;
        Ok(tx.sent)
    }

    /// Broadcast a [`PreparedTx`]; its hash is known before (persist it
    /// first: a crash after the broadcast then still knows the nonce).
    pub async fn send_prepared(&self, tx: &PreparedTx) -> Result<()> {
        self.send_raw(&tx.raw).await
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

    /// [`Self::send_raw_call`] without the broadcast: the signed transaction,
    /// its hash, nonce and gas price.
    pub async fn prepare_raw_call(
        &self,
        signer: &super::SessionSigner,
        to: &[u8; 20],
        data: &[u8],
        nonce: Option<u64>,
        min_gas_price: u128,
    ) -> Result<PreparedTx> {
        let from = hex0x(&signer.address);
        let chain_id = hex_u64(&self.rpc("eth_chainId", json!([])).await?, "eth_chainId")?;
        let nonce = match nonce {
            Some(n) => n,
            None => self.transaction_count(&signer.address, "pending").await?,
        };
        let gas_price = self.gas_price().await?.max(min_gas_price);
        let est = hex_u64(
            &self
                .rpc(
                    "eth_estimateGas",
                    json!([{"from": from, "to": hex0x(to), "data": hex0x(data)}]),
                )
                .await?,
            "eth_estimateGas",
        )?;
        let gas = est + est / 4 + 10_000;
        let raw = signed_legacy_tx(signer, chain_id, nonce, gas_price, gas, to, 0, data)?;
        Ok(PreparedTx {
            sent: SentTx {
                hash: hex0x(&keccak256(&raw)),
                nonce,
                gas_price,
            },
            raw,
        })
    }

    /// Wait up to `wait` for `hash`'s receipt; fails if it reverted.
    pub async fn wait_receipt(&self, hash: &str, wait: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let r = self.rpc("eth_getTransactionReceipt", json!([hash])).await?;
            if !r.is_null() {
                if r["status"].as_str() != Some("0x1") {
                    bail!("transaction {hash} reverted");
                }
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("transaction {hash} not mined within {} s", wait.as_secs());
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}

fn hex_word(v: &Value, what: &str) -> Result<[u8; 32]> {
    let s = v.as_str().with_context(|| format!("{what}: no string"))?;
    let bytes = hex::decode(s.trim_start_matches("0x")).with_context(|| what.to_string())?;
    <[u8; 32]>::try_from(bytes).map_err(|b| anyhow::anyhow!("{what}: {} bytes", b.len()))
}

fn hex_u64(v: &Value, what: &str) -> Result<u64> {
    let s = v
        .as_str()
        .with_context(|| format!("{what}: not a string"))?;
    u64::from_str_radix(s.trim_start_matches("0x"), 16).with_context(|| what.to_string())
}

/// Classify a `sessionPolicy()` eth_call (spec round-3 L-1): empty return
/// data (no code) or a revert -> `Ok(None)`; well-formed data -> the policy;
/// malformed data, other node errors (rate limits, "header not found", ...)
/// and transport failures -> `Err`.
pub fn policy_from_call(res: Result<Vec<u8>>) -> Result<Option<SessionPolicy>> {
    match res {
        Ok(b) if b.is_empty() => Ok(None),
        Ok(b) => decode_session_policy(&b)
            .map(Some)
            .context("sessionPolicy() returned malformed data"),
        Err(e)
            if e.downcast_ref::<NodeError>()
                .is_some_and(NodeError::is_revert) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

impl NodeError {
    /// An execution revert (EIP-1474 code 3, or a message saying so).
    pub fn is_revert(&self) -> bool {
        let v: Value = serde_json::from_str(&self.0).unwrap_or(Value::Null);
        v["code"].as_i64() == Some(3)
            || v["message"]
                .as_str()
                .unwrap_or(&self.0)
                .to_ascii_lowercase()
                .contains("revert")
    }
}

#[async_trait]
impl ChainView for RpcChainView {
    async fn chain_id(&self) -> Result<u64> {
        hex_u64(&self.rpc("eth_chainId", json!([])).await?, "eth_chainId")
    }

    async fn block_number(&self) -> Result<u64> {
        hex_u64(
            &self.rpc("eth_blockNumber", json!([])).await?,
            "eth_blockNumber",
        )
    }

    async fn session_policy(
        &self,
        account: &[u8; 20],
        block: u64,
    ) -> Result<Option<SessionPolicy>> {
        policy_from_call(self.call(account, SESSION_POLICY_SIG, block).await)
    }

    async fn witness_policy(
        &self,
        account: &[u8; 20],
        block: u64,
    ) -> Result<Option<super::witness::WitnessPolicy>> {
        match self.call(account, WITNESS_POLICY_SIG, block).await {
            Ok(b) if b.is_empty() => Ok(None),
            Ok(b) => super::witness::decode_witness_policy(&b)
                .map(Some)
                .context("witnessPolicy() returned malformed data"),
            Err(e)
                if e.downcast_ref::<NodeError>()
                    .is_some_and(NodeError::is_revert) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    async fn ack_mode(&self, account: &[u8; 20], block: u64) -> Result<u8> {
        match self.call(account, ACK_MODE_SIG, block).await {
            Ok(b) if b.is_empty() => Ok(0),
            Ok(b) => Ok(decode_u64(&b).context("ackMode()")?.min(255) as u8),
            Err(e)
                if e.downcast_ref::<NodeError>()
                    .is_some_and(NodeError::is_revert) =>
            {
                Ok(0)
            }
            Err(e) => Err(e),
        }
    }

    async fn slot_state(&self, account: &[u8; 20], block: u64) -> Result<SlotState> {
        let (paused, next) = tokio::try_join!(
            self.call(account, PAUSED_SIG, block),
            self.call(account, NEXT_SLOT_SIG, block),
        )?;
        Ok(SlotState {
            paused: decode_bool(&paused).context("paused()")?,
            next_slot: decode_u64(&next).context("nextSlot()")?,
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn eip155_example_transaction() {
        // The EIP-155 specification's example.
        let k = super::super::SessionSigner::new(&[0x46; 32]).unwrap();
        let raw = signed_legacy_tx(
            &k,
            1,
            9,
            20_000_000_000,
            21_000,
            &[0x35; 20],
            1_000_000_000_000_000_000,
            &[],
        )
        .unwrap();
        assert_eq!(
            hex0x(&raw),
            "0xf86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        );
        let mut long = Vec::new();
        rlp_bytes(&[7u8; 60], &mut long);
        assert_eq!(&long[..2], &[0xb8, 60]);
    }

    use super::*;

    /// Against `cast mktx` with the same key and fields.
    #[test]
    fn eip1559_transaction_is_the_one_cast_signs() {
        let k = super::super::SessionSigner::new(&[0x46; 32]).unwrap();
        let mut args = [[0u8; 32], [0; 32], [0x11; 32], [0; 32]];
        args[0][12..].fill(0xa1);
        args[1][31] = 2;
        args[3][24..].copy_from_slice(&1_766_000_012u64.to_be_bytes());
        let signature = "commit(address,uint32,bytes32,uint64)";
        let data = [&selector(signature)[..], &args.concat()].concat();
        let fees = TxFees {
            nonce: 9,
            priority_fee: 2_000_000_000,
            max_fee: 40_000_000_000,
            gas: 300_000,
        };
        assert_eq!(
            hex0x(&signed_eip1559_tx(&k, 31337, &fees, &[0x35; 20], &data).unwrap()),
            "0x02f8f3827a690984773594008509502f9000830493e094353535353535353535353535353535353535353580b8844c0ca2af000000000000000000000000a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a100000000000000000000000000000000000000000000000000000000000000021111111111111111111111111111111111111111111111111111111111111111000000000000000000000000000000000000000000000000000000006943058cc080a0e28c995ec14418af3e1cf7a6be097f888c4108419a37ea88ecec04cc792d0aa0a00fb395ef2a0782f3dd747fdda52b4c9700e5e18c5d215d83bd2bb1cfd679be6a"
        );
    }

    #[test]
    fn selectors_and_decoding() {
        // keccak(sig)[..4], as GuardAccount's ABI has them (`cast sig`).
        println!("sessionPolicy() = {}", hex0x(&selector(SESSION_POLICY_SIG)));
        println!("nextSlot()      = {}", hex0x(&selector(NEXT_SLOT_SIG)));
        println!("paused()        = {}", hex0x(&selector(PAUSED_SIG)));
        assert_eq!(hex0x(&selector(SESSION_POLICY_SIG)), "0x9cfa8f02");
        assert_eq!(hex0x(&selector(NEXT_SLOT_SIG)), "0x448bdfd7");
        assert_eq!(hex0x(&selector(PAUSED_SIG)), "0x5c975abb");
        let mut b = vec![0u8; 160];
        b[12..32].copy_from_slice(&[0xaa; 20]);
        b[44..64].copy_from_slice(&[0xbb; 20]);
        b[95] = 60;
        b[127] = 5;
        b[159] = 1;
        let s = decode_session_policy(&b).unwrap();
        assert_eq!(s.session_notary, [0xaa; 20]);
        assert_eq!(s.session_host, [0xbb; 20]);
        assert_eq!(
            (s.abort_grace, s.abort_penalty, s.reporter_reward),
            (60, 5, 1)
        );
        b[64] = 1; // abortGrace > uint64
        assert!(decode_session_policy(&b).is_err());
        let mut w = [0u8; 32];
        w[31] = 1;
        assert!(decode_bool(&w).unwrap());
        w[31] = 2;
        assert!(decode_bool(&w).is_err());
    }

    #[test]
    fn only_empty_data_and_reverts_mean_not_a_guard_account() {
        let node = |j: &str| -> Result<Vec<u8>> {
            Err(anyhow::Error::new(NodeError(j.into())).context("eth_call"))
        };
        assert_eq!(policy_from_call(Ok(vec![])).unwrap(), None);
        assert_eq!(
            policy_from_call(node(
                r#"{"code":3,"message":"execution reverted","data":"0x"}"#
            ))
            .unwrap(),
            None
        );
        assert_eq!(
            policy_from_call(node(r#"{"code":-32000,"message":"execution reverted"}"#)).unwrap(),
            None
        );
        let good = vec![0u8; 160];
        assert!(policy_from_call(Ok(good)).unwrap().is_some());
        // Not "not a GuardAccount": errors (so never cached).
        assert!(policy_from_call(Ok(vec![0u8; 32])).is_err(), "malformed");
        assert!(policy_from_call(node(r#"{"code":-32005,"message":"rate limited"}"#)).is_err());
        assert!(policy_from_call(node(r#"{"code":-32000,"message":"header not found"}"#)).is_err());
        assert!(policy_from_call(Err(anyhow::anyhow!("connection refused"))).is_err());
    }
}
