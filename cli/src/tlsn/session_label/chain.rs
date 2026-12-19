//! What the notary reads from the chain before admitting a session: the
//! account's `sessionPolicy()`, `paused()` and `nextSlot()` (spec v1.1 B),
//! over plain JSON-RPC `eth_call` with hand-encoded selectors.

use super::{hex0x, keccak256};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::time::Duration;

/// The parts of a GuardAccount the notary checks.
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

/// Read-only view of the chain the notary serves.
#[async_trait]
pub trait ChainView: Send + Sync {
    /// `eth_chainId`.
    async fn chain_id(&self) -> Result<u64>;
    /// The account's session policy, pause flag and next slot.
    async fn account_state(&self, account: &[u8; 20]) -> Result<AccountState>;
}

/// 4-byte function selector of a signature such as `nextSlot()`.
pub fn selector(signature: &str) -> [u8; 4] {
    keccak256(signature.as_bytes())[..4].try_into().unwrap()
}

pub const SESSION_POLICY_SIG: &str = "sessionPolicy()";
pub const NEXT_SLOT_SIG: &str = "nextSlot()";
pub const PAUSED_SIG: &str = "paused()";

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

/// Decode `sessionPolicy() returns (address, address, uint64, uint128, uint128)`
/// into `state`.
pub fn decode_session_policy(b: &[u8], state: &mut AccountState) -> Result<()> {
    if b.len() != 160 {
        bail!("sessionPolicy(): expected 160 bytes, got {}", b.len());
    }
    state.session_notary = address(b, 0)?;
    state.session_host = address(b, 1)?;
    state.abort_grace = uint(b, 2, 64)? as u64;
    state.abort_penalty = uint(b, 3, 128)?;
    state.reporter_reward = uint(b, 4, 128)?;
    Ok(())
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

/// [`ChainView`] over a JSON-RPC endpoint.
pub struct RpcChainView {
    url: String,
    client: reqwest::Client,
}

impl RpcChainView {
    pub fn new(url: &str) -> Result<Self> {
        Ok(Self {
            url: url.to_string(),
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .context("building the RPC client")?,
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
            bail!("{method}: RPC error {err}");
        }
        resp.get("result")
            .cloned()
            .with_context(|| format!("{method}: no result"))
    }

    /// `eth_call` of a no-argument function at `latest`.
    pub async fn call(&self, to: &[u8; 20], signature: &str) -> Result<Vec<u8>> {
        let out = self
            .rpc(
                "eth_call",
                json!([{"to": hex0x(to), "data": hex0x(&selector(signature))}, "latest"]),
            )
            .await
            .with_context(|| format!("{signature} on {}", hex0x(to)))?;
        let s = out.as_str().context("eth_call: result is not a string")?;
        hex::decode(s.trim_start_matches("0x")).context("eth_call: result hex")
    }
}

#[async_trait]
impl ChainView for RpcChainView {
    async fn chain_id(&self) -> Result<u64> {
        let v = self.rpc("eth_chainId", json!([])).await?;
        let s = v.as_str().context("eth_chainId: not a string")?;
        u64::from_str_radix(s.trim_start_matches("0x"), 16).context("eth_chainId")
    }

    async fn account_state(&self, account: &[u8; 20]) -> Result<AccountState> {
        let (policy, paused, next) = tokio::try_join!(
            self.call(account, SESSION_POLICY_SIG),
            self.call(account, PAUSED_SIG),
            self.call(account, NEXT_SLOT_SIG),
        )?;
        let mut s = AccountState::default();
        decode_session_policy(&policy, &mut s)
            .with_context(|| format!("{} is not a GuardAccount", hex0x(account)))?;
        s.paused = decode_bool(&paused).context("paused()")?;
        s.next_slot = decode_u64(&next).context("nextSlot()")?;
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_and_decoding() {
        // keccak("nextSlot()")[..4], as GuardAccount's ABI has it.
        println!("sessionPolicy() = {}", hex0x(&selector(SESSION_POLICY_SIG)));
        println!("nextSlot()      = {}", hex0x(&selector(NEXT_SLOT_SIG)));
        println!("paused()        = {}", hex0x(&selector(PAUSED_SIG)));
        assert_eq!(hex0x(&selector(PAUSED_SIG)), "0x5c975abb");
        let mut b = vec![0u8; 160];
        b[12..32].copy_from_slice(&[0xaa; 20]);
        b[44..64].copy_from_slice(&[0xbb; 20]);
        b[95] = 60;
        b[127] = 5;
        b[159] = 1;
        let mut s = AccountState::default();
        decode_session_policy(&b, &mut s).unwrap();
        assert_eq!(s.session_notary, [0xaa; 20]);
        assert_eq!(s.session_host, [0xbb; 20]);
        assert_eq!(
            (s.abort_grace, s.abort_penalty, s.reporter_reward),
            (60, 5, 1)
        );
        b[64] = 1; // abortGrace > uint64
        assert!(decode_session_policy(&b, &mut s).is_err());
        let mut w = [0u8; 32];
        w[31] = 1;
        assert!(decode_bool(&w).unwrap());
        w[31] = 2;
        assert!(decode_bool(&w).is_err());
    }
}
