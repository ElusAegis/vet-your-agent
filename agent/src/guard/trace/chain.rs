//! What the account's verifier holds for a slot, read at the pinned block.

use super::plan::TracePlan;
use crate::guard::eth::{address_of, encode_call, uint_of, word_at, Address};
use crate::guard::rpc::{eth_call_at, is_revert};
use anyhow::{ensure, Context, Result};
use tracing::warn;

/// `account` with AID `aid_hash` at block `block`.
#[derive(Debug, Clone, Copy)]
pub struct AccountView<'a> {
    pub rpc_url: &'a str,
    pub account: Address,
    pub aid_hash: [u8; 32],
    pub block: u64,
}

/// What the agent needs of `CommittedSlotVerifier.configOf(account)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierConfig {
    /// The contract that checks the proofs. Zero: the account is not configured.
    pub proof_verifier: Address,
    pub plan_hash: [u8; 32],
    pub max_memory_bytes: u32,
}

impl VerifierConfig {
    /// `(sp1Verifier, programVKey, policyHash, planHash, log, random, firstStepSecs, stepSecs,
    /// maxMemoryBytes, allowTestKeys)`.
    fn decode(b: &[u8]) -> Result<Self> {
        ensure!(b.len() == 320, "{} bytes, expected 320", b.len());
        Ok(Self {
            proof_verifier: address_of(&word_at(b, 0)?)?,
            plan_hash: word_at(b, 3)?,
            max_memory_bytes: uint_of(&word_at(b, 8)?, 32)? as u32,
        })
    }
}

impl AccountView<'_> {
    async fn call(&self, to: &Address, signature: &str, words: &[[u8; 32]]) -> Result<Vec<u8>> {
        eth_call_at(self.rpc_url, to, &encode_call(signature, words), self.block).await
    }

    /// [`Self::call`], `None` if the call reverts.
    async fn call_or_revert(
        &self,
        to: &Address,
        signature: &str,
        words: &[[u8; 32]],
    ) -> Result<Option<Vec<u8>>> {
        match self.call(to, signature, words).await {
            Ok(b) => Ok(Some(b)),
            Err(e) if is_revert(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn verifier_config(&self, verifier: &Address) -> Result<VerifierConfig> {
        self.call(verifier, "configOf(address)", &[self.account.word()])
            .await
            .and_then(|b| VerifierConfig::decode(&b))
            .context("CommittedSlotVerifier.configOf(account)")
    }

    pub async fn memory_root(&self, verifier: &Address) -> Result<[u8; 32]> {
        self.call(verifier, "memoryRoot(address)", &[self.account.word()])
            .await
            .and_then(|b| word_at(&b, 0))
            .context("memoryRoot(account)")
    }

    /// The root of the account's private notebook; `None` from a verifier that keeps none.
    pub async fn notebook_root(&self, verifier: &Address) -> Result<Option<[u8; 32]>> {
        let words = [self.account.word()];
        let root = self.call_or_revert(verifier, "notebookRoot(address)", &words);
        let root = root
            .await
            .and_then(|b| b.map(|b| word_at(&b, 0)).transpose());
        root.context("notebookRoot(account)")
    }

    /// Warns of each token whose balance the plan shows and that has no dust allowance: if a
    /// stranger sends the account a little of it and the balance grows by more than 1%, a "no
    /// action" can't be proven. The slot goes on, since the owner may accept that.
    pub async fn warn_of_dust(&self, plan: &TracePlan, verifier: &Address) {
        for token in own_balances(plan, &self.account) {
            let (name, at) = (token.to_hex(), verifier.to_hex());
            match self.has_dust_allowance(verifier, &token).await {
                Ok(true) => {}
                Ok(false) => warn!(
                    "  no dust allowance for {name}: while the balance is small, a stranger who sends some can keep a \
                     \"no action\" from being proven, which costs the provider's stake. The account can call \
                     setDustAllowance({name}, amount) on its verifier {at}, with an amount well below the balance"
                ),
                Err(e) => warn!("  could not read the dust allowance for {name}: {e:#}"),
            }
        }
    }

    async fn has_dust_allowance(&self, verifier: &Address, token: &Address) -> Result<bool> {
        let words = [self.account.word(), token.word()];
        let allowance = self.call(verifier, "dustAllowance(address,address)", &words);
        Ok(word_at(&allowance.await?, 0)? != [0; 32])
    }
}

/// The tokens whose balance of the account the plan shows: reads that the
/// contract lets grow in an action, but not past 1% in a "no action".
fn own_balances(plan: &TracePlan, account: &Address) -> Vec<Address> {
    let own = encode_call("balanceOf(address)", &[account.word()]);
    let mut tokens: Vec<Address> = Vec::new();
    for step in plan.steps.iter().filter(|s| s.data == own) {
        if !tokens.contains(&step.target) {
            tokens.push(step.target);
        }
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::super::plan::tests::{read, spec};
    use super::*;
    use crate::guard::eth::{hex0x, u128_word};
    use crate::guard::rpc::tests::{fake_node, node, Calls};
    use serde_json::json;
    use std::sync::Arc;

    const ACCOUNT: Address = Address([0xaa; 20]);
    const VERIFIER: Address = Address([0x2c; 20]);
    const AID_HASH: [u8; 32] = [0x1d; 32];

    fn view(rpc_url: &str) -> AccountView<'_> {
        AccountView {
            rpc_url,
            account: ACCOUNT,
            aid_hash: AID_HASH,
            block: 1,
        }
    }

    fn answer(calls: &Calls, to: Address, signature: &str, args: &[[u8; 32]], out: &[[u8; 32]]) {
        let key = (to.to_hex(), hex0x(&encode_call(signature, args)));
        calls.lock().unwrap().insert(key, out.concat());
    }

    #[test]
    fn configs() {
        let mut words = vec![Address([9; 20]).word(), [1; 32], [2; 32], [3; 32], [4; 32]];
        words.extend([1, 60, 90, 1024, 0].map(u128_word));
        let config = VerifierConfig::decode(&words.concat()).unwrap();
        let want = VerifierConfig {
            proof_verifier: Address([9; 20]),
            plan_hash: [3; 32],
            max_memory_bytes: 1024,
        };
        assert_eq!(config, want);
        assert!(VerifierConfig::decode(&words[1..].concat()).is_err());
    }

    #[tokio::test]
    async fn a_verifier_may_keep_a_notebook() {
        let calls = Calls::default();
        let node = fake_node(calls.clone(), json!([]), Arc::default()).await;
        let root = || async { view(&node).notebook_root(&VERIFIER).await.unwrap() };
        assert_eq!(root().await, None);
        let args = [ACCOUNT.word()];
        answer(&calls, VERIFIER, "notebookRoot(address)", &args, &[[7; 32]]);
        assert_eq!(root().await, Some([7; 32]));
    }

    /// Only a revert says that a verifier keeps no notebook.
    #[tokio::test]
    async fn a_busy_node_is_no_missing_notebook() {
        let busy = json!({"error": {"code": -32005, "message": "limit exceeded"}});
        let node = node(move |_| busy.clone()).await;
        assert!(view(&node).notebook_root(&VERIFIER).await.is_err());
    }

    #[tokio::test]
    async fn balances_without_a_dust_allowance_are_found() {
        let token = Address([0x11; 20]);
        let plan = spec(vec![read("usdc", token, &[(0, "uint")])]).unwrap();
        let plan = plan.for_account(&ACCOUNT, None).unwrap();
        assert_eq!(own_balances(&plan, &ACCOUNT), [token]);
        let calls = Calls::default();
        let node = fake_node(calls.clone(), json!([]), Arc::default()).await;
        let allowed = || async { view(&node).has_dust_allowance(&VERIFIER, &token).await };
        assert!(allowed().await.is_err());
        let args = [ACCOUNT.word(), token.word()];
        for (amount, enough) in [(0, false), (50_000_000, true)] {
            let out = [u128_word(amount)];
            answer(
                &calls,
                VERIFIER,
                "dustAllowance(address,address)",
                &args,
                &out,
            );
            assert_eq!(allowed().await.unwrap(), enough);
        }
    }
}
