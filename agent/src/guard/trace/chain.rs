//! What the account's verifier holds for a slot, read at the pinned block.

use super::plan::TracePlan;
use crate::guard::eth::{address_of, encode_call, uint_of, word_at, Address};
use crate::guard::rpc::{eth_call_at, is_revert};
use anyhow::{bail, ensure, Context, Result};
use num_bigint::BigUint;
use tracing::info;

const ZK_SLOT_CONFIG: &str = "config(address,bytes32)";

/// `account` with AID `aid_hash` at block `block`.
#[derive(Debug, Clone, Copy)]
pub struct AccountView<'a> {
    pub rpc_url: &'a str,
    pub account: Address,
    pub aid_hash: [u8; 32],
    pub block: u64,
}

/// `TraceVerifier.config(account)`, or the same fields of
/// `ZkSlotVerifier.config(account, aidHash)` (guard `docs/ZK-SLOT.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierConfig {
    /// TraceVerifier: the inner verifier; ZkSlotVerifier: the SP1 verifier.
    /// Zero: not configured.
    pub inner: Address,
    pub plan_hash: [u8; 32],
    pub max_memory_bytes: u32,
    /// The verifier is a `ZkSlotVerifier`.
    pub zk_slot: bool,
}

impl VerifierConfig {
    /// `TraceVerifier.config(account)` return data: `(inner, planHash,
    /// maxObservationAge, maxMemoryBytes, ..)`.
    fn trace(b: &[u8]) -> Result<Self> {
        Self::read(b, 1, 3, false)
    }

    /// `ZkSlotVerifier.config(account, aidHash)` return data: `(sp1Verifier,
    /// programVKey, policyHash, beacon, planHash, maxStalenessSecs,
    /// maxDecisionAgeSecs, maxSessionAge, abortGraceSlack, maxObservationAge,
    /// maxMemoryBytes, allowTestKeys)`.
    fn zk_slot(b: &[u8]) -> Result<Self> {
        ensure!(b.len() == 384, "{} bytes, expected 384", b.len());
        Self::read(b, 4, 10, true)
    }

    fn read(b: &[u8], plan_hash: usize, max_memory: usize, zk_slot: bool) -> Result<Self> {
        Ok(Self {
            inner: address_of(&word_at(b, 0)?)?,
            plan_hash: word_at(b, plan_hash)?,
            max_memory_bytes: uint_of(&word_at(b, max_memory)?, 32)? as u32,
            zk_slot,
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

    /// The account's configuration of `verifier`: a `TraceVerifier`
    /// (`config(account)`), else a `ZkSlotVerifier` (`config(account, aidHash)`,
    /// which has no `config(address)`, so the first call reverts).
    pub async fn verifier_config(&self, verifier: &Address) -> Result<VerifierConfig> {
        let account = self.account.word();
        let e = match self.call(verifier, "config(address)", &[account]).await {
            Ok(b) => return VerifierConfig::trace(&b).context("TraceVerifier.config(account)"),
            Err(e) => e,
        };
        let words = [account, self.aid_hash];
        let zk = self.call(verifier, ZK_SLOT_CONFIG, &words).await;
        let b = zk.with_context(|| {
            format!(
                "neither TraceVerifier.config(account) ({e:#}) nor ZkSlotVerifier.config(account, aidHash)"
            )
        })?;
        VerifierConfig::zk_slot(&b).context("ZkSlotVerifier.config(account, aidHash)")
    }

    /// Whether the account's evidence verifier (`GuardAccount.config().verifier`,
    /// word 3) is a `ZkSlotVerifier`: it answers `config(account, aidHash)` with
    /// the 12 words of its config. A verifier without that function reverts:
    /// not one. Any other failure (a rate limit, a node without the state) is
    /// an error, so the caller fails closed.
    pub async fn uses_zk_slot(&self) -> Result<bool> {
        let config = self.call(&self.account, "config()", &[]).await;
        let config = config.context("GuardAccount.config()")?;
        let verifier = word_at(&config, 3).and_then(|w| address_of(&w));
        let verifier = verifier.context("GuardAccount.config().verifier")?;
        let words = [self.account.word(), self.aid_hash];
        let zk = self.call_or_revert(&verifier, ZK_SLOT_CONFIG, &words).await;
        let zk = zk.with_context(|| {
            let verifier = verifier.to_hex();
            format!("is {verifier} a ZkSlotVerifier? config(account, aidHash)")
        })?;
        Ok(zk.is_some_and(|b| VerifierConfig::zk_slot(&b).is_ok()))
    }

    pub async fn memory_root(&self, verifier: &Address) -> Result<[u8; 32]> {
        self.call(verifier, "memoryRoot(address)", &[self.account.word()])
            .await
            .and_then(|b| word_at(&b, 0))
            .context("TraceVerifier.memoryRoot(account)")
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

    /// With an abort penalty, one unit of dust sent by a stranger to a
    /// balance that the slot shows voids an honest "no action" and pays the stranger the reward,
    /// unless the account set a dust allowance (worth more than the reward) for that token.
    /// Refuse to open the slot while any allowance is 0. The agent cannot price tokens, so
    /// "worth more than the reward" stays the owner's to check; the values are logged.
    pub async fn check_dust_allowances(
        &self,
        plan: &TracePlan,
        verifier: &Address,
        slot: u64,
    ) -> Result<()> {
        let tokens = own_balances(plan, &self.account);
        if tokens.is_empty() {
            return Ok(());
        }
        let policy = self.call_or_revert(&self.account, "sessionPolicy()", &[]);
        let policy = policy.await.context("sessionPolicy() of the account")?;
        let Some(policy) = policy.filter(|p| p.len() >= 160) else {
            return Ok(());
        };
        let number = |i| word_at(&policy, i).map(|w| BigUint::from_bytes_be(&w));
        let (penalty, reward) = (number(3)?, number(4)?);
        if penalty.bits() == 0 {
            return Ok(());
        }
        for token in tokens {
            let words = [self.account.word(), token.word()];
            let allowance = self
                .call_or_revert(verifier, "dustAllowance(address,address)", &words)
                .await
                .context("dustAllowance(account, target) of the verifier")?;
            let allowance = allowance.and_then(|b| word_at(&b, 0).ok());
            let allowance = BigUint::from_bytes_be(&allowance.unwrap_or_default());
            let token = token.to_hex();
            if allowance.bits() == 0 {
                bail!(
                    "slot {slot}: the account has an abort penalty ({penalty} wei, reward {reward}) and no dust \
                     allowance for {token} on its verifier {}: one unit sent by a stranger would void an honest \
                     \"no action\" and slash the host. The account calls setDustAllowance({token}, amount) on the \
                     verifier, with an amount worth more than the reward and well below the balance (no session \
                     opened)",
                    verifier.to_hex(),
                );
            }
            info!(
                "  dust allowance for {token}: {allowance} (must be worth more than the reward {reward} wei)"
            );
        }
        Ok(())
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

    fn zk_config() -> Vec<[u8; 32]> {
        let inner = Address([0x51; 20]).word();
        let mut words = vec![inner, [1; 32], [2; 32], [3; 32], [9; 32]];
        words.extend([120, 900, 240, 86400, 0, 1024, 1].map(u128_word));
        words
    }

    #[test]
    fn configs() {
        let mut words = vec![Address([9; 20]).word(), [3; 32]];
        words.extend([600, 1024, 0, 0, 0].map(u128_word));
        let config = VerifierConfig::trace(&words.concat()).unwrap();
        let want = VerifierConfig {
            inner: Address([9; 20]),
            plan_hash: [3; 32],
            max_memory_bytes: 1024,
            zk_slot: false,
        };
        assert_eq!(config, want);
        let words = zk_config();
        VerifierConfig::zk_slot(&words.concat()).unwrap();
        assert!(VerifierConfig::zk_slot(&words[1..].concat()).is_err());
    }

    /// A verifier without `config(address)` is read as a `ZkSlotVerifier`.
    #[tokio::test]
    async fn config_of_a_zk_slot_verifier() {
        let calls = Calls::default();
        let args = [ACCOUNT.word(), AID_HASH];
        answer(&calls, VERIFIER, ZK_SLOT_CONFIG, &args, &zk_config());
        let node = fake_node(calls, json!([]), Arc::default()).await;
        let config = view(&node).verifier_config(&VERIFIER).await.unwrap();
        let want = VerifierConfig {
            inner: Address([0x51; 20]),
            plan_hash: [9; 32],
            max_memory_bytes: 1024,
            zk_slot: true,
        };
        assert_eq!(config, want);
        let mut other = view(&node);
        other.aid_hash = [0; 32];
        let e = other.verifier_config(&VERIFIER).await.unwrap_err();
        assert!(format!("{e:#}").contains("ZkSlotVerifier.config"));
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

    /// With an abort penalty, no dust allowance for a balance read means no slot.
    #[tokio::test]
    async fn dust_allowance_required_with_a_penalty() {
        let token = Address([0x11; 20]);
        let plan = spec(vec![read("usdc", token, &[(0, "uint")])]).unwrap();
        let plan = plan.for_account(&ACCOUNT, None).unwrap();
        let calls = Calls::default();
        let node = fake_node(calls.clone(), json!([]), Arc::default()).await;
        let check = || async { view(&node).check_dust_allowances(&plan, &VERIFIER, 0).await };
        // No sessionPolicy (reverts): no penalty, nothing to check.
        check().await.unwrap();
        let policy = [1, 2, 60, 10u128.pow(16), 10u128.pow(15)].map(u128_word);
        answer(&calls, ACCOUNT, "sessionPolicy()", &[], &policy);
        let e = check().await.unwrap_err().to_string();
        assert!(e.contains("no dust allowance"), "{e}");
        let args = [ACCOUNT.word(), token.word()];
        let allowance = [u128_word(50_000_000)];
        answer(
            &calls,
            VERIFIER,
            "dustAllowance(address,address)",
            &args,
            &allowance,
        );
        check().await.unwrap();
    }

    /// The agent reads the account's own verifier and
    /// asks it for a ZkSlotVerifier config.
    #[tokio::test]
    async fn the_accounts_verifier_says_if_a_proof_is_needed() {
        let config = |verifier: Address| {
            let mut words = vec![[0; 32], [0; 32], AID_HASH, verifier.word()];
            words.extend([[0; 32]; 5]);
            words
        };
        let calls = Calls::default();
        answer(&calls, ACCOUNT, "config()", &[], &config(VERIFIER));
        let args = [ACCOUNT.word(), AID_HASH];
        answer(&calls, VERIFIER, ZK_SLOT_CONFIG, &args, &zk_config());
        let url = fake_node(calls.clone(), json!([]), Arc::default()).await;
        assert!(view(&url).uses_zk_slot().await.unwrap());
        // A verifier without config(address, bytes32) reverts: not a ZkSlotVerifier.
        let other = config(Address([0x3d; 20]));
        answer(&calls, ACCOUNT, "config()", &[], &other);
        assert!(!view(&url).uses_zk_slot().await.unwrap());
        // No config() from the account: an error, so the slot does not run.
        calls.lock().unwrap().clear();
        assert!(view(&url).uses_zk_slot().await.is_err());

        // A node that fails to answer the verifier's
        // config (a rate limit) is not a "no": the slot does not run.
        let limited = node(move |req| {
            if req["params"][0]["data"] == hex0x(&encode_call("config()", &[])) {
                return json!({"result": hex0x(&config(VERIFIER).concat())});
            }
            json!({"error": {"code": -32005, "message": "request rate limited"}})
        })
        .await;
        let e = view(&limited).uses_zk_slot().await.unwrap_err();
        assert!(format!("{e:#}").contains("rate limited"), "{e:#}");
    }
}
