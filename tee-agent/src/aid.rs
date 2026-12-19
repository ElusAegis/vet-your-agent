//! The AID's `tee` section (guard.tee.v1). Covered by `aidHash` like every AID field, so the measurement, the
//! witness set, the decision mode, the input sources and the menu are part of the agent's identity. A copy of
//! ElusAegis/guard `attester/src/tee/aid.rs` (with `from_json` in place of `from_aid`); keep in sync.

use alloy::primitives::{Address, B256};
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecisionMode {
    /// The model's ```` ```guard ```` block is the decision (provider-side sampling).
    Pick,
    /// The model states a distribution over the menu; the enclave samples it with the session seed.
    Sample,
}

impl DecisionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pick => "pick",
            Self::Sample => "sample",
        }
    }
}

/// Slot `s` may start only on drand rounds `firstRound + s * roundsPerSlot .. + windowRounds - 1`.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Schedule {
    pub first_round: u64,
    pub rounds_per_slot: u64,
    pub window_rounds: u64,
}

impl Schedule {
    /// `(first, last)` admissible round of `slot`.
    pub fn window(&self, slot: u64) -> Result<(u64, u64)> {
        let first = slot
            .checked_mul(self.rounds_per_slot)
            .and_then(|o| o.checked_add(self.first_round))
            .context("schedule overflows")?;
        Ok((first, first + self.window_rounds - 1))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TeeAsset {
    pub symbol: String,
    pub address: Address,
    pub decimals: u8,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TeeInputs {
    /// `priceUsd(address) -> uint256` (USD, 1e18), the account's reference oracle.
    pub oracle: Address,
    pub assets: Vec<TeeAsset>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TeeMenu {
    pub target: Address,
    pub gas_limit: u64,
    pub fractions_bps: Vec<u32>,
    pub slippage_bps: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TeeSection {
    pub platform: String,
    pub measurement: B256,
    /// Quote signers accepted (simulated platform: the vendor keys).
    pub vendor_keys: Vec<Address>,
    /// The witnesses; the account's SignatureThresholdVerifier must list the same set.
    pub witnesses: Vec<Address>,
    /// k: admissions an enclave needs, attestations an outcome needs. `2k > n`.
    pub threshold: usize,
    pub decision: DecisionMode,
    /// A witness admits only on a drand round at most this old by its own clock.
    pub max_round_lag_secs: u64,
    /// A witness attests only an outcome it receives within this many seconds of the round's time.
    pub max_session_age_secs: u64,
    #[serde(default)]
    pub schedule: Option<Schedule>,
    pub inputs: TeeInputs,
    pub menu: TeeMenu,
}

impl TeeSection {
    /// Parse and check `tee` of an AID's JSON text.
    pub fn from_json(aid_text: &str) -> Result<Self> {
        let v: serde_json::Value = serde_json::from_str(aid_text).context("AID JSON")?;
        let t = v.get("tee").context("the AID has no `tee` section")?;
        let s: Self = serde_json::from_value(t.clone()).context("aid.tee")?;
        s.check()?;
        Ok(s)
    }

    pub fn check(&self) -> Result<()> {
        let n = self.witnesses.len();
        ensure!(n > 0, "aid.tee.witnesses is empty");
        let mut w = self.witnesses.clone();
        w.sort();
        w.dedup();
        ensure!(w.len() == n, "aid.tee.witnesses has duplicates");
        ensure!(
            self.threshold >= 1 && self.threshold <= n && 2 * self.threshold > n,
            "aid.tee.threshold must satisfy n/2 < k <= n (k = {}, n = {n}): two disjoint quorums would admit two \
             enclaves for one slot",
            self.threshold
        );
        ensure!(!self.vendor_keys.is_empty(), "aid.tee.vendorKeys is empty");
        ensure!(
            self.max_round_lag_secs > 0 && self.max_session_age_secs > 0,
            "aid.tee time bounds must be positive"
        );
        if let Some(s) = &self.schedule {
            ensure!(
                s.first_round >= 1 && s.rounds_per_slot >= 1 && s.window_rounds >= 1,
                "aid.tee.schedule fields must be >= 1"
            );
            ensure!(
                s.window_rounds <= s.rounds_per_slot,
                "aid.tee.schedule.windowRounds must not exceed roundsPerSlot"
            );
        }
        ensure!(
            !self.inputs.assets.is_empty(),
            "aid.tee.inputs.assets is empty"
        );
        ensure!(
            !self.menu.fractions_bps.is_empty()
                && self
                    .menu
                    .fractions_bps
                    .iter()
                    .all(|&f| f > 0 && f <= 10_000),
            "aid.tee.menu.fractionsBps must be non-empty, each in 1..=10000"
        );
        if self.menu.slippage_bps >= 10_000 {
            bail!("aid.tee.menu.slippageBps must be below 10000");
        }
        Ok(())
    }

    pub fn is_witness(&self, a: Address) -> bool {
        self.witnesses.contains(&a)
    }
}
