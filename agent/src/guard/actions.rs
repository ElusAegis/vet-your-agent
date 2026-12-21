//! Deterministic mapping from trades to calldata for the configured DEX.
//!
//! [`Venue`] holds the target interfaces (see `docs/guard-trading.md`).
//!
//! The agent enumerates a small menu of permitted swaps (every ordered pair of
//! configured assets x a few fractions of the input balance), encodes each one
//! to a complete GUARD intent, and lists them in the prompt. The model picks
//! one by copying its JSON into the ```` ```guard ```` block, or answers
//! `noAction`. The model never has to ABI-encode anything, and the attester
//! only ever sees an ordinary `{target, value, data, gasLimit}` intent.

use super::envelope::Intent;
use super::eth::{encode_call, u128_word, Address};
use crate::portfolio::PortfolioState;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

/// Swap function of the mock DEX.
pub const SWAP_SIGNATURE: &str = "swap(address,address,uint256,uint256)";
/// Single-pool swap of Uniswap's SwapRouter02 (selector `0x04e45aaf`).
pub const EXACT_INPUT_SINGLE_SIGNATURE: &str =
    "exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))";

/// The DEX interface that intents are encoded for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Venue {
    Mock,
    /// `fee` selects the pool; `recipient` receives the output tokens.
    UniswapV3 {
        fee: u32,
        recipient: Address,
    },
}

impl Venue {
    /// Check `guard.venue` and `guard.pool_fee`; `account` receives the
    /// output of every swap.
    pub fn from_config(
        venue: Option<&str>,
        pool_fee: Option<u32>,
        account: Address,
    ) -> Result<Self> {
        match (venue.unwrap_or("mock"), pool_fee) {
            ("mock", None) => Ok(Self::Mock),
            ("mock", Some(_)) => bail!("[guard] pool_fee needs venue = \"uniswap-v3\""),
            ("uniswap-v3", Some(fee)) if (1..1_000_000).contains(&fee) => Ok(Self::UniswapV3 {
                fee,
                recipient: account,
            }),
            ("uniswap-v3", Some(fee)) => {
                bail!("[guard] pool_fee {fee} is outside 1..1000000 (hundredths of a basis point)")
            }
            ("uniswap-v3", None) => {
                bail!("[guard] venue = \"uniswap-v3\" needs pool_fee (for example 500)")
            }
            (other, _) => bail!("invalid [guard] venue '{other}'; expected mock or uniswap-v3"),
        }
    }

    /// The swap function that `aid.actions` must permit on `guard.target`.
    pub fn signature(self) -> &'static str {
        match self {
            Self::Mock => SWAP_SIGNATURE,
            Self::UniswapV3 { .. } => EXACT_INPUT_SINGLE_SIGNATURE,
        }
    }

    pub fn swap_calldata(
        self,
        token_in: Address,
        token_out: Address,
        amount_in: u128,
        min_out: u128,
    ) -> Vec<u8> {
        let (token_in, token_out) = (token_in.word(), token_out.word());
        let (amount_in, min_out) = (u128_word(amount_in), u128_word(min_out));
        let words = match self {
            Self::Mock => vec![token_in, token_out, amount_in, min_out],
            // The struct is static, so its fields are encoded inline.
            Self::UniswapV3 { fee, recipient } => vec![
                token_in,
                token_out,
                u128_word(fee.into()),
                recipient.word(),
                amount_in,
                min_out,
                u128_word(0), // sqrtPriceLimitX96: no limit, minOut is the bound
            ],
        };
        encode_call(self.signature(), &words)
    }
}

/// An asset the agent may trade.
#[derive(Debug, Clone)]
pub struct Asset {
    pub symbol: String,
    pub address: Address,
    pub decimals: u8,
}

/// One permitted action offered to the model.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    pub id: String,
    pub description: String,
    pub token_in: String,
    pub token_out: String,
    pub amount_in: String,
    pub min_out: String,
    pub fraction_bps: u32,
    pub intent: Intent,
}

impl Candidate {
    /// The single-line guard JSON the model copies.
    pub fn envelope_json(&self) -> String {
        json!({ "intent": self.intent }).to_string()
    }
}

/// Parameters for building the menu.
#[derive(Debug, Clone)]
pub struct MenuParams {
    pub target: Address,
    pub venue: Venue,
    pub gas_limit: u64,
    pub fractions_bps: Vec<u32>,
    pub slippage_bps: u32,
    /// `aid.actions.swapPolicy`, when the AID has one.
    pub policy: Option<SwapPolicy>,
}

/// `aid.actions.swapPolicy` as written in the AID (AID v1.1, optional).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AidSwapPolicy {
    /// Tokens that may appear as `tokenIn` or `tokenOut`.
    pub tokens: Vec<String>,
    /// Per-token cap on `amountIn`, raw units as a decimal string. A token in
    /// `tokens` without an entry may be bought but not sold.
    pub max_amount_in: BTreeMap<String, String>,
    /// `minOut >= quote * (10000 - maxSlippageBps) / 10000`; below 10000.
    pub max_slippage_bps: u32,
    /// Largest trade as a fraction of the input balance, 1..=10000.
    pub max_fraction_bps: u32,
}

/// A checked [`AidSwapPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapPolicy {
    pub tokens: Vec<Address>,
    pub max_amount_in: Vec<(Address, u128)>,
    pub max_slippage_bps: u32,
    pub max_fraction_bps: u32,
}

impl SwapPolicy {
    pub fn from_aid(p: &AidSwapPolicy) -> Result<Self> {
        if p.tokens.is_empty() {
            bail!("aid.actions.swapPolicy.tokens is empty");
        }
        let mut tokens = Vec::new();
        for t in &p.tokens {
            let a = Address::parse(t)
                .with_context(|| format!("aid.actions.swapPolicy.tokens entry '{t}'"))?;
            if tokens.contains(&a) {
                bail!("aid.actions.swapPolicy.tokens lists {t} twice");
            }
            tokens.push(a);
        }
        let mut max_amount_in: Vec<(Address, u128)> = Vec::new();
        for (t, v) in &p.max_amount_in {
            let a = Address::parse(t)
                .with_context(|| format!("aid.actions.swapPolicy.maxAmountIn key '{t}'"))?;
            if !tokens.contains(&a) {
                bail!("aid.actions.swapPolicy.maxAmountIn key {t} is not in swapPolicy.tokens");
            }
            if max_amount_in.iter().any(|(b, _)| *b == a) {
                bail!("aid.actions.swapPolicy.maxAmountIn lists {t} twice");
            }
            if v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) {
                bail!("aid.actions.swapPolicy.maxAmountIn[{t}] must be a decimal integer string, got '{v}'");
            }
            let cap: u128 = v.parse().with_context(|| {
                format!("aid.actions.swapPolicy.maxAmountIn[{t}] = {v} exceeds 2^128")
            })?;
            max_amount_in.push((a, cap));
        }
        if p.max_slippage_bps >= 10_000 {
            bail!(
                "aid.actions.swapPolicy.maxSlippageBps must be below 10000 (got {}): 10000 allows minOut = 0",
                p.max_slippage_bps
            );
        }
        if p.max_fraction_bps == 0 || p.max_fraction_bps > 10_000 {
            bail!(
                "aid.actions.swapPolicy.maxFractionBps must be in 1..=10000, got {}",
                p.max_fraction_bps
            );
        }
        Ok(Self {
            tokens,
            max_amount_in,
            max_slippage_bps: p.max_slippage_bps,
            max_fraction_bps: p.max_fraction_bps,
        })
    }

    pub fn allows_token(&self, a: &Address) -> bool {
        self.tokens.contains(a)
    }

    /// Cap on `amountIn` for `token`; `None` = the token may not be sold.
    pub fn max_amount_in(&self, token: &Address) -> Option<u128> {
        self.max_amount_in
            .iter()
            .find(|(a, _)| a == token)
            .map(|(_, c)| *c)
    }
}

/// Startup check of the configured menu (GUARD mode). Refuses, rather than
/// clamps, a menu that asks for more than the AID's swap policy allows, and
/// any menu that could produce `minOut = 0`.
pub fn check_menu_params(params: &MenuParams, assets: &[Asset]) -> Result<()> {
    if params.fractions_bps.is_empty() {
        bail!("[guard] fractions_bps is empty: no trade sizes to offer");
    }
    if let Some(&f) = params.fractions_bps.iter().find(|&&f| f == 0 || f > 10_000) {
        bail!("[guard] fractions_bps entry {f} is outside 1..=10000");
    }
    if params.slippage_bps >= 10_000 {
        bail!(
            "[guard] slippage_bps = {} would offer swaps with minOut = 0; GUARD mode refuses minOut = 0 (use a slippage below 10000)",
            params.slippage_bps
        );
    }
    let Some(p) = &params.policy else {
        return Ok(());
    };
    let too_big: Vec<u32> = params
        .fractions_bps
        .iter()
        .copied()
        .filter(|&f| f > p.max_fraction_bps)
        .collect();
    if !too_big.is_empty() {
        bail!(
            "[guard] fractions_bps {too_big:?} exceed aid.actions.swapPolicy.maxFractionBps {}; refusing to start (lower fractions_bps)",
            p.max_fraction_bps
        );
    }
    if params.slippage_bps > p.max_slippage_bps {
        bail!(
            "[guard] slippage_bps {} exceeds aid.actions.swapPolicy.maxSlippageBps {}; refusing to start (lower slippage_bps)",
            params.slippage_bps,
            p.max_slippage_bps
        );
    }
    let outside: Vec<&str> = assets
        .iter()
        .filter(|a| !p.allows_token(&a.address))
        .map(|a| a.symbol.as_str())
        .collect();
    if !outside.is_empty() {
        bail!(
            "assets {outside:?} are not in aid.actions.swapPolicy.tokens; refusing to start (remove them or their addresses)"
        );
    }
    Ok(())
}

fn to_raw(amount: f64, decimals: u8) -> u128 {
    if !(amount.is_finite() && amount > 0.0) {
        return 0;
    }
    (amount * 10f64.powi(decimals as i32)).floor() as u128
}

/// Build the menu of swaps. Deterministic for a given portfolio and params.
///
/// Never offers `minOut = 0`. With a swap policy, offers only swaps between
/// its tokens, with `fraction <= maxFractionBps`, `amountIn <=
/// maxAmountIn[tokenIn]` and slippage `<= maxSlippageBps` (a menu that asks
/// for more is refused earlier by [`check_menu_params`]; the checks here are
/// a second line).
pub fn build_menu(
    portfolio: &PortfolioState,
    assets: &[Asset],
    params: &MenuParams,
) -> Result<Vec<Candidate>> {
    let policy = params.policy.as_ref();
    if params.slippage_bps >= 10_000
        || policy.is_some_and(|p| params.slippage_bps > p.max_slippage_bps)
    {
        bail!(
            "slippage_bps {} is not allowed (minOut would be 0 or below the swap policy)",
            params.slippage_bps
        );
    }
    let token_ok = |a: &Asset| policy.is_none_or(|p| p.allows_token(&a.address));
    let mut out = Vec::new();
    for a_in in assets.iter().filter(|a| token_ok(a)) {
        let cap = match policy {
            Some(p) => match p.max_amount_in(&a_in.address) {
                Some(c) => c,
                None => continue, // buy-only under the policy
            },
            None => u128::MAX,
        };
        let Some(p_in) = portfolio.get(&a_in.symbol) else {
            continue;
        };
        let balance_raw = portfolio
            .raw_balance(&a_in.symbol)
            .unwrap_or_else(|| to_raw(p_in.amount, a_in.decimals));
        if balance_raw == 0 || p_in.price_usd <= 0.0 {
            continue;
        }
        for a_out in assets
            .iter()
            .filter(|a| a.symbol != a_in.symbol && token_ok(a))
        {
            let price_out = portfolio.get(&a_out.symbol).map_or(0.0, |p| p.price_usd);
            if price_out <= 0.0 {
                continue;
            }
            for &bps in &params.fractions_bps {
                if bps == 0 || bps > policy.map_or(10_000, |p| p.max_fraction_bps) {
                    continue;
                }
                let amount_in = balance_raw
                    .checked_mul(bps as u128)
                    .context("amount overflow")?
                    / 10_000;
                if amount_in == 0 || amount_in > cap {
                    continue;
                }
                let in_tokens = amount_in as f64 / 10f64.powi(a_in.decimals as i32);
                let out_tokens = in_tokens * p_in.price_usd / price_out
                    * (10_000 - params.slippage_bps) as f64
                    / 10_000.0;
                let min_out = to_raw(out_tokens, a_out.decimals);
                if min_out == 0 {
                    continue; // never offer an unprotected swap
                }
                let id = format!("a{}", out.len() + 1);
                out.push(Candidate {
                    description: format!(
                        "swap {:.6} {} (~${:.2}, {}% of balance) -> at least {:.6} {}",
                        in_tokens,
                        a_in.symbol,
                        in_tokens * p_in.price_usd,
                        bps as f64 / 100.0,
                        out_tokens,
                        a_out.symbol
                    ),
                    id,
                    token_in: a_in.symbol.clone(),
                    token_out: a_out.symbol.clone(),
                    amount_in: amount_in.to_string(),
                    min_out: min_out.to_string(),
                    fraction_bps: bps,
                    intent: Intent {
                        target: params.target.to_hex(),
                        value: "0".into(),
                        data: super::eth::hex0x(&params.venue.swap_calldata(
                            a_in.address,
                            a_out.address,
                            amount_in,
                            min_out,
                        )),
                        gas_limit: params.gas_limit,
                    },
                });
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portfolio::Position;

    fn addr(b: u8) -> Address {
        Address([b; 20])
    }

    #[test]
    fn calldata_layout() {
        let d = Venue::Mock.swap_calldata(addr(1), addr(2), 3, 4);
        assert_eq!(d.len(), 4 + 4 * 32);
        assert_eq!(
            hex::encode(&d[..4]),
            hex::encode(super::super::eth::selector(SWAP_SIGNATURE))
        );
        assert_eq!(d[4 + 12..4 + 32], [1u8; 20]);
        assert_eq!(d[4 + 32 + 12..4 + 64], [2u8; 20]);
        assert_eq!(d[4 + 95], 3);
        assert_eq!(d[4 + 127], 4);
    }

    fn uniswap() -> Venue {
        let account = Address::parse("0x00000000000000000000000000000000000000a1").unwrap();
        Venue::from_config(Some("uniswap-v3"), Some(500), account).unwrap()
    }

    /// `cast calldata 'exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))'
    /// '(<USDC>,<WETH>,500,0x..a1,2500000000,612345678901234567,0)'`.
    #[test]
    fn uniswap_calldata_matches_cast() {
        let usdc = Address::parse("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48").unwrap();
        let weth = Address::parse("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2").unwrap();
        let data = uniswap().swap_calldata(usdc, weth, 2_500_000_000, 612_345_678_901_234_567);
        let expected = concat!(
            "04e45aaf",
            "000000000000000000000000a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
            "000000000000000000000000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
            "00000000000000000000000000000000000000000000000000000000000001f4",
            "00000000000000000000000000000000000000000000000000000000000000a1",
            "000000000000000000000000000000000000000000000000000000009502f900",
            "000000000000000000000000000000000000000000000000087f7d268ea74b87",
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert_eq!(hex::encode(data), expected);
    }

    #[test]
    fn venue_config() {
        let venue = |v, fee| Venue::from_config(v, fee, addr(1));
        assert_eq!(venue(None, None).unwrap(), Venue::Mock);
        assert_eq!(venue(Some("mock"), None).unwrap(), Venue::Mock);
        for (v, fee) in [
            (Some("uniswap-v3"), None),
            (Some("uniswap-v3"), Some(0)),
            (Some("uniswap-v3"), Some(1_000_000)),
            (Some("uniswap-v2"), Some(500)),
            (None, Some(500)),
        ] {
            assert!(venue(v, fee).is_err(), "{v:?} {fee:?}");
        }
    }

    #[test]
    fn uniswap_menu_obeys_the_policy() {
        let (pf, assets) = usdc_weth();
        let mut params = params(vec![1000, 5000], 100, Some(policy(POLICY).unwrap()));
        params.venue = uniswap();
        let m = build_menu(&pf, &assets, &params).unwrap();
        // 5000 USDC is above the cap and WETH may not be sold.
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].amount_in, "1000000000");
        assert_eq!(m[0].min_out, "495000000000000000");
        let data = params.venue.swap_calldata(
            assets[0].address,
            assets[1].address,
            1_000_000_000,
            495_000_000_000_000_000,
        );
        assert_eq!(m[0].intent.data, super::super::eth::hex0x(&data));
        params.slippage_bps = 10_000;
        assert!(check_menu_params(&params, &assets).is_err());
        assert!(build_menu(&pf, &assets, &params).is_err());
    }

    #[test]
    fn full_balance_never_exceeds_the_raw_balance() {
        // As f64 this balance rounds up to 1234567890123456768 wei.
        const RAW: u128 = 1_234_567_890_123_456_701;
        let (_, assets) = usdc_weth();
        let mut pf = PortfolioState::from_positions(vec![Position {
            symbol: "WETH".into(),
            amount: RAW as f64 / 1e18,
            price_usd: 2000.0,
        }]);
        pf.ensure_asset("USDC", 1.0);
        assert!(to_raw(RAW as f64 / 1e18, 18) > RAW);
        pf.set_raw_balance("WETH", RAW);
        let m = build_menu(&pf, &assets, &params(vec![10_000], 100, None)).unwrap();
        assert_eq!(m[0].amount_in, RAW.to_string());
    }

    #[test]
    fn menu_is_deterministic_and_priced() {
        let pf = PortfolioState::from_positions(vec![
            Position {
                symbol: "USDC".into(),
                amount: 1000.0,
                price_usd: 1.0,
            },
            Position {
                symbol: "WETH".into(),
                amount: 0.0,
                price_usd: 2000.0,
            },
        ]);
        let assets = vec![
            Asset {
                symbol: "USDC".into(),
                address: addr(1),
                decimals: 6,
            },
            Asset {
                symbol: "WETH".into(),
                address: addr(2),
                decimals: 18,
            },
        ];
        let params = MenuParams {
            target: addr(9),
            venue: Venue::Mock,
            gas_limit: 200_000,
            fractions_bps: vec![2500, 5000],
            slippage_bps: 100,
            policy: None,
        };
        let m = build_menu(&pf, &assets, &params).unwrap();
        // WETH balance is zero: only USDC -> WETH, two sizes
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].id, "a1");
        assert_eq!(m[0].amount_in, "250000000");
        // 250 USDC / 2000 * 0.99 = 0.12375 WETH
        assert_eq!(m[0].min_out, "123750000000000000");
        assert_eq!(m[0].intent.target, addr(9).to_hex());
        let again = build_menu(&pf, &assets, &params).unwrap();
        assert_eq!(m[1].envelope_json(), again[1].envelope_json());
        assert!(!m[0].envelope_json().contains('\n'));
    }

    fn usdc_weth() -> (PortfolioState, Vec<Asset>) {
        let pf = PortfolioState::from_positions(vec![
            Position {
                symbol: "USDC".into(),
                amount: 10_000.0,
                price_usd: 1.0,
            },
            Position {
                symbol: "WETH".into(),
                amount: 1.0,
                price_usd: 2000.0,
            },
        ]);
        let assets = vec![
            Asset {
                symbol: "USDC".into(),
                address: addr(1),
                decimals: 6,
            },
            Asset {
                symbol: "WETH".into(),
                address: addr(2),
                decimals: 18,
            },
        ];
        (pf, assets)
    }

    fn policy(json: &str) -> Result<SwapPolicy> {
        SwapPolicy::from_aid(&serde_json::from_str(json)?)
    }

    const POLICY: &str = r#"{"tokens":["0x0101010101010101010101010101010101010101","0x0202020202020202020202020202020202020202"],
        "maxAmountIn":{"0x0101010101010101010101010101010101010101":"3000000000"},
        "maxSlippageBps":200,"maxFractionBps":5000}"#;

    fn params(fractions: Vec<u32>, slippage: u32, policy: Option<SwapPolicy>) -> MenuParams {
        MenuParams {
            target: addr(9),
            venue: Venue::Mock,
            gas_limit: 200_000,
            fractions_bps: fractions,
            slippage_bps: slippage,
            policy,
        }
    }

    #[test]
    fn policy_filters_the_menu() {
        let (pf, assets) = usdc_weth();
        let p = policy(POLICY).unwrap();
        let params = params(vec![1000, 2500, 5000], 100, Some(p));
        check_menu_params(&params, &assets).unwrap();
        let m = build_menu(&pf, &assets, &params).unwrap();
        // USDC cap 3000e6: 1000 and 2500 USDC pass, 5000 USDC does not.
        // WETH has no cap: buy-only, never sold.
        let got: Vec<(&str, &str)> = m
            .iter()
            .map(|c| (c.token_in.as_str(), c.amount_in.as_str()))
            .collect();
        assert_eq!(got, vec![("USDC", "1000000000"), ("USDC", "2500000000")]);
        assert_eq!(m[0].id, "a1");
        assert_eq!(m[1].id, "a2");
        assert!(m.iter().all(|c| c.min_out != "0"));
        // 1000 USDC / 2000 * 0.99
        assert_eq!(m[0].min_out, "495000000000000000");
    }

    #[test]
    fn policy_drops_tokens_outside_the_set() {
        let (pf, assets) = usdc_weth();
        let p = policy(
            r#"{"tokens":["0x0101010101010101010101010101010101010101"],
                "maxAmountIn":{"0x0101010101010101010101010101010101010101":"99999999999"},
                "maxSlippageBps":100,"maxFractionBps":10000}"#,
        )
        .unwrap();
        let params = params(vec![2500], 100, Some(p));
        assert!(build_menu(&pf, &assets, &params).unwrap().is_empty());
        let err = check_menu_params(&params, &assets).unwrap_err().to_string();
        assert!(
            err.contains("not in aid.actions.swapPolicy.tokens"),
            "{err}"
        );
    }

    #[test]
    fn reviewer_config_is_refused() {
        let (pf, assets) = usdc_weth();
        // fractions_bps = [10000], slippage_bps = 10000: swap everything for minOut 0.
        let bare = params(vec![10_000], 10_000, None);
        let err = check_menu_params(&bare, &assets).unwrap_err().to_string();
        assert!(err.contains("minOut = 0"), "{err}");
        assert!(build_menu(&pf, &assets, &bare).is_err());
        let p = policy(POLICY).unwrap();
        let err = check_menu_params(&params(vec![10_000], 100, Some(p.clone())), &assets)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("exceed aid.actions.swapPolicy.maxFractionBps 5000"),
            "{err}"
        );
        let err = check_menu_params(&params(vec![2500], 300, Some(p.clone())), &assets)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("exceeds aid.actions.swapPolicy.maxSlippageBps 200"),
            "{err}"
        );
        assert!(build_menu(&pf, &assets, &params(vec![2500], 300, Some(p))).is_err());
        assert!(check_menu_params(&params(vec![], 100, None), &assets).is_err());
        assert!(check_menu_params(&params(vec![0], 100, None), &assets).is_err());
        assert!(check_menu_params(&params(vec![10_001], 100, None), &assets).is_err());
    }

    #[test]
    fn dust_swaps_with_zero_min_out_are_not_offered() {
        let pf = PortfolioState::from_positions(vec![
            Position {
                symbol: "WETH".into(),
                amount: 0.000_000_000_001,
                price_usd: 2000.0,
            },
            Position {
                symbol: "USDC".into(),
                amount: 0.0,
                price_usd: 1.0,
            },
        ]);
        let (_, assets) = usdc_weth();
        // 1e6 wei of WETH * 25% is worth far below 1e-6 USDC: minOut rounds to 0.
        let m = build_menu(&pf, &assets, &params(vec![2500], 100, None)).unwrap();
        assert!(m.is_empty(), "{m:?}");
    }

    #[test]
    fn swap_policy_validation() {
        assert!(policy(POLICY).is_ok());
        let bad = |from: &str, to: &str| policy(&POLICY.replace(from, to)).is_err();
        assert!(bad(r#""maxSlippageBps":200"#, r#""maxSlippageBps":10000"#));
        assert!(bad(r#""maxFractionBps":5000"#, r#""maxFractionBps":0"#));
        assert!(bad(r#""maxFractionBps":5000"#, r#""maxFractionBps":10001"#));
        assert!(bad(r#""3000000000""#, r#""3e9""#));
        assert!(bad(r#""3000000000""#, r#""-1""#));
        assert!(bad(r#""3000000000""#, &format!("\"{}0\"", u128::MAX)));
        assert!(bad(
            r#""maxAmountIn":{"0x0101"#,
            r#""maxAmountIn":{"0x0303"#
        ));
        assert!(bad(
            r#""maxFractionBps":5000"#,
            r#""maxFractionBps":5000,"x":1"#
        ));
        assert!(
            policy(r#"{"tokens":[],"maxAmountIn":{},"maxSlippageBps":1,"maxFractionBps":1}"#)
                .is_err()
        );
    }
}
