//! Deterministic mapping from trades to calldata for the mock DEX.
//!
//! Target interface (see `docs/guard-trading.md`):
//!
//! ```solidity
//! function swap(address tokenIn, address tokenOut, uint256 amountIn, uint256 minOut)
//! ```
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
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::json;

pub const SWAP_SIGNATURE: &str = "swap(address,address,uint256,uint256)";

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
    pub gas_limit: u64,
    pub fractions_bps: Vec<u32>,
    pub slippage_bps: u32,
}

pub fn swap_calldata(
    token_in: Address,
    token_out: Address,
    amount_in: u128,
    min_out: u128,
) -> Vec<u8> {
    encode_call(
        SWAP_SIGNATURE,
        &[
            token_in.word(),
            token_out.word(),
            u128_word(amount_in),
            u128_word(min_out),
        ],
    )
}

fn to_raw(amount: f64, decimals: u8) -> u128 {
    if !(amount.is_finite() && amount > 0.0) {
        return 0;
    }
    (amount * 10f64.powi(decimals as i32)).floor() as u128
}

/// Build the menu of swaps. Deterministic for a given portfolio and params.
pub fn build_menu(
    portfolio: &PortfolioState,
    assets: &[Asset],
    params: &MenuParams,
) -> Result<Vec<Candidate>> {
    let mut out = Vec::new();
    for a_in in assets {
        let Some(p_in) = portfolio.get(&a_in.symbol) else {
            continue;
        };
        let balance_raw = to_raw(p_in.amount, a_in.decimals);
        if balance_raw == 0 || p_in.price_usd <= 0.0 {
            continue;
        }
        for a_out in assets.iter().filter(|a| a.symbol != a_in.symbol) {
            let price_out = portfolio.get(&a_out.symbol).map_or(0.0, |p| p.price_usd);
            if price_out <= 0.0 {
                continue;
            }
            for &bps in &params.fractions_bps {
                let amount_in = balance_raw
                    .checked_mul(bps as u128)
                    .context("amount overflow")?
                    / 10_000;
                if amount_in == 0 {
                    continue;
                }
                let in_tokens = amount_in as f64 / 10f64.powi(a_in.decimals as i32);
                let out_tokens = in_tokens * p_in.price_usd / price_out
                    * (10_000 - params.slippage_bps.min(10_000)) as f64
                    / 10_000.0;
                let min_out = to_raw(out_tokens, a_out.decimals);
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
                        data: super::eth::hex0x(&swap_calldata(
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
        let d = swap_calldata(addr(1), addr(2), 3, 4);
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
            gas_limit: 200_000,
            fractions_bps: vec![2500, 5000],
            slippage_bps: 100,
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
}
