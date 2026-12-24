//! Where the portfolio comes from: a simulated state file or the chain.
//!
//! - `simulated` (default): `portfolio.state_file` if it exists, else the
//!   configured assets' initial amounts, else [`PortfolioState::sample`].
//! - `rpc`: ERC-20 `balanceOf(account)` of each configured asset via
//!   `eth_call`.

use super::{PortfolioState, Position};
use crate::config::AssetConfig;
use crate::guard::eth::{encode_call, word_at, Address};
use crate::guard::rpc::eth_call;
use anyhow::{bail, ensure, Context, Result};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub enum PortfolioSource {
    Simulated { state_file: Option<PathBuf> },
    Rpc { url: String, account: Address },
}

impl PortfolioSource {
    pub async fn load(&self, assets: &[AssetConfig]) -> Result<PortfolioState> {
        let mut pf = match self {
            Self::Simulated { state_file } => load_simulated(state_file.as_deref(), assets)?,
            Self::Rpc { url, account } => load_rpc(url, *account, assets).await?,
        };
        for a in assets {
            if a.price_usd > 0.0 {
                pf.ensure_asset(&a.symbol, a.price_usd);
            }
        }
        Ok(pf)
    }
}

fn load_simulated(state_file: Option<&Path>, assets: &[AssetConfig]) -> Result<PortfolioState> {
    if let Some(path) = state_file.filter(|p| p.exists()) {
        let text = std::fs::read_to_string(path)?;
        return serde_json::from_str(&text)
            .with_context(|| format!("parsing portfolio state {}", path.display()));
    }
    if assets.is_empty() {
        return Ok(PortfolioState::sample());
    }
    Ok(PortfolioState::from_positions(
        assets
            .iter()
            .map(|a| Position {
                symbol: a.symbol.clone(),
                amount: a.amount,
                price_usd: a.price_usd,
            })
            .collect(),
    ))
}

async fn load_rpc(url: &str, account: Address, assets: &[AssetConfig]) -> Result<PortfolioState> {
    if assets.is_empty() {
        bail!("portfolio.source = \"rpc\" needs [[portfolio.assets]] with addresses");
    }
    let mut positions = Vec::new();
    for a in assets {
        let token = Address::parse(
            a.address
                .as_deref()
                .with_context(|| format!("asset {} has no address (needed for rpc)", a.symbol))?,
        )?;
        let data = encode_call("balanceOf(address)", &[account.word()]);
        let raw = eth_call(url, &token, &data, "latest")
            .await
            .and_then(|out| balance(&out))
            .with_context(|| format!("balanceOf for {}", a.symbol))?;
        positions.push(Position {
            symbol: a.symbol.clone(),
            amount: raw as f64 / 10f64.powi(a.decimals as i32),
            price_usd: a.price_usd,
        });
    }
    Ok(PortfolioState::from_positions(positions))
}

/// The `uint256` that `balanceOf` returned.
fn balance(out: &[u8]) -> Result<u128> {
    let word = word_at(out, 0)?;
    let (high, low) = word.split_at(16);
    ensure!(high.iter().all(|b| *b == 0), "more than 2^128 token units");
    Ok(u128::from_be_bytes(low.try_into()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset(sym: &str, amount: f64, price: f64) -> AssetConfig {
        AssetConfig {
            symbol: sym.into(),
            address: None,
            decimals: 18,
            amount,
            price_usd: price,
        }
    }

    #[tokio::test]
    async fn the_state_file_comes_before_the_assets() {
        let dir = std::env::temp_dir().join(format!("vet-pf-{}", std::process::id()));
        let file = dir.join("state.json");
        let _ = std::fs::remove_file(&file);
        let src = PortfolioSource::Simulated {
            state_file: Some(file.clone()),
        };
        let assets = vec![asset("USDC", 100.0, 1.0), asset("WETH", 0.0, 2000.0)];
        let mut pf = src.load(&assets).await.unwrap();
        assert_eq!(pf.get("USDC").unwrap().amount, 100.0);
        assert!(pf.get("WETH").is_some());
        pf.execute_swap("USDC", "WETH", 50.0).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&file, serde_json::to_string(&pf).unwrap()).unwrap();
        let pf2 = src.load(&assets).await.unwrap();
        assert_eq!(pf2.get("USDC").unwrap().amount, 50.0);
        assert!((pf2.get("WETH").unwrap().amount - 0.025).abs() < 1e-12);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn balances_have_128_bits() {
        assert_eq!(balance(&[[0; 31].as_slice(), &[7]].concat()).unwrap(), 7);
        assert!(balance(&[1; 32]).is_err());
        assert!(balance(&[]).is_err());
    }

    #[tokio::test]
    async fn sample_without_assets() {
        let src = PortfolioSource::Simulated { state_file: None };
        assert!(src.load(&[]).await.unwrap().get("BTC").is_some());
    }
}
