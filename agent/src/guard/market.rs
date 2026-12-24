//! Prices read from a Uniswap v3 pool (`[market]`).
//!
//! The price of `base` in `quote` comes from the pool's `slot0()` at an anchor
//! block and at a list of earlier blocks. A failed read is an error: there is
//! no fall-back to the configured prices.

use super::actions::Asset;
use super::context::eth_call;
use super::eth::{selector, Address};
use crate::config::MarketSection;
use crate::portfolio::PortfolioState;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::fmt::Write;

pub const UNISWAP_V3_SOURCE: &str = "uniswap-v3";

const SECS_PER_BLOCK: f64 = 12.0;

/// A checked `[market]` section.
#[derive(Debug, Clone)]
pub struct Market {
    url: String,
    pool: Address,
    base: Asset,
    quote: Asset,
    history_blocks: Vec<u64>,
    anchor_block: Option<u64>,
}

/// Prices of one slot, as recorded in the manifest.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MarketData {
    pub source: &'static str,
    pub pool: String,
    pub base: String,
    pub quote: String,
    pub anchor_block: u64,
    /// `quote` per `base` at `anchor_block`.
    pub price: f64,
    pub history: Vec<PastPrice>,
}

/// The price `blocks_ago` blocks before the anchor.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PastPrice {
    pub blocks_ago: u64,
    pub block: u64,
    /// At 12 s per block.
    pub hours_ago: f64,
    pub price: f64,
    /// Change from `price` to the anchor price, in percent.
    pub change_to_now_pct: f64,
}

impl Market {
    /// Check `[market]` against the assets that have addresses.
    pub fn from_config(
        cfg: &MarketSection,
        rpc_url: Option<&str>,
        assets: &[Asset],
    ) -> Result<Self> {
        if cfg.source != UNISWAP_V3_SOURCE {
            bail!(
                "invalid [market] source '{}'; expected {UNISWAP_V3_SOURCE}",
                cfg.source
            );
        }
        let url = rpc_url.context("[market] needs guard.rpc_url (or --rpc-url)")?;
        if cfg.base == cfg.quote {
            bail!("[market] base and quote are both '{}'", cfg.base);
        }
        let asset = |key: &str, symbol: &str| {
            assets
                .iter()
                .find(|a| a.symbol == symbol)
                .cloned()
                .with_context(|| {
                    format!(
                        "[market] {key} '{symbol}' is not a [[portfolio.assets]] symbol with an address"
                    )
                })
        };
        if cfg.history_blocks.contains(&0) {
            bail!("[market] history_blocks entries must be positive");
        }
        Ok(Self {
            url: url.to_string(),
            pool: Address::parse(&cfg.pool).context("[market] pool")?,
            base: asset("base", &cfg.base)?,
            quote: asset("quote", &cfg.quote)?,
            history_blocks: cfg.history_blocks.clone(),
            anchor_block: cfg.anchor_block,
        })
    }

    /// Read the anchor price and the history; `latest` is the anchor when
    /// none is configured.
    pub async fn read(&self, latest: u64) -> Result<MarketData> {
        let anchor = self.anchor_block.unwrap_or(latest);
        let base_is_token0 = self.base_is_token0(anchor).await?;
        let price = self.price_at(anchor, base_is_token0).await?;
        let mut history = Vec::with_capacity(self.history_blocks.len());
        for &blocks_ago in &self.history_blocks {
            let block = anchor.checked_sub(blocks_ago).with_context(|| {
                format!("[market] history_blocks entry {blocks_ago} is before block 0 (anchor {anchor})")
            })?;
            let past = self.price_at(block, base_is_token0).await?;
            history.push(PastPrice {
                blocks_ago,
                block,
                hours_ago: blocks_ago as f64 * SECS_PER_BLOCK / 3600.0,
                price: past,
                change_to_now_pct: (price / past - 1.0) * 100.0,
            });
        }
        Ok(MarketData {
            source: UNISWAP_V3_SOURCE,
            pool: self.pool.to_hex(),
            base: self.base.symbol.clone(),
            quote: self.quote.symbol.clone(),
            anchor_block: anchor,
            price,
            history,
        })
    }

    /// Whether `base` is the pool's token0; an error unless the pool's tokens
    /// are exactly `base` and `quote`.
    async fn base_is_token0(&self, block: u64) -> Result<bool> {
        let token0 = address_word(&self.call("token0()", block).await?).context("token0()")?;
        let token1 = address_word(&self.call("token1()", block).await?).context("token1()")?;
        match (self.base.address, self.quote.address) {
            (b, q) if (b, q) == (token0, token1) => Ok(true),
            (b, q) if (b, q) == (token1, token0) => Ok(false),
            _ => bail!(
                "[market] pool {} trades {} and {}, not the configured {} ({}) and {} ({})",
                self.pool.to_hex(),
                token0.to_hex(),
                token1.to_hex(),
                self.base.symbol,
                self.base.address.to_hex(),
                self.quote.symbol,
                self.quote.address.to_hex()
            ),
        }
    }

    async fn price_at(&self, block: u64, base_is_token0: bool) -> Result<f64> {
        let out = self.call("slot0()", block).await?;
        let (base_dec, quote_dec) = (self.base.decimals, self.quote.decimals);
        first_word(&out)
            .and_then(|sqrt_price| pool_price(sqrt_price, base_is_token0, base_dec, quote_dec))
            .with_context(|| format!("price of pool {} at block {block}", self.pool.to_hex()))
    }

    async fn call(&self, signature: &str, block: u64) -> Result<Vec<u8>> {
        eth_call(
            &self.url,
            &self.pool,
            &selector(signature),
            &format!("{block:#x}"),
        )
        .await
        .with_context(|| {
            format!(
                "reading {signature} of pool {} at block {block}",
                self.pool.to_hex()
            )
        })
    }
}

impl MarketData {
    /// Set the prices of `base` and `quote` (1.0), whatever they were.
    pub fn apply(&self, portfolio: &mut PortfolioState) {
        portfolio.ensure_asset(&self.base, self.price);
        portfolio.ensure_asset(&self.quote, 1.0);
    }

    /// The prompt section: the current price and one row per look-back.
    pub fn prompt_section(&self) -> String {
        let mut m = format!(
            "## Market: {}/{} (Uniswap v3 pool, block {})\nPrice now: {}\n",
            self.base,
            self.quote,
            self.anchor_block,
            format_price(self.price)
        );
        if !self.history.is_empty() {
            m.push_str("blocks ago | hours ago | price | change to now\n");
        }
        for h in &self.history {
            writeln!(
                m,
                "{} | {:.1} | {} | {:+.2}%",
                h.blocks_ago,
                h.hours_ago,
                format_price(h.price),
                h.change_to_now_pct
            )
            .expect("writing to a String");
        }
        m
    }
}

fn format_price(p: f64) -> String {
    if p >= 100.0 {
        format!("{p:.2}")
    } else {
        format!("{p:.6}")
    }
}

fn first_word(out: &[u8]) -> Result<&[u8; 32]> {
    out.first_chunk().with_context(|| {
        format!(
            "expected an ABI word, got {} bytes (is it a pool?)",
            out.len()
        )
    })
}

fn address_word(out: &[u8]) -> Result<Address> {
    let word = first_word(out)?;
    Ok(Address(word[12..].try_into().expect("20 bytes")))
}

/// Whole `quote` tokens per whole `base` token, from `sqrtPriceX96 =
/// sqrt(token1 / token0) * 2^96` in raw units.
fn pool_price(
    sqrt_price_x96: &[u8; 32],
    base_is_token0: bool,
    base_decimals: u8,
    quote_decimals: u8,
) -> Result<f64> {
    let sqrt = sqrt_price_x96
        .iter()
        .fold(0.0, |acc, &b| acc * 256.0 + f64::from(b))
        / 2f64.powi(96);
    let token1_per_token0 = sqrt * sqrt;
    let raw = if base_is_token0 {
        token1_per_token0
    } else {
        1.0 / token1_per_token0
    };
    let price = raw * 10f64.powi(i32::from(base_decimals) - i32::from(quote_decimals));
    if !(price.is_finite() && price > 0.0) {
        bail!("slot0() has no usable price (is the pool initialised at that block?)");
    }
    Ok(price)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::eth::from_hex0x;

    /// `sqrtPriceX96` of the mainnet USDC/WETH 0.05% pool at block 26630182.
    const SQRT: &str = "0x000000000000000000000000000000000000671d4bce5b799605dcb36a1b3acf";
    /// USDC per WETH at `SQRT`, computed with 60-digit decimals.
    const WETH_PRICE: f64 = 1435.096520684252;

    fn asset(symbol: &str, b: u8, decimals: u8) -> Asset {
        Asset {
            symbol: symbol.into(),
            address: Address([b; 20]),
            decimals,
        }
    }

    fn assets() -> Vec<Asset> {
        vec![asset("USDC", 1, 6), asset("WETH", 2, 18)]
    }

    fn section() -> MarketSection {
        MarketSection {
            source: "uniswap-v3".into(),
            pool: "0x88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640".into(),
            base: "WETH".into(),
            quote: "USDC".into(),
            history_blocks: vec![300, 7200],
            anchor_block: None,
        }
    }

    fn close(got: f64, want: f64) {
        assert!((got / want - 1.0).abs() < 1e-12, "{got} != {want}");
    }

    #[test]
    fn price_for_both_token_orders() {
        let bytes = from_hex0x(SQRT).unwrap();
        let w = first_word(&bytes).unwrap();
        close(pool_price(w, false, 18, 6).unwrap(), WETH_PRICE);
        close(pool_price(w, true, 6, 18).unwrap(), 1.0 / WETH_PRICE);
        // sqrtPriceX96 = 2^97: token1/token0 = 4 raw.
        let mut two = [0u8; 32];
        two[31 - 12] = 2;
        close(pool_price(&two, true, 18, 18).unwrap(), 4.0);
        close(pool_price(&two, false, 18, 18).unwrap(), 0.25);
        close(pool_price(&two, true, 18, 6).unwrap(), 4e12);
        assert!(pool_price(&[0; 32], true, 18, 6).is_err());
        assert!(pool_price(&[0; 32], false, 18, 6).is_err());
        assert!(first_word(&[]).is_err());
    }

    #[test]
    fn config_refusals() {
        let url = Some("http://localhost:1");
        assert!(Market::from_config(&section(), url, &assets()).is_ok());
        assert!(Market::from_config(&section(), None, &assets()).is_err());
        let bad = |f: &dyn Fn(&mut MarketSection)| {
            let mut c = section();
            f(&mut c);
            Market::from_config(&c, url, &assets()).is_err()
        };
        assert!(bad(&|c| c.source = "coingecko".into()));
        assert!(bad(&|c| c.pool = "0x12".into()));
        assert!(bad(&|c| c.base = "ETH".into()));
        assert!(bad(&|c| c.quote = "DAI".into()));
        assert!(bad(&|c| c.quote = "WETH".into()));
        assert!(bad(&|c| c.history_blocks.push(0)));
    }

    #[tokio::test]
    async fn failed_reads_are_errors() {
        let market = Market::from_config(&section(), Some("http://127.0.0.1:1"), &assets());
        let err = market.unwrap().read(100).await.unwrap_err();
        assert!(format!("{err:#}").contains("reading token0()"), "{err:#}");
    }

    #[test]
    fn prompt_and_prices() {
        let data = MarketData {
            source: UNISWAP_V3_SOURCE,
            pool: "0x".into(),
            base: "WETH".into(),
            quote: "USDC".into(),
            anchor_block: 1000,
            price: 2020.0,
            history: vec![PastPrice {
                blocks_ago: 300,
                block: 700,
                hours_ago: 1.0,
                price: 2000.0,
                change_to_now_pct: 1.0,
            }],
        };
        assert_eq!(
            data.prompt_section(),
            "## Market: WETH/USDC (Uniswap v3 pool, block 1000)\nPrice now: 2020.00\n\
             blocks ago | hours ago | price | change to now\n300 | 1.0 | 2000.00 | +1.00%\n"
        );
        let mut pf = PortfolioState::default();
        pf.ensure_asset("WETH", 5.0);
        data.apply(&mut pf);
        assert_eq!(pf.get("WETH").unwrap().price_usd, 2020.0);
        assert_eq!(pf.get("USDC").unwrap().price_usd, 1.0);
    }
}
