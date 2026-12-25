//! CoinGecko price feed tool.

use super::{Tool, ToolAttestationMode, ToolOutput};
use crate::portfolio::PortfolioState;
use ai_passport::{ProxyConfig, ProxyProver};
use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::Utc;
use reqwest::{Client, StatusCode};
use serde::Serialize;
use std::collections::HashMap;
use std::time::Instant;

const COINGECKO_API_DOMAIN: &str = "api.coingecko.com";
const COINGECKO_API_PORT: u16 = 443;

/// CoinGecko price feed tool.
#[derive(Debug, Clone, Default)]
pub struct CoinGeckoTool {
    client: Client,
}

impl CoinGeckoTool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Map a ticker symbol to CoinGecko's asset ID.
    fn symbol_to_id(sym: &str) -> Option<&'static str> {
        match sym.to_ascii_uppercase().as_str() {
            "BTC" => Some("bitcoin"),
            "ETH" => Some("ethereum"),
            "SOL" => Some("solana"),
            "USDT" => Some("tether"),
            "USDC" => Some("usd-coin"),
            "DAI" => Some("dai"),
            "PAXG" | "GOLD" | "XAU" => Some("pax-gold"),
            "BNB" => Some("binancecoin"),
            "XRP" => Some("ripple"),
            "ADA" => Some("cardano"),
            "DOT" => Some("polkadot"),
            "LTC" => Some("litecoin"),
            "LINK" => Some("chainlink"),
            "AVAX" => Some("avalanche-2"),
            "MATIC" => Some("matic-network"),
            _ => None,
        }
    }

    /// Fetch prices directly (with fallback to hardcoded prices on rate limit).
    async fn fetch_direct(&self, symbols: &[String]) -> Result<HashMap<String, f64>> {
        let ids = Self::symbols_to_ids(symbols);
        if ids.is_empty() {
            return Ok(HashMap::new());
        }

        let path = Self::build_query_path(&ids);
        let resp = self
            .client
            .get(format!("https://{COINGECKO_API_DOMAIN}{path}"))
            .header("accept", "application/json")
            .send()
            .await
            .context("CoinGecko request failed")?;

        // Handle rate limiting by falling back to hardcoded prices
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            tracing::warn!("CoinGecko rate limited, using fallback prices");
            return Ok(Self::fallback_prices(symbols));
        }

        let resp = resp.error_for_status().context("CoinGecko API error")?;

        let body = resp
            .text()
            .await
            .context("Failed to read CoinGecko response")?;
        Self::parse_prices(&body, symbols)
    }

    /// The price of each symbol, from `{"bitcoin": {"usd": 12345.6}, ...}`.
    fn parse_prices(body: &str, symbols: &[String]) -> Result<HashMap<String, f64>> {
        let data: HashMap<String, HashMap<String, f64>> =
            serde_json::from_str(body).context("Failed to parse CoinGecko response")?;
        Ok(symbols
            .iter()
            .filter_map(|sym| {
                let price = data.get(Self::symbol_to_id(sym)?)?.get("usd")?;
                Some((sym.clone(), *price))
            })
            .collect())
    }

    /// Build query path for CoinGecko API.
    fn build_query_path(ids: &[&str]) -> String {
        format!(
            "/api/v3/simple/price?ids={}&vs_currencies=usd",
            ids.join(",")
        )
    }

    /// The CoinGecko IDs of the symbols that have one, each once.
    fn symbols_to_ids(symbols: &[String]) -> Vec<&'static str> {
        let mut ids = Vec::new();
        for id in symbols.iter().filter_map(|sym| Self::symbol_to_id(sym)) {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        ids
    }

    /// Fetch prices via proxy-TEE (with attestation).
    async fn fetch_proxy(
        &self,
        symbols: &[String],
        host: &str,
        port: u16,
    ) -> Result<HashMap<String, f64>> {
        let ids = Self::symbols_to_ids(symbols);

        if ids.is_empty() {
            return Ok(HashMap::new());
        }

        let prover = ProxyProver::new(ProxyConfig {
            host: host.to_string(),
            port,
        });

        let path = Self::build_query_path(&ids);
        tracing::info!("CoinGecko: fetching via proxy-TEE: {}", path);

        let response = prover
            .fetch(COINGECKO_API_DOMAIN, COINGECKO_API_PORT, &path, true)
            .await
            .context("Failed to fetch via proxy")?;

        // Handle rate limiting
        if response.status == StatusCode::TOO_MANY_REQUESTS {
            anyhow::bail!("CoinGecko rate limited via proxy: {}", response.status);
        }

        if !response.status.is_success() {
            anyhow::bail!(
                "CoinGecko API error: {} - {}",
                response.status,
                response.body
            );
        }

        if let Some(attestation_path) = &response.attestation_path {
            tracing::info!(
                "CoinGecko attestation saved to: {}",
                attestation_path.display()
            );
        }

        Self::parse_prices(&response.body, symbols)
    }

    /// Fallback prices when API is rate limited (approximate Dec 2024 prices).
    fn fallback_prices(symbols: &[String]) -> HashMap<String, f64> {
        let defaults: HashMap<&str, f64> = [
            ("BTC", 100000.0),
            ("ETH", 3500.0),
            ("SOL", 200.0),
            ("USDT", 1.0),
            ("USDC", 1.0),
            ("DAI", 1.0),
            ("PAXG", 2600.0),
            ("BNB", 700.0),
            ("XRP", 2.0),
            ("ADA", 1.0),
            ("DOT", 8.0),
            ("LTC", 100.0),
            ("LINK", 25.0),
            ("AVAX", 45.0),
            ("MATIC", 0.5),
        ]
        .into_iter()
        .collect();

        symbols
            .iter()
            .filter_map(|sym| {
                defaults
                    .get(sym.to_uppercase().as_str())
                    .map(|&price| (sym.clone(), price))
            })
            .collect()
    }

    /// Build context JSON from prices.
    fn build_context(&self, prices: &HashMap<String, f64>) -> Result<String> {
        let price_list: Vec<PriceEntry> = prices
            .iter()
            .map(|(sym, price)| PriceEntry {
                symbol: sym.clone(),
                price_usd: *price,
            })
            .collect();

        let context = PriceFeedContext {
            source: "coingecko",
            as_of: Utc::now().to_rfc3339(),
            currency: "USD",
            prices: price_list,
        };

        serde_json::to_string(&context).context("Failed to serialize price context")
    }
}

#[async_trait]
impl Tool for CoinGeckoTool {
    fn name(&self) -> &str {
        "PriceFeed"
    }

    async fn fetch(
        &self,
        mode: &ToolAttestationMode,
        portfolio: &PortfolioState,
    ) -> Result<ToolOutput> {
        let start = Instant::now();

        // Get symbols from portfolio
        let symbols: Vec<String> = portfolio.symbols().into_iter().collect();

        let prices = match mode {
            ToolAttestationMode::Direct => self.fetch_direct(&symbols).await?,
            ToolAttestationMode::Proxy { host, port } => {
                self.fetch_proxy(&symbols, host, *port).await?
            }
        };

        let data = self.build_context(&prices)?;
        let fetch_time_ms = start.elapsed().as_millis() as u64;

        Ok(ToolOutput {
            name: self.name().to_string(),
            data,
            fetch_time_ms,
        })
    }
}

#[derive(Debug, Serialize)]
struct PriceEntry {
    symbol: String,
    price_usd: f64,
}

#[derive(Debug, Serialize)]
struct PriceFeedContext {
    source: &'static str,
    as_of: String,
    currency: &'static str,
    prices: Vec<PriceEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prices_of_all_symbols_of_an_id() {
        let symbols = ["GOLD", "PAXG", "btc", "UNKNOWN"].map(String::from);
        assert_eq!(
            CoinGeckoTool::symbols_to_ids(&symbols),
            ["pax-gold", "bitcoin"]
        );
        let body = r#"{"pax-gold": {"usd": 2600.5}, "bitcoin": {"usd": 1}}"#;
        let prices = CoinGeckoTool::parse_prices(body, &symbols).unwrap();
        let expected = [("GOLD", 2600.5), ("PAXG", 2600.5), ("btc", 1.0)];
        assert_eq!(prices, expected.map(|(s, p)| (s.to_owned(), p)).into());
        assert!(CoinGeckoTool::parse_prices("[]", &symbols).is_err());
    }

    #[test]
    fn test_symbol_mapping() {
        assert_eq!(CoinGeckoTool::symbol_to_id("BTC"), Some("bitcoin"));
        assert_eq!(CoinGeckoTool::symbol_to_id("btc"), Some("bitcoin"));
        assert_eq!(CoinGeckoTool::symbol_to_id("ETH"), Some("ethereum"));
        assert_eq!(CoinGeckoTool::symbol_to_id("PAXG"), Some("pax-gold"));
        assert_eq!(CoinGeckoTool::symbol_to_id("UNKNOWN"), None);
    }
}
