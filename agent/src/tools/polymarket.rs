//! Polymarket data fetcher tool.

use super::{Tool, ToolAttestationMode, ToolOutput};
use crate::portfolio::PortfolioState;
use crate::utils::serialization::{de_opt_f64, de_vec_string_flexible};
use ai_passport::{ProxyConfig, ProxyProver};
use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use std::time::Instant;

const POLYMARKET_API_DOMAIN: &str = "gamma-api.polymarket.com";
const POLYMARKET_API_PORT: u16 = 443;

/// Polymarket tool configuration.
#[derive(Debug, Clone)]
pub struct PolymarketTool {
    /// Maximum number of markets to fetch
    pub limit: usize,
    /// Use random pagination (offset 0-4)
    pub random_page: bool,
    /// HTTP client (reused)
    client: Client,
}

impl Default for PolymarketTool {
    fn default() -> Self {
        Self::new(5, false)
    }
}

impl PolymarketTool {
    pub fn new(limit: usize, random_page: bool) -> Self {
        Self {
            limit,
            random_page,
            client: Client::new(),
        }
    }

    /// Build the query path for the Polymarket API.
    fn build_query_path(&self) -> String {
        use rand::Rng;

        // Calculate offset: random page 0-4 if enabled, otherwise 0
        let offset = if self.random_page {
            let page = rand::rng().random_range(0..5);
            tracing::info!(
                "Polymarket: using random page {} (offset {})",
                page,
                page * self.limit
            );
            page * self.limit
        } else {
            0
        };

        format!(
            "/markets?limit={}&offset={}&tag_id=21&related_tags=true&order=volume&ascending=false&active=true&closed=false",
            self.limit, offset
        )
    }

    /// Fetch markets directly (no attestation).
    async fn fetch_direct(&self) -> Result<Vec<Market>> {
        let path = self.build_query_path();
        let url = format!("https://{}{}", POLYMARKET_API_DOMAIN, path);

        let resp = self
            .client
            .get(&url)
            .header("accept", "application/json")
            .send()
            .await
            .context("Failed to send Polymarket request")?
            .error_for_status()
            .context("Polymarket API error")?;

        let markets: Vec<Market> = resp
            .json()
            .await
            .context("Failed to parse Polymarket response")?;

        Ok(markets)
    }

    /// Fetch markets via proxy-TEE (with attestation).
    async fn fetch_proxy(&self, host: &str, port: u16) -> Result<Vec<Market>> {
        let prover = ProxyProver::new(ProxyConfig {
            host: host.to_string(),
            port,
        });

        let path = self.build_query_path();
        tracing::info!("Polymarket: fetching via proxy-TEE: {}", path);

        let response = prover
            .fetch(POLYMARKET_API_DOMAIN, POLYMARKET_API_PORT, &path, true)
            .await
            .context("Failed to fetch via proxy")?;

        if response.status != StatusCode::OK {
            anyhow::bail!(
                "Polymarket API error: {} - {}",
                response.status,
                response.body
            );
        }

        if let Some(attestation_path) = &response.attestation_path {
            tracing::info!(
                "Polymarket attestation saved to: {}",
                attestation_path.display()
            );
        }

        let markets: Vec<Market> =
            serde_json::from_str(&response.body).context("Failed to parse Polymarket response")?;

        Ok(markets)
    }

    /// Build compact context JSON from markets.
    fn build_context(&self, markets: &[Market]) -> Result<String> {
        let now = Utc::now();

        let compact_markets: Vec<CompactMarket> = markets
            .iter()
            .map(|m| {
                let outcomes_with_prices: Vec<(String, f64)> = m
                    .outcomes
                    .iter()
                    .zip(m.outcome_prices.iter())
                    .filter_map(|(o, p)| p.parse::<f64>().ok().map(|price| (o.clone(), price)))
                    .collect();

                CompactMarket {
                    id: m.id.clone(),
                    question: m.question.clone().unwrap_or_default(),
                    end_date: m.end_date.clone(),
                    seconds_to_end: m.end_date.as_ref().and_then(|e| {
                        e.parse::<DateTime<Utc>>()
                            .ok()
                            .map(|end| (end - now).num_seconds())
                    }),
                    liquidity: m.liquidity,
                    volume: m.volume,
                    outcomes: outcomes_with_prices,
                }
            })
            .collect();

        let context = PolymarketContext {
            source: "polymarket",
            as_of: now.to_rfc3339(),
            market_count: compact_markets.len(),
            markets: compact_markets,
        };

        serde_json::to_string(&context).context("Failed to serialize Polymarket context")
    }
}

#[async_trait]
impl Tool for PolymarketTool {
    fn name(&self) -> &str {
        "Polymarket"
    }

    async fn fetch(
        &self,
        mode: &ToolAttestationMode,
        _portfolio: &PortfolioState,
    ) -> Result<ToolOutput> {
        let start = Instant::now();

        let markets = match mode {
            ToolAttestationMode::Direct => self.fetch_direct().await?,
            ToolAttestationMode::Proxy { host, port } => self.fetch_proxy(host, *port).await?,
        };

        let data = self.build_context(&markets)?;
        let fetch_time_ms = start.elapsed().as_millis() as u64;

        Ok(ToolOutput {
            name: self.name().to_string(),
            data,
            fetch_time_ms,
        })
    }
}

/// Raw market data from Polymarket API.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Market {
    id: String,
    question: Option<String>,
    end_date: Option<String>,
    #[serde(default, deserialize_with = "de_opt_f64")]
    liquidity: Option<f64>,
    #[serde(default, deserialize_with = "de_opt_f64")]
    volume: Option<f64>,
    #[serde(default, deserialize_with = "de_vec_string_flexible")]
    outcomes: Vec<String>,
    #[serde(default, deserialize_with = "de_vec_string_flexible")]
    outcome_prices: Vec<String>,
}

/// Compact market for context.
#[derive(Debug, Serialize)]
struct CompactMarket {
    id: String,
    question: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seconds_to_end: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    liquidity: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    volume: Option<f64>,
    outcomes: Vec<(String, f64)>,
}

/// Polymarket context envelope.
#[derive(Debug, Serialize)]
struct PolymarketContext {
    source: &'static str,
    as_of: String,
    market_count: usize,
    markets: Vec<CompactMarket>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_market() {
        let markets: Vec<Market> = serde_json::from_str(
            r#"[{"id": "7", "question": "Q?", "slug": "q", "endDate": "2027-01-01T00:00:00Z",
                 "liquidity": "10.5", "volume": 3, "outcomes": "[\"Yes\",\"No\"]",
                 "outcomePrices": "[\"0.6\",\"0.4\"]"}, {"id": "8"}]"#,
        )
        .unwrap();
        let context = PolymarketTool::default().build_context(&markets).unwrap();
        let context: serde_json::Value = serde_json::from_str(&context).unwrap();
        let first = &context["markets"][0];
        assert_eq!(first["end_date"], "2027-01-01T00:00:00Z");
        assert_eq!(first["liquidity"], 10.5);
        assert_eq!(
            first["outcomes"],
            serde_json::json!([["Yes", 0.6], ["No", 0.4]])
        );
        assert_eq!(context["market_count"], 2);
    }

    #[tokio::test]
    #[ignore = "requires network access to gamma-api.polymarket.com"]
    async fn test_polymarket_fetch_direct() {
        let tool = PolymarketTool::new(3, false);
        let portfolio = PortfolioState::default();

        let result = tool.fetch(&ToolAttestationMode::Direct, &portfolio).await;

        let output = result.expect("Polymarket fetch failed");
        assert_eq!(output.name, "Polymarket");
        assert!(!output.data.is_empty());
        println!("Fetch time: {}ms", output.fetch_time_ms);
        println!("Data: {}", output.data);
    }
}
