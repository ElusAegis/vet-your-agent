//! Mutable portfolio state management.

pub mod source;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;

/// A position in the portfolio.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Position {
    pub symbol: String,
    pub amount: f64,
    pub price_usd: f64,
}

impl Position {
    /// Calculate the USD value of this position.
    pub fn value_usd(&self) -> f64 {
        self.amount * self.price_usd
    }
}

/// Manages the current portfolio state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortfolioState {
    positions: Vec<Position>,
    /// Exact on-chain balances in raw token units, by symbol.
    #[serde(skip)]
    raw_balances: HashMap<String, u128>,
}

impl PortfolioState {
    /// Create a portfolio from a list of positions.
    pub fn from_positions(positions: Vec<Position>) -> Self {
        Self {
            positions,
            ..Self::default()
        }
    }

    /// Record the exact balance of `symbol`, which `amount` only approximates.
    pub fn set_raw_balance(&mut self, symbol: &str, raw: u128) {
        self.raw_balances.insert(symbol.to_string(), raw);
    }

    /// The exact balance of `symbol`; `None` for a simulated position.
    pub fn raw_balance(&self, symbol: &str) -> Option<u128> {
        self.raw_balances.get(symbol).copied()
    }

    /// Add a position to the portfolio.
    #[cfg(test)]
    pub fn add_position(&mut self, position: Position) {
        // Check if we already have this symbol
        if let Some(existing) = self
            .positions
            .iter_mut()
            .find(|p| p.symbol == position.symbol)
        {
            existing.amount += position.amount;
            existing.price_usd = position.price_usd; // Update price
        } else {
            self.positions.push(position);
        }
    }

    /// Make sure `symbol` has a position (zero if new) and set its price.
    pub fn ensure_asset(&mut self, symbol: &str, price_usd: f64) {
        match self.get_mut(symbol) {
            Some(p) => p.price_usd = price_usd,
            None => self.positions.push(Position {
                symbol: symbol.to_string(),
                amount: 0.0,
                price_usd,
            }),
        }
    }

    /// Update the price of `symbol` if held.
    pub fn set_price(&mut self, symbol: &str, price_usd: f64) {
        if let Some(p) = self.get_mut(symbol) {
            p.price_usd = price_usd;
        }
    }

    /// Get all positions.
    pub fn positions(&self) -> &[Position] {
        &self.positions
    }

    /// Get a position by symbol.
    pub fn get(&self, symbol: &str) -> Option<&Position> {
        self.positions.iter().find(|p| p.symbol == symbol)
    }

    /// Get a mutable position by symbol.
    pub fn get_mut(&mut self, symbol: &str) -> Option<&mut Position> {
        self.positions.iter_mut().find(|p| p.symbol == symbol)
    }

    /// Get all symbols in the portfolio.
    pub fn symbols(&self) -> HashSet<String> {
        self.positions.iter().map(|p| p.symbol.clone()).collect()
    }

    /// Calculate total portfolio value in USD.
    pub fn total_value_usd(&self) -> f64 {
        self.positions.iter().map(|p| p.value_usd()).sum()
    }

    /// Execute a swap: sell `amount_usd` of `from` asset and buy `to` asset.
    pub fn execute_swap(&mut self, from: &str, to: &str, amount_usd: f64) -> Result<()> {
        // Get the 'from' position
        let from_pos = self
            .get(from)
            .with_context(|| format!("Asset '{}' not in portfolio", from))?;

        let from_value = from_pos.value_usd();
        if amount_usd > from_value {
            anyhow::bail!(
                "Insufficient balance: trying to swap ${} but only have ${:.2} in {}",
                amount_usd,
                from_value,
                from
            );
        }

        let from_price = from_pos.price_usd;
        let from_amount_to_sell = amount_usd / from_price;

        let to_price = self
            .get(to)
            .map(|p| p.price_usd)
            .filter(|price| *price > 0.0)
            .with_context(|| format!("Asset '{to}' has no known price"))?;

        // Reduce 'from' position
        if let Some(pos) = self.get_mut(from) {
            pos.amount -= from_amount_to_sell;
            // Remove if amount is negligible
            if pos.amount < 0.0001 {
                pos.amount = 0.0;
            }
        }

        // Increase 'to' position
        let to_amount_to_buy = amount_usd / to_price;
        if let Some(pos) = self.get_mut(to) {
            pos.amount += to_amount_to_buy;
        }

        // Remove positions with zero amount
        self.positions.retain(|p| p.amount > 0.0001);

        Ok(())
    }

    /// Create a sample portfolio for testing.
    pub fn sample() -> Self {
        Self::from_positions(vec![
            Position {
                symbol: "BTC".to_string(),
                amount: 0.5,
                price_usd: 100000.0,
            },
            Position {
                symbol: "ETH".to_string(),
                amount: 5.0,
                price_usd: 3500.0,
            },
            Position {
                symbol: "SOL".to_string(),
                amount: 50.0,
                price_usd: 200.0,
            },
            Position {
                symbol: "USDT".to_string(),
                amount: 10000.0,
                price_usd: 1.0,
            },
            Position {
                symbol: "PAXG".to_string(),
                amount: 2.0,
                price_usd: 2600.0,
            },
        ])
    }

    /// Format portfolio state as a detailed string for logging.
    pub fn format_detailed(&self) -> String {
        let mut lines: Vec<String> = [
            "┌─────────────────────────────────────────────────────┐",
            "│                  PORTFOLIO STATE                    │",
            "├──────────┬───────────────┬──────────────┬───────────┤",
            "│  Symbol  │     Amount    │    Price     │   Value   │",
            "├──────────┼───────────────┼──────────────┼───────────┤",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        // Sort positions by value (descending)
        let mut sorted_positions: Vec<_> = self.positions.iter().collect();
        sorted_positions.sort_by(|a, b| b.value_usd().total_cmp(&a.value_usd()));

        for pos in sorted_positions {
            let value = pos.value_usd();
            lines.push(format!(
                "│ {:>8} │ {:>13.6} │ ${:>10.2} │ ${:>8.2} │",
                pos.symbol, pos.amount, pos.price_usd, value
            ));
        }

        lines.push("├──────────┴───────────────┴──────────────┼───────────┤".to_string());
        lines.push(format!(
            "│                              TOTAL      │ ${:>8.2} │",
            self.total_value_usd()
        ));
        lines.push("└──────────────────────────────────────────┴───────────┘".to_string());

        lines.join("\n")
    }
}

impl fmt::Display for PortfolioState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.format_detailed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_portfolio_value() {
        let portfolio = PortfolioState::from_positions(vec![
            Position {
                symbol: "BTC".to_string(),
                amount: 1.0,
                price_usd: 50000.0,
            },
            Position {
                symbol: "ETH".to_string(),
                amount: 10.0,
                price_usd: 3000.0,
            },
        ]);

        assert_eq!(portfolio.total_value_usd(), 80000.0);
    }

    #[test]
    fn test_swap_execution() {
        let mut portfolio = PortfolioState::from_positions(vec![
            Position {
                symbol: "USDT".to_string(),
                amount: 10000.0,
                price_usd: 1.0,
            },
            Position {
                symbol: "BTC".to_string(),
                amount: 0.1,
                price_usd: 50000.0,
            },
        ]);

        // Swap $1000 USDT -> BTC
        portfolio.execute_swap("USDT", "BTC", 1000.0).unwrap();

        assert_eq!(portfolio.get("USDT").unwrap().amount, 9000.0);
        assert!((portfolio.get("BTC").unwrap().amount - 0.12).abs() < 0.001);
    }

    #[test]
    fn test_swap_insufficient_balance() {
        let mut portfolio = PortfolioState::from_positions(vec![Position {
            symbol: "USDT".to_string(),
            amount: 100.0,
            price_usd: 1.0,
        }]);

        let result = portfolio.execute_swap("USDT", "BTC", 1000.0);
        assert!(result.is_err());
    }

    #[test]
    fn an_asset_without_a_price_is_not_bought() {
        let position = |symbol: &str, amount, price_usd| Position {
            symbol: symbol.to_string(),
            amount,
            price_usd,
        };
        let mut portfolio = PortfolioState::from_positions(vec![
            position("USDT", 100.0, 1.0),
            position("X", 0.0, 0.0),
        ]);
        assert!(portfolio.execute_swap("USDT", "X", 50.0).is_err());
        assert_eq!(portfolio.get("USDT").unwrap().amount, 100.0);
        assert_eq!(portfolio.get("X").unwrap().amount, 0.0);

        // Nor is one that was sold out, and with it its price.
        let mut portfolio = PortfolioState::from_positions(vec![
            position("BTC", 1.0, 1000.0),
            position("USDT", 1.0, 1.0),
        ]);
        portfolio.execute_swap("BTC", "USDT", 1000.0).unwrap();
        assert!(portfolio.execute_swap("USDT", "BTC", 1000.0).is_err());
        assert_eq!(portfolio.get("USDT").unwrap().amount, 1001.0);
        assert!(portfolio.get("BTC").is_none());
    }

    #[test]
    fn test_swap_into_empty_position() {
        let mut portfolio = PortfolioState::from_positions(vec![Position {
            symbol: "USDT".to_string(),
            amount: 10000.0,
            price_usd: 1.0,
        }]);
        portfolio.ensure_asset("BTC", 50000.0);

        portfolio.execute_swap("USDT", "BTC", 1000.0).unwrap();

        assert_eq!(portfolio.get("BTC").unwrap().amount, 0.02);
    }
}
