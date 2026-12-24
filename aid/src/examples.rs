//! The two example agents, as published in `aid/examples/`. Their addresses are those of guard's local demo.

/// A reviewer that judges a DAO's proposals.
pub const DAO: &str = include_str!("../examples/dao.json");
/// A wallet that trades by a rule.
pub const TRADING: &str = include_str!("../examples/trading.json");
/// The same wallet with a private AID: the agent keeps its price in a private notebook. Everybody
/// knows the salt of this file, so a real agent needs one of its own.
pub const TRADING_PRIVATE: &str = include_str!("../examples/trading-private.json");
