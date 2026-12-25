//! Where the random value `R` of a commitment comes from (guard
//! `docs/SESSIONS.md` section 2).

use super::session::{now, sleep_until, POLL};
use crate::drand::{ChainInfo, DrandClient, VerifiedBeacon, QUICKNET_HASH};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// How late a drand round may be.
const DRAND_PATIENCE: Duration = Duration::from_secs(30);
/// A round further after the slot is one of another chain than the contract's.
const MAX_ROUND_DELAY: u64 = 60;

/// `Random` of the contracts, and `commit.with` of an AID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Random {
    /// The beacon block root that the third block after the commitment's names
    /// as its parent: that of the second one, or of a later one without a
    /// payload.
    Beacon = 1,
    /// The hash of the second block after the commitment's.
    Blockhash = 2,
    /// The first round of the contract's drand chain that is due after the
    /// validators have voted on the next block.
    Drand = 3,
}

impl Random {
    /// How many blocks after the commitment's the contract, or for
    /// `Blockhash` any node, can tell the value.
    pub fn blocks(self) -> Option<u64> {
        match self {
            Self::Beacon => Some(3),
            Self::Blockhash => Some(2),
            Self::Drand => None,
        }
    }
}

/// How the host reads the value.
pub enum Source {
    /// The session log tells it, once a third block follows the commitment. A
    /// beacon node would know a root 12 s earlier, but not surely this one:
    /// a beacon block without a payload may still come between the two.
    Beacon,
    Blockhash,
    Drand(Box<DrandClient>),
}

impl Source {
    pub fn random(&self) -> Random {
        match self {
            Self::Beacon => Random::Beacon,
            Self::Blockhash => Random::Blockhash,
            Self::Drand(_) => Random::Drand,
        }
    }
}

/// The drand chain `hash` served at `<url>/<hash>`.
pub async fn connect_drand(url: &str, hash: &str, allow_test_beacon: bool) -> Result<Source> {
    let hash = hash.trim_start_matches("0x").to_ascii_lowercase();
    let pinned = (hash == QUICKNET_HASH).then(ChainInfo::quicknet);
    let base = format!("{}/{hash}", url.trim_end_matches('/'));
    let drand = DrandClient::connect(&base, pinned).await?;
    ensure!(
        drand.info.hash.eq_ignore_ascii_case(&hash),
        "{base} serves drand chain {}",
        drand.info.hash
    );
    drand
        .info
        .check_test_beacon(allow_test_beacon, "--allow-test-beacon")?;
    Ok(Source::Drand(Box::new(drand)))
}

/// Waits for `round`, which the session log named for a commitment at
/// `slot_time`.
pub(super) async fn drand_round(
    drand: &DrandClient,
    round: u64,
    slot_time: u64,
) -> Result<VerifiedBeacon> {
    let due = drand.info.round_time(round);
    ensure!(
        (slot_time..=slot_time + MAX_ROUND_DELAY).contains(&due),
        "drand round {round} is due at {due}, but the slot was {slot_time}: the session log uses another drand \
         chain than drand_chain_hash"
    );
    sleep_until(Duration::from_secs(due)).await;
    loop {
        match drand.fetch(Some(round)).await {
            Ok(beacon) => return Ok(beacon),
            Err(e) if now() > Duration::from_secs(due) + DRAND_PATIENCE => {
                return Err(e.context(format!("drand round {round}")))
            }
            Err(_) => tokio::time::sleep(POLL).await,
        }
    }
}
