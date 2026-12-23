//! Where the random value `R` of a commitment comes from (guard
//! `docs/SESSIONS.md` section 2).

use super::session::{now, sleep_until, POLL};
use crate::tlsn::session_label::drand::{ChainInfo, DrandClient, VerifiedBeacon, QUICKNET_HASH};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

/// How late a drand round may be.
const DRAND_PATIENCE: Duration = Duration::from_secs(30);
/// A round further after the slot is one of another chain than the contract's.
const MAX_ROUND_DELAY: u64 = 60;

/// `Random` of the contracts, and `commitment.random` of an AID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Random {
    /// The beacon block root of the first block after the commitment.
    Beacon = 1,
    /// The hash of that block.
    Blockhash = 2,
    /// The first round of the contract's drand chain that is due after the
    /// commitment's block is public.
    Drand = 3,
}

impl Random {
    /// Then the connection waits for about 19 s, with a hold request.
    pub fn from_next_block(self) -> bool {
        self != Self::Drand
    }
}

/// How the host reads the value.
pub enum Source {
    /// Without a beacon node, the session log tells it, one block later.
    Beacon(Option<BeaconNode>),
    Blockhash,
    Drand(Box<DrandClient>),
}

impl Source {
    pub fn random(&self) -> Random {
        match self {
            Self::Beacon(_) => Random::Beacon,
            Self::Blockhash => Random::Blockhash,
            Self::Drand(_) => Random::Drand,
        }
    }
}

/// The standard HTTP API of a beacon node.
pub struct BeaconNode {
    url: String,
    client: reqwest::Client,
}

impl BeaconNode {
    pub fn new(url: &str) -> Result<Self> {
        let client = reqwest::Client::builder().timeout(Duration::from_secs(5));
        Ok(Self {
            url: url.trim_end_matches('/').to_string(),
            client: client.build()?,
        })
    }

    /// The root of the block of `slot`, once the node has it on its chain.
    pub(super) async fn root(&self, slot: u64) -> Result<Option<[u8; 32]>> {
        let url = format!("{}/eth/v1/beacon/headers/{slot}", self.url);
        let answer = self.client.get(url).send().await?;
        if answer.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let header: Value = answer.error_for_status()?.json().await?;
        let data = &header["data"];
        if data["canonical"] != true {
            return Ok(None);
        }
        let root = data["root"].as_str().context("a header without a root")?;
        let root = hex::decode(root.trim_start_matches("0x"))?;
        Ok(Some(root.as_slice().try_into().context("the root")?))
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
