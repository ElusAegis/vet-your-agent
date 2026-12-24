//! drand: a chain's rounds over HTTP, each verified.
//!
//! Scheme "quicknet" (`bls-unchained-g1-rfc9380`): signature on G1 (48 bytes
//! compressed), public key on G2 (96 bytes), message = sha256(u64_be(round)),
//! randomness = sha256(signature), round r is published at
//! genesis_time + (r - 1) * period. Verification is `drand-verify`'s
//! [`G2PubkeyRfc`]; [`LocalBeacon`] signs rounds with a test secret for local
//! demos (same scheme, same HTTP API).
//!
//! HTTP API (as drand's): `GET <base>/info` (the [`ChainInfo`]),
//! `GET <base>/public/latest` and `GET <base>/public/<round>` (a [`Beacon`]).
//! For the real quicknet, base = `https://api.drand.sh/<chain hash>`.

mod local;

pub use local::{LocalBeacon, LOCAL_TEST_SECRET};

use anyhow::{anyhow, bail, Context, Result};
use drand_verify::{G2PubkeyRfc, Pubkey};
use local::local_test_public_key;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// drand's scheme id for quicknet.
pub const SCHEME_ID: &str = "bls-unchained-g1-rfc9380";

/// The real drand quicknet chain (`api.drand.sh/<hash>/info`).
pub const QUICKNET_PUBLIC_KEY: &str = "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a";
pub const QUICKNET_HASH: &str = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";
pub const QUICKNET_GENESIS: u64 = 1_692_803_367;
pub const QUICKNET_PERIOD: u64 = 3;

/// A drand chain's `/info`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainInfo {
    /// Hex G2 public key (96 bytes compressed).
    pub public_key: String,
    /// Seconds between rounds.
    pub period: u64,
    /// Unix time of round 1.
    pub genesis_time: u64,
    /// Chain hash (hex): identifies the chain.
    pub hash: String,
    #[serde(rename = "schemeID")]
    pub scheme_id: String,
    /// drand's other fields (groupHash, metadata, ...) are kept as they are.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl ChainInfo {
    /// The real quicknet chain.
    pub fn quicknet() -> Self {
        Self {
            public_key: QUICKNET_PUBLIC_KEY.into(),
            period: QUICKNET_PERIOD,
            genesis_time: QUICKNET_GENESIS,
            hash: QUICKNET_HASH.into(),
            scheme_id: SCHEME_ID.into(),
            extra: Default::default(),
        }
    }

    /// Same chain (key, period, genesis, scheme); other fields may differ.
    pub fn same_chain(&self, other: &ChainInfo) -> bool {
        self.public_key.eq_ignore_ascii_case(&other.public_key)
            && self.period == other.period
            && self.genesis_time == other.genesis_time
            && self.scheme_id == other.scheme_id
    }

    pub fn verifier(&self) -> Result<ChainVerifier> {
        if self.scheme_id != SCHEME_ID {
            bail!(
                "drand scheme {} is not supported (only {SCHEME_ID}, i.e. quicknet)",
                self.scheme_id
            );
        }
        if self.period == 0 {
            bail!("drand period must be > 0");
        }
        let pk: [u8; 96] = hex::decode(self.public_key.trim_start_matches("0x"))
            .context("drand public key hex")?
            .try_into()
            .map_err(|_| anyhow!("drand public key must be 96 bytes (G2)"))?;
        let key = G2PubkeyRfc::from_fixed(pk).map_err(|e| anyhow!("drand public key: {e}"))?;
        Ok(ChainVerifier {
            key,
            period: self.period,
            genesis_time: self.genesis_time,
        })
    }

    /// Unix time at which `round` is published (round >= 1).
    pub fn round_time(&self, round: u64) -> u64 {
        round_time(self.genesis_time, self.period, round)
    }

    /// The latest round published at unix time `t` (0 before genesis).
    pub fn round_at(&self, t: u64) -> u64 {
        round_at(self.genesis_time, self.period, t)
    }

    /// Whether this chain is keyed by the public local test beacon.
    pub fn is_local_test_beacon(&self) -> bool {
        self.public_key
            .trim_start_matches("0x")
            .eq_ignore_ascii_case(local_test_public_key())
    }

    /// Refuse the public local test beacon unless `allowed` (`flag` names
    /// the opt-in in the error): anyone can sign its rounds, so they prove
    /// nothing about time. Allowed, it is logged loudly.
    pub fn check_test_beacon(&self, allowed: bool, flag: &str) -> Result<()> {
        if self.is_local_test_beacon() {
            if !allowed {
                bail!(
                    "drand chain {} is the public local test beacon (drand-local's default key, seed \
                     0x44..44): anyone can sign its rounds, so they prove nothing about time; {flag} \
                     is for tests and demos only",
                    self.hash
                );
            }
            tracing::warn!(
                "!!! {flag}: accepting drand rounds of the PUBLIC local test beacon (chain {}): \
                 tests and demos only !!!",
                self.hash
            );
        }
        Ok(())
    }
}

fn round_time(genesis: u64, period: u64, round: u64) -> u64 {
    genesis.saturating_add(round.saturating_sub(1).saturating_mul(period))
}

fn round_at(genesis: u64, period: u64, t: u64) -> u64 {
    if t < genesis {
        0
    } else {
        (t - genesis) / period + 1
    }
}

/// A parsed chain public key.
pub struct ChainVerifier {
    key: G2PubkeyRfc,
    period: u64,
    genesis_time: u64,
}

impl ChainVerifier {
    /// Check `signature` (48 bytes) for `round`.
    pub fn verify(&self, round: u64, signature: &[u8]) -> Result<()> {
        if signature.len() != 48 {
            bail!(
                "drand signature must be 48 bytes (G1), got {}",
                signature.len()
            );
        }
        match self.key.verify(round, b"", signature) {
            Ok(true) => Ok(()),
            Ok(false) => bail!("invalid drand signature for round {round}"),
            Err(e) => bail!("invalid drand signature for round {round}: {e}"),
        }
    }

    pub fn round_time(&self, round: u64) -> u64 {
        round_time(self.genesis_time, self.period, round)
    }
}

/// One beacon as drand's HTTP API serves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Beacon {
    pub round: u64,
    /// Hex sha256(signature).
    pub randomness: String,
    /// Hex G1 signature (48 bytes).
    pub signature: String,
}

/// A beacon whose signature was checked against the chain key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedBeacon {
    pub round: u64,
    pub signature: [u8; 48],
    /// Unix time at which the round was published.
    pub round_time: u64,
}

impl VerifiedBeacon {
    pub fn randomness(&self) -> [u8; 32] {
        Sha256::digest(self.signature).into()
    }
}

impl Beacon {
    /// Check the signature (and the randomness field) under `chain`.
    pub fn verify(&self, chain: &ChainVerifier) -> Result<VerifiedBeacon> {
        let sig =
            hex::decode(self.signature.trim_start_matches("0x")).context("drand signature hex")?;
        chain.verify(self.round, &sig)?;
        let signature: [u8; 48] = sig.try_into().expect("checked");
        let v = VerifiedBeacon {
            round: self.round,
            signature,
            round_time: chain.round_time(self.round),
        };
        if !self
            .randomness
            .trim_start_matches("0x")
            .eq_ignore_ascii_case(&hex::encode(v.randomness()))
        {
            bail!(
                "drand round {}: randomness is not sha256(signature)",
                self.round
            );
        }
        Ok(v)
    }
}

/// A drand HTTP endpoint with a pinned chain. Every round is verified.
pub struct DrandClient {
    base: String,
    pub info: ChainInfo,
    chain: ChainVerifier,
    client: reqwest::Client,
}

impl DrandClient {
    /// Fetch `<base>/info`; if `pinned` is given the served chain must be it.
    pub async fn connect(base: &str, pinned: Option<ChainInfo>) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .context("building the drand HTTP client")?;
        let base = base.trim_end_matches('/').to_string();
        let url = format!("{base}/info");
        let served: ChainInfo = client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?
            .error_for_status()
            .with_context(|| format!("GET {url}"))?
            .json()
            .await
            .with_context(|| format!("decoding {url}"))?;
        let info = match pinned {
            Some(p) => {
                if !p.same_chain(&served) {
                    bail!(
                        "{url} serves chain {} (key {}.., period {}, genesis {}), not the pinned {} \
                         (key {}.., period {}, genesis {})",
                        served.hash,
                        &served.public_key[..16.min(served.public_key.len())],
                        served.period,
                        served.genesis_time,
                        p.hash,
                        &p.public_key[..16.min(p.public_key.len())],
                        p.period,
                        p.genesis_time
                    );
                }
                p
            }
            None => served,
        };
        Ok(Self {
            chain: info.verifier()?,
            base,
            info,
            client,
        })
    }

    /// `GET <base>/public/<round>` (or `latest`), verified.
    pub async fn fetch(&self, round: Option<u64>) -> Result<VerifiedBeacon> {
        let url = match round {
            Some(r) => format!("{}/public/{r}", self.base),
            None => format!("{}/public/latest", self.base),
        };
        let b: Beacon = self
            .client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?
            .error_for_status()
            .with_context(|| format!("GET {url}"))?
            .json()
            .await
            .with_context(|| format!("decoding {url}"))?;
        if let Some(r) = round {
            if b.round != r {
                bail!("{url} answered round {}", b.round);
            }
        }
        b.verify(&self.chain)
            .with_context(|| format!("drand beacon from {url}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A REAL quicknet round, from drand-verify's own test vectors
    /// (api3.drand.sh/52db9ba7../public/123).
    const QUICKNET_ROUND_123_SIG: &str = "b75c69d0b72a5d906e854e808ba7e2accb1542ac355ae486d591aa9d43765482e26cd02df835d3546d23c4b13e0dfc92";

    #[test]
    fn verifies_a_real_quicknet_round() {
        let chain = ChainInfo::quicknet().verifier().unwrap();
        let sig = hex::decode(QUICKNET_ROUND_123_SIG).unwrap();
        let b = Beacon {
            round: 123,
            randomness: hex::encode(Sha256::digest(&sig)),
            signature: QUICKNET_ROUND_123_SIG.into(),
        };
        let v = b.verify(&chain).unwrap();
        println!(
            "quicknet round 123: roundTime {} randomness {}",
            v.round_time,
            hex::encode(v.randomness())
        );
        assert_eq!(v.round_time, QUICKNET_GENESIS + 122 * 3);
        // Another round, a flipped bit, a wrong randomness: refused.
        assert!(Beacon {
            round: 124,
            ..b.clone()
        }
        .verify(&chain)
        .is_err());
        let mut bad = sig.clone();
        bad[47] ^= 1;
        assert!(Beacon {
            signature: hex::encode(&bad),
            ..b.clone()
        }
        .verify(&chain)
        .is_err());
        assert!(Beacon {
            randomness: "00".repeat(32),
            ..b.clone()
        }
        .verify(&chain)
        .is_err());
        // The local test chain does not verify quicknet rounds.
        let local = LocalBeacon::new(&LOCAL_TEST_SECRET, QUICKNET_GENESIS, 3).unwrap();
        assert!(b.verify(&local.info.verifier().unwrap()).is_err());
    }

    #[test]
    fn chain_info_json_round_trip() {
        let json = r#"{"public_key":"83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a","period":3,"genesis_time":1692803367,"hash":"52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971","groupHash":"f477d5c89f21a17c863a7f937c6a6d15859414d2be09cd448d4279af331c5d3e","schemeID":"bls-unchained-g1-rfc9380","metadata":{"beaconID":"quicknet"}}"#;
        let info: ChainInfo = serde_json::from_str(json).unwrap();
        assert!(info.same_chain(&ChainInfo::quicknet()));
        assert_eq!(info.extra["metadata"]["beaconID"], "quicknet");
        let mut other = info.clone();
        other.scheme_id = "pedersen-bls-chained".into();
        assert!(other.verifier().is_err());
    }
}
