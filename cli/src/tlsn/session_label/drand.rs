//! drand beacons for session label v1.2 (spec H): the public freshness anchor
//! the notary mixes into each admitted session's TLS client random.
//!
//! Scheme "quicknet" (`bls-unchained-g1-rfc9380`): signature on G1 (48 bytes
//! compressed), public key on G2 (96 bytes), message = sha256(u64_be(round)),
//! DST `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_`, randomness =
//! sha256(signature), round r is published at genesis_time + (r - 1) * period.
//! Verification is `drand-verify`'s [`G2PubkeyRfc`]; [`LocalBeacon`] signs
//! rounds with a test secret for local demos (same scheme, same HTTP API).
//!
//! HTTP API (as drand's): `GET <base>/info` (the [`ChainInfo`]),
//! `GET <base>/public/latest` and `GET <base>/public/<round>` (a [`Beacon`]).
//! For the real quicknet, base = `https://api.drand.sh/<chain hash>`.

use super::{hex0x, unix_now};
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};
use bls12_381::{G1Affine, G1Projective, G2Affine, G2Projective, Scalar};
use drand_verify::{G2PubkeyRfc, Pubkey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::Duration;

/// drand's scheme id for quicknet.
pub const SCHEME_ID: &str = "bls-unchained-g1-rfc9380";
/// Hash-to-G1 domain separation tag of the scheme.
pub const DST_G1: &[u8] = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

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

    /// Read an `/info` JSON file (`--drand-chain`).
    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let info: Self = serde_json::from_str(
            &std::fs::read_to_string(path)
                .with_context(|| format!("reading drand chain info {}", path.display()))?,
        )
        .with_context(|| format!("decoding drand chain info {}", path.display()))?;
        info.verifier()?;
        Ok(info)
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
}

pub fn round_time(genesis: u64, period: u64, round: u64) -> u64 {
    genesis + round.saturating_sub(1) * period
}

pub fn round_at(genesis: u64, period: u64, t: u64) -> u64 {
    if t < genesis {
        0
    } else {
        (t - genesis) / period + 1
    }
}

/// A parsed chain public key.
pub struct ChainVerifier {
    key: G2PubkeyRfc,
    pub period: u64,
    pub genesis_time: u64,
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

/// Where the notary gets its beacon (a drand HTTP endpoint; a mock in tests).
#[async_trait]
pub trait BeaconSource: Send + Sync {
    /// The latest round, verified, and no older than the source allows.
    async fn latest(&self) -> Result<VerifiedBeacon>;

    /// The largest round age (startedAt - roundTime) admissions accept: also
    /// re-checked under the log's lock when `startedAt` is taken. `None`: no
    /// bound (tests).
    fn max_age(&self) -> Option<Duration> {
        None
    }
}

/// How old (by its round time), in drand periods, the latest beacon may be
/// before the notary refuses to admit on it (drand is late or unreachable):
/// 2 periods (quicknet: 6 s). Kept small because the attesters bound
/// `finishedAt - roundTime` by `--max-session-age` (default 60 s): every
/// second of round age is a second less for the session itself, and a
/// session admitted on an old round burns the slot and then is refused.
/// The budget is `round age + session time <= max-session-age`
/// ([`super::SessionBudget`]).
pub const DEFAULT_MAX_BEACON_AGE_PERIODS: u64 = 2;

/// [`DEFAULT_MAX_BEACON_AGE_PERIODS`] periods of `info`'s chain.
pub fn default_max_beacon_age(info: &ChainInfo) -> Duration {
    Duration::from_secs(DEFAULT_MAX_BEACON_AGE_PERIODS.saturating_mul(info.period))
}

/// Public key of the local test beacon ([`LOCAL_TEST_SECRET`], `drand-local`'s
/// default): anyone can sign any of its rounds.
pub fn local_test_public_key() -> &'static str {
    static K: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    K.get_or_init(|| {
        LocalBeacon::new(&LOCAL_TEST_SECRET, 1, 1)
            .expect("test beacon")
            .info
            .public_key
    })
}

impl ChainInfo {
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

/// A drand HTTP endpoint with a pinned chain. Every round is verified; the
/// latest verified round is cached until the clock says a newer one is due,
/// so an admission costs an HTTP round trip at most once per period.
pub struct DrandClient {
    base: String,
    pub info: ChainInfo,
    chain: ChainVerifier,
    client: reqwest::Client,
    max_age: Duration,
    cache: Mutex<Option<VerifiedBeacon>>,
    clock: fn() -> u64,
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
        Self::new(&base, info, client)
    }

    /// Over a known chain, without fetching `/info`.
    pub fn new(base: &str, info: ChainInfo, client: reqwest::Client) -> Result<Self> {
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            chain: info.verifier()?,
            max_age: default_max_beacon_age(&info),
            info,
            client,
            cache: Mutex::new(None),
            clock: unix_now,
        })
    }

    pub fn with_max_age(mut self, max_age: Duration) -> Self {
        self.max_age = max_age;
        self
    }

    pub fn max_age(&self) -> Duration {
        self.max_age
    }

    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    pub fn base(&self) -> &str {
        &self.base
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

#[async_trait]
impl BeaconSource for DrandClient {
    async fn latest(&self) -> Result<VerifiedBeacon> {
        let now = (self.clock)();
        let due = self.info.round_at(now);
        if let Some(b) = *self.cache.lock().unwrap() {
            if b.round >= due {
                return Ok(b);
            }
        }
        let b = self.fetch(None).await?;
        if b.round_time > now + 1 {
            bail!(
                "drand round {} is from the future (round time {}, now {now}): check the clock",
                b.round,
                b.round_time
            );
        }
        if now.saturating_sub(b.round_time) > self.max_age.as_secs() {
            bail!(
                "latest drand round {} is {} s old (max {} s): beacon stalled",
                b.round,
                now - b.round_time,
                self.max_age.as_secs()
            );
        }
        let mut c = self.cache.lock().unwrap();
        if c.is_none_or(|old| old.round < b.round) {
            *c = Some(b);
        }
        Ok(b)
    }

    fn max_age(&self) -> Option<Duration> {
        Some(self.max_age)
    }
}

/// A local beacon with drand's quicknet scheme and a TEST secret key: what
/// local demos and tests run instead of the real quicknet (unreachable here).
/// Anyone who knows the secret can forge its rounds.
pub struct LocalBeacon {
    secret: Scalar,
    pub info: ChainInfo,
}

/// The test secret of the default local beacon (`drand-local`).
pub const LOCAL_TEST_SECRET: [u8; 32] = [0x44; 32];

impl LocalBeacon {
    /// `secret` seeds the BLS secret key: sk = from_bytes_wide(sha256(seed || 0) || sha256(seed || 1)).
    pub fn new(secret: &[u8; 32], genesis_time: u64, period: u64) -> Result<Self> {
        if period == 0 {
            bail!("period must be > 0");
        }
        let mut wide = [0u8; 64];
        for (i, half) in wide.chunks_mut(32).enumerate() {
            let mut h = Sha256::new();
            h.update(b"GUARD-drand-local-v1");
            h.update(secret);
            h.update([i as u8]);
            half.copy_from_slice(&h.finalize());
        }
        let sk = Scalar::from_bytes_wide(&wide);
        let pk = G2Affine::from(G2Projective::generator() * sk).to_compressed();
        // drand's chain hash covers the group; ours: sha256 of what a verifier pins.
        let mut h = Sha256::new();
        h.update(b"GUARD-drand-local-chain-v1");
        h.update(pk);
        h.update(period.to_be_bytes());
        h.update(genesis_time.to_be_bytes());
        h.update(SCHEME_ID.as_bytes());
        let mut extra = serde_json::Map::new();
        extra.insert(
            "metadata".into(),
            serde_json::json!({"beaconID": "guard-local-test"}),
        );
        Ok(Self {
            secret: sk,
            info: ChainInfo {
                public_key: hex::encode(pk),
                period,
                genesis_time,
                hash: hex::encode(h.finalize()),
                scheme_id: SCHEME_ID.into(),
                extra,
            },
        })
    }

    /// The signed beacon of `round` (>= 1).
    pub fn beacon(&self, round: u64) -> Beacon {
        let msg = Sha256::digest(round.to_be_bytes());
        let h = <G1Projective as HashToCurve<ExpandMsgXmd<sha2_09::Sha256>>>::hash_to_curve(
            msg, DST_G1,
        );
        let sig = G1Affine::from(h * self.secret).to_compressed();
        Beacon {
            round,
            randomness: hex::encode(Sha256::digest(sig)),
            signature: hex::encode(sig),
        }
    }

    /// The latest round at unix time `t` (None before genesis).
    pub fn latest_at(&self, t: u64) -> Option<Beacon> {
        match self.info.round_at(t) {
            0 => None,
            r => Some(self.beacon(r)),
        }
    }
}

/// `0x` hex of a 48-byte signature (log, feed, manifest).
pub fn sig_hex(sig: &[u8; 48]) -> String {
    hex0x(sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A REAL quicknet round, from drand-verify's own test vectors
    /// (api3.drand.sh/52db9ba7../public/123).
    pub const QUICKNET_ROUND_123_SIG: &str =
        crate::tlsn::session_label::tests::QUICKNET_ROUND_123_SIG;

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
    fn local_beacon_signs_verifiable_rounds() {
        let local = LocalBeacon::new(&LOCAL_TEST_SECRET, 1_766_000_000, 3).unwrap();
        let chain = local.info.verifier().unwrap();
        for r in [1, 2, 1000] {
            let v = local.beacon(r).verify(&chain).unwrap();
            assert_eq!(v.round_time, 1_766_000_000 + (r - 1) * 3);
        }
        let b7 = local.beacon(7);
        assert!(Beacon {
            round: 8,
            ..b7.clone()
        }
        .verify(&chain)
        .is_err());
        println!(
            "local chain info = {}",
            serde_json::to_string(&local.info).unwrap()
        );
        println!("local round 7    = {}", serde_json::to_string(&b7).unwrap());
        // Deterministic: same secret, same chain and rounds.
        let again = LocalBeacon::new(&LOCAL_TEST_SECRET, 1_766_000_000, 3).unwrap();
        assert_eq!(again.info, local.info);
        assert_eq!(again.beacon(7), b7);
        assert_eq!(local.info.round_at(1_766_000_000), 1);
        assert_eq!(local.info.round_at(1_766_000_005), 2);
        assert_eq!(local.info.round_at(1_765_999_999), 0);
        assert!(local.latest_at(1_765_999_999).is_none());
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
