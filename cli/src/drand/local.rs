//! A stand-in for drand that anyone can sign for.

use super::{Beacon, ChainInfo, SCHEME_ID};
use anyhow::{bail, Result};
use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};
use bls12_381::{G1Affine, G1Projective, G2Affine, G2Projective, Scalar};
use sha2::{Digest, Sha256};

/// Hash-to-G1 domain separation tag of the scheme.
const DST_G1: &[u8] = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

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

/// Public key of the local test beacon ([`LOCAL_TEST_SECRET`], `drand-local`'s
/// default): anyone can sign any of its rounds.
pub(super) fn local_test_public_key() -> &'static str {
    static K: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    K.get_or_init(|| {
        LocalBeacon::new(&LOCAL_TEST_SECRET, 1, 1)
            .expect("test beacon")
            .info
            .public_key
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
