//! The key that signs transactions.

use crate::encoding::{hex0x, keccak256};
use anyhow::{anyhow, Context, Result};
use k256::ecdsa::{RecoveryId, SigningKey, VerifyingKey};

/// A secp256k1 key that signs transactions and digests (RFC 6979, low-s, `v` = 27/28).
pub struct SessionSigner {
    key: SigningKey,
    pub address: [u8; 20],
}

impl std::fmt::Debug for SessionSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SessionSigner({})", hex0x(&self.address))
    }
}

impl SessionSigner {
    pub fn new(secret: &[u8; 32]) -> Result<Self> {
        let key = SigningKey::from_slice(secret).context("invalid secp256k1 secret key")?;
        let address = vk_address(key.verifying_key());
        Ok(Self { key, address })
    }

    /// From a (`0x`-prefixed or bare) 32-byte hex secret.
    pub fn from_hex(secret: &str) -> Result<Self> {
        let mut k = [0u8; 32];
        hex::decode_to_slice(secret.trim().trim_start_matches("0x"), &mut k)
            .context("secret key must be 32 bytes of hex")?;
        Self::new(&k)
    }

    /// From the hex secret in environment variable `var`.
    pub fn from_env(var: &str) -> Result<Self> {
        let v = std::env::var(var)
            .with_context(|| format!("the signing key: set ${var} (32-byte hex secret)"))?;
        Self::from_hex(&v).with_context(|| format!("${var}"))
    }

    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 65]> {
        let (sig, rec) = self
            .key
            .sign_prehash_recoverable(digest)
            .map_err(|e| anyhow!("signing a digest: {e}"))?;
        // k256 returns low-s; normalise defensively and flip v accordingly.
        let (sig, rec) = match sig.normalize_s() {
            Some(n) => (n, RecoveryId::new(!rec.is_y_odd(), rec.is_x_reduced())),
            None => (sig, rec),
        };
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + rec.to_byte();
        Ok(out)
    }
}

fn vk_address(vk: &VerifyingKey) -> [u8; 20] {
    let p = vk.to_encoded_point(false);
    let h = keccak256(&p.as_bytes()[1..]);
    h[12..].try_into().unwrap()
}
