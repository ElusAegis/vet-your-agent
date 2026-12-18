//! Minimal Ethereum helpers: keccak256, hex, addresses, uint256 words, ABI.

use anyhow::{bail, Context, Result};
use tiny_keccak::{Hasher, Keccak};

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

pub fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn strip0x(s: &str) -> Result<&str> {
    s.trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .with_context(|| format!("expected 0x-prefixed hex, got '{s}'"))
}

/// Decode `0x`-prefixed hex.
pub fn from_hex0x(s: &str) -> Result<Vec<u8>> {
    hex::decode(strip0x(s)?).with_context(|| format!("invalid hex '{s}'"))
}

/// A 20-byte address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Address(pub [u8; 20]);

impl Address {
    pub fn parse(s: &str) -> Result<Self> {
        let b = from_hex0x(s)?;
        if b.len() != 20 {
            bail!("address must be 20 bytes, got {} in '{s}'", b.len());
        }
        let mut a = [0u8; 20];
        a.copy_from_slice(&b);
        Ok(Self(a))
    }

    /// Lowercase `0x` hex (the form used in GUARD-CONTEXT and envelopes).
    pub fn to_hex(self) -> String {
        hex0x(&self.0)
    }

    pub fn word(self) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(&self.0);
        w
    }
}

/// Parse a 32-byte hex value.
pub fn parse_b32(s: &str) -> Result<[u8; 32]> {
    let b = from_hex0x(s)?;
    b.try_into()
        .map_err(|b: Vec<u8>| anyhow::anyhow!("expected 32 bytes, got {} in '{s}'", b.len()))
}

/// Big-endian uint256 word from a u128.
pub fn u128_word(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

/// Parse a decimal uint256 string into a big-endian word.
pub fn parse_u256_dec(s: &str) -> Result<[u8; 32]> {
    let s = s.trim();
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        bail!("expected a decimal integer, got '{s}'");
    }
    let mut w = [0u8; 32];
    for d in s.bytes().map(|c| (c - b'0') as u32) {
        let mut carry = d;
        for byte in w.iter_mut().rev() {
            let v = (*byte as u32) * 10 + carry;
            *byte = (v & 0xff) as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            bail!("'{s}' does not fit in uint256");
        }
    }
    Ok(w)
}

/// Canonical decimal form of a uint256 string (strips leading zeros).
pub fn canonical_u256_dec(s: &str) -> Result<String> {
    parse_u256_dec(s)?;
    let t = s.trim().trim_start_matches('0');
    Ok(if t.is_empty() { "0".into() } else { t.into() })
}

/// 4-byte function selector.
pub fn selector(signature: &str) -> [u8; 4] {
    let h = keccak256(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

/// `selector || words` (static ABI arguments only).
pub fn encode_call(signature: &str, words: &[[u8; 32]]) -> Vec<u8> {
    let mut out = selector(signature).to_vec();
    for w in words {
        out.extend_from_slice(w);
    }
    out
}

/// Interpret a big-endian byte string (<= 16 significant bytes) as u128.
pub fn be_to_u128(b: &[u8]) -> Result<u128> {
    let sig = b
        .iter()
        .position(|&x| x != 0)
        .map_or(&b[b.len()..], |i| &b[i..]);
    if sig.len() > 16 {
        bail!("value does not fit in u128");
    }
    let mut buf = [0u8; 16];
    buf[16 - sig.len()..].copy_from_slice(sig);
    Ok(u128::from_be_bytes(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak_empty() {
        assert_eq!(
            hex0x(&keccak256(b"")),
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn known_selectors() {
        assert_eq!(
            hex::encode(selector("transfer(address,uint256)")),
            "a9059cbb"
        );
        assert_eq!(hex::encode(selector("balanceOf(address)")), "70a08231");
    }

    #[test]
    fn u256_decimal() {
        assert_eq!(parse_u256_dec("0").unwrap(), [0u8; 32]);
        assert_eq!(parse_u256_dec("258").unwrap()[30..], [1, 2]);
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(parse_u256_dec(max).unwrap(), [0xff; 32]);
        assert!(parse_u256_dec(
            "115792089237316195423570985008687907853269984665640564039457584007913129639936"
        )
        .is_err());
        assert!(parse_u256_dec("-1").is_err());
        assert_eq!(canonical_u256_dec("007").unwrap(), "7");
        assert_eq!(be_to_u128(&u128_word(12345)).unwrap(), 12345);
    }

    #[test]
    fn address_roundtrip() {
        let a = Address::parse("0x00000000000000000000000000000000000000AA").unwrap();
        assert_eq!(a.to_hex(), "0x00000000000000000000000000000000000000aa");
        assert!(Address::parse("0x1234").is_err());
    }
}
