//! Addresses, function selectors and call data.

use super::numbers::digits;
use anyhow::{anyhow, bail, ensure, Context, Result};

pub use ai_passport::session_label::{hex0x, keccak256};

/// Decode `0x`-prefixed hex.
pub fn from_hex0x(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    let digits = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .with_context(|| format!("expected 0x-prefixed hex, got '{s}'"))?;
    hex::decode(digits).with_context(|| format!("invalid hex '{s}'"))
}

/// A 20-byte address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Address(pub [u8; 20]);

impl Address {
    pub const ZERO: Self = Self([0; 20]);

    pub fn parse(s: &str) -> Result<Self> {
        from_hex0x(s)?
            .try_into()
            .map(Self)
            .map_err(|b: Vec<u8>| anyhow!("address must be 20 bytes, got {} in '{s}'", b.len()))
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
    from_hex0x(s)?
        .try_into()
        .map_err(|b: Vec<u8>| anyhow!("expected 32 bytes, got {} in '{s}'", b.len()))
}

/// Big-endian uint256 word from a u128.
pub fn u128_word(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

/// A decimal uint256 without leading zeros.
pub fn canonical_u256_dec(s: &str) -> Result<String> {
    let s = s.trim();
    let n = digits(s).with_context(|| format!("expected a decimal integer, got '{s}'"))?;
    ensure!(n.bits() <= 256, "'{s}' does not fit in uint256");
    Ok(n.to_string())
}

/// 4-byte function selector.
pub fn selector(signature: &str) -> [u8; 4] {
    let h = keccak256(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

/// `selector || words` (static ABI arguments only).
pub fn encode_call(signature: &str, words: &[[u8; 32]]) -> Vec<u8> {
    [&selector(signature)[..], &words.concat()].concat()
}

/// Call data with one word per argument, some of which stand for the account
/// that makes the call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallData {
    pub bytes: Vec<u8>,
    account_at: Vec<usize>,
}

impl CallData {
    pub fn new(selector: [u8; 4]) -> Self {
        Self {
            bytes: selector.to_vec(),
            account_at: Vec::new(),
        }
    }

    pub fn push(&mut self, word: &[u8; 32]) {
        self.bytes.extend_from_slice(word);
    }

    pub fn push_account(&mut self) {
        self.account_at.push(self.bytes.len());
        self.push(&[0; 32]);
    }

    pub fn for_account(&self, account: &Address) -> Vec<u8> {
        let mut bytes = self.bytes.clone();
        for at in &self.account_at {
            bytes[*at..at + 32].copy_from_slice(&account.word());
        }
        bytes
    }
}

/// Word `i` of return data.
pub fn word_at(b: &[u8], i: usize) -> Result<[u8; 32]> {
    b.get(i * 32..(i + 1) * 32)
        .and_then(|w| w.try_into().ok())
        .with_context(|| format!("return data too short for word {i}"))
}

/// The `uint<bits>` (at most 64) that `word` holds.
pub fn uint_of(word: &[u8; 32], bits: u32) -> Result<u64> {
    let (high, low) = word.split_at(24);
    let v = low.iter().fold(0, |v, b| (v << 8) | u64::from(*b));
    if high.iter().any(|&x| x != 0) || (bits < 64 && v >> bits != 0) {
        bail!("value exceeds uint{bits}");
    }
    Ok(v)
}

/// The address that `word` holds.
pub fn address_of(word: &[u8; 32]) -> Result<Address> {
    let (high, low) = word.split_at(12);
    ensure!(high.iter().all(|&x| x == 0), "not an address word");
    Ok(Address(low.try_into()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_selectors() {
        assert_eq!(
            hex::encode(selector("transfer(address,uint256)")),
            "a9059cbb"
        );
        assert_eq!(hex::encode(selector("balanceOf(address)")), "70a08231");
    }

    #[test]
    fn agent_ids_are_canonical() {
        assert_eq!(canonical_u256_dec("007").unwrap(), "7");
        assert_eq!(canonical_u256_dec("0").unwrap(), "0");
        assert!(canonical_u256_dec("-1").is_err());
        assert!(canonical_u256_dec(&"9".repeat(78)).is_err());
    }

    #[test]
    fn address_roundtrip() {
        let a = Address::parse("0x00000000000000000000000000000000000000AA").unwrap();
        assert_eq!(a.to_hex(), "0x00000000000000000000000000000000000000aa");
        assert!(Address::parse("0x1234").is_err());
        assert_eq!(address_of(&a.word()).unwrap(), a);
        assert!(address_of(&[1; 32]).is_err());
    }

    #[test]
    fn words_of_return_data() {
        let b = [u128_word(42), [0xff; 32]].concat();
        assert_eq!(uint_of(&word_at(&b, 0).unwrap(), 64).unwrap(), 42);
        assert!(uint_of(&u128_word(256), 8).is_err());
        assert!(uint_of(&word_at(&b, 1).unwrap(), 64).is_err());
        assert!(word_at(&b, 2).is_err());
    }

    #[test]
    fn call_data_names_the_account() {
        let mut data = CallData::new([1, 2, 3, 4]);
        data.push(&u128_word(5));
        data.push_account();
        let a = Address([0xaa; 20]);
        let want = [&[1, 2, 3, 4][..], &u128_word(5), &a.word()].concat();
        assert_eq!(data.for_account(&a), want);
    }
}
