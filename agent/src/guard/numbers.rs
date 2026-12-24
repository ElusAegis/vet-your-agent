//! 256-bit words and decimal text.

use num_bigint::{BigInt, BigUint, Sign};

/// `text` (digits only) as an unsigned number.
pub fn digits(text: &str) -> Option<BigUint> {
    let only = !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit());
    only.then(|| BigUint::parse_bytes(text.as_bytes(), 10))?
}

/// The number that `text` writes in decimal digits alone, without leading zeros.
pub fn decimal<T: std::str::FromStr>(text: &str) -> Option<T> {
    let plain = text.bytes().all(|b| b.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    plain.then(|| text.parse().ok()).flatten()
}

/// `n` as an `int256` word.
pub fn int_word(n: &BigInt) -> Option<[u8; 32]> {
    let bytes = n.to_signed_bytes_be();
    let mut word = [if n.sign() == Sign::Minus { 0xff } else { 0 }; 32];
    let start = word.len().checked_sub(bytes.len())?;
    word[start..].copy_from_slice(&bytes);
    Some(word)
}

/// The `int256` that `word` holds.
pub fn int(word: &[u8; 32]) -> BigInt {
    BigInt::from_signed_bytes_be(word)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::eth::u128_word;

    #[test]
    fn words_have_256_bits() {
        assert_eq!(int_word(&(-1).into()), Some([0xff; 32]));
        assert_eq!(int_word(&5.into()), Some(u128_word(5)));
        let min = BigInt::from(-1) << 255;
        assert_eq!(int(&int_word(&min).unwrap()), min);
        assert_eq!(int_word(&(min.clone() - 1)), None);
        assert_eq!(int_word(&-min), None);
    }
}
