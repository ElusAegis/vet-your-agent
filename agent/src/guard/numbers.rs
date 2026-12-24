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

/// `text` (digits only) as a `uint256` word.
pub fn uint_word(text: &str) -> Option<[u8; 32]> {
    padded(&digits(text)?.to_bytes_be(), 0)
}

/// `n` as an `int256` word.
pub fn int_word(n: &BigInt) -> Option<[u8; 32]> {
    let fill = if n.sign() == Sign::Minus { 0xff } else { 0 };
    padded(&n.to_signed_bytes_be(), fill)
}

fn padded(bytes: &[u8], fill: u8) -> Option<[u8; 32]> {
    let mut word = [fill; 32];
    let start = word.len().checked_sub(bytes.len())?;
    word[start..].copy_from_slice(bytes);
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
        assert_eq!(uint_word("0"), Some([0; 32]));
        assert_eq!(uint_word("258"), Some(u128_word(258)));
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(uint_word(max), Some([0xff; 32]));
        assert_eq!(uint_word(&max.replace("935", "936")), None);
        for bad in ["", "-1", "+1", "1_000", " 1", "0x1"] {
            assert_eq!(uint_word(bad), None, "{bad}");
        }
        assert_eq!(int_word(&(-1).into()), Some([0xff; 32]));
        assert_eq!(int_word(&5.into()), Some(u128_word(5)));
        let min = BigInt::from(-1) << 255;
        assert_eq!(int(&int_word(&min).unwrap()), min);
        assert_eq!(int_word(&(min.clone() - 1)), None);
        assert_eq!(int_word(&-min), None);
    }
}
