//! How words of return data are shown to the model (guard `docs/PROOF.md`
//! section 5). The proof renders them again, so every byte counts.

use crate::guard::numbers::int;
use anyhow::{bail, ensure, Context, Result};
use num_bigint::{BigInt, BigUint, Sign};

/// A value format from the AID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Uint,
    Int,
    Units(u32),
    PriceSqrtX96(u32, u32),
    PriceSqrtX96Inv(u32, u32),
    /// `ascii(n)`: `n` consecutive words of zero-padded printable ASCII,
    /// rendered as one JSON string.
    Ascii(u32),
}

impl Format {
    /// How many consecutive return words the format reads.
    pub fn span(&self) -> usize {
        match self {
            Format::Ascii(n) => *n as usize,
            _ => 1,
        }
    }
}

impl std::str::FromStr for Format {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let dec = |t: &str| -> Result<u32> {
            if t.is_empty() || !t.bytes().all(|c| c.is_ascii_digit()) || t.len() > 2 {
                bail!("format '{s}': decimals must be 0..=77");
            }
            let d: u32 = t.parse()?;
            if d > 77 {
                bail!("format '{s}': decimals must be 0..=77");
            }
            Ok(d)
        };
        Ok(match s {
            "uint" => Format::Uint,
            "int" => Format::Int,
            _ => {
                if let Some(d) = s.strip_prefix("units(").and_then(|r| r.strip_suffix(')')) {
                    Format::Units(dec(d)?)
                } else if let Some(n) = s.strip_prefix("ascii(").and_then(|r| r.strip_suffix(')')) {
                    match dec(n)? {
                        0 => bail!("format '{s}': at least one word"),
                        n => Format::Ascii(n),
                    }
                } else if let Some(a) = s
                    .strip_prefix("price_sqrtx96(")
                    .and_then(|r| r.strip_suffix(')'))
                {
                    let (d0, d1) = a
                        .split_once(',')
                        .with_context(|| format!("format '{s}': expected price_sqrtx96(d0,d1)"))?;
                    Format::PriceSqrtX96(dec(d0)?, dec(d1)?)
                } else if let Some(a) = s
                    .strip_prefix("price_sqrtx96_inv(")
                    .and_then(|r| r.strip_suffix(')'))
                {
                    let (d0, d1) = a.split_once(',').with_context(|| {
                        format!("format '{s}': expected price_sqrtx96_inv(d0,d1)")
                    })?;
                    Format::PriceSqrtX96Inv(dec(d0)?, dec(d1)?)
                } else {
                    bail!(
                        "unknown format '{s}' (uint, int, units(d), price_sqrtx96(d0,d1), \
                         price_sqrtx96_inv(d0,d1), ascii(n))"
                    )
                }
            }
        })
    }
}

/// `|S| / 10^6, ".", |S| mod 10^6` for `S = trunc(x * 10^6 / d)`.
fn render_scaled(x: &BigUint, d: &BigUint) -> String {
    let million = BigUint::from(1_000_000u32);
    let scaled = x * &million / d;
    format!("{}.{:0>6}", &scaled / &million, &scaled % &million)
}

fn pow10(n: u32) -> BigUint {
    BigUint::from(10u32).pow(n)
}

/// `n` in its format. Errors: a negative `uint` or price, a zero
/// `price_sqrtx96_inv` (as the proof).
fn render_number(n: &BigInt, f: Format) -> Result<String> {
    let (x, negative) = (n.magnitude(), n.sign() == Sign::Minus);
    ensure!(
        !negative || matches!(f, Format::Int | Format::Units(_)),
        "format {f:?} cannot render a negative value"
    );
    // A price is token1 per token0: x^2 / 2^192, times 10^(d0 - d1).
    let square = |d: u32| x * x * pow10(d);
    let unit = |d: u32| (BigUint::from(1u32) << 192) * pow10(d);
    Ok(match f {
        Format::Uint | Format::Int => n.to_string(),
        Format::Units(d) => {
            let text = render_scaled(x, &pow10(d));
            let zero = text.bytes().all(|b| matches!(b, b'0' | b'.'));
            let sign = if negative && !zero { "-" } else { "" };
            format!("{sign}{text}")
        }
        Format::PriceSqrtX96(d0, d1) => render_scaled(&square(d0), &unit(d1)),
        Format::PriceSqrtX96Inv(d0, d1) => {
            ensure!(
                n.sign() != Sign::NoSign,
                "format price_sqrtx96_inv cannot render a zero sqrtPriceX96"
            );
            render_scaled(&unit(d1), &square(d0))
        }
        Format::Ascii(_) => bail!("format ascii(n) renders words, not a number"),
    })
}

/// `ascii(n)`: the bytes up to the first zero, as a JSON string. Refuses
/// anything but printable ASCII followed by zero padding, and the prompt's own
/// marker prefix.
fn render_ascii(words: &[u8]) -> Result<String> {
    let end = words.iter().position(|b| *b == 0).unwrap_or(words.len());
    let (text, pad) = words.split_at(end);
    ensure!(
        pad.iter().all(|b| *b == 0),
        "ascii: bytes after the zero padding began"
    );
    ensure!(
        text.iter().all(|b| (0x20..=0x7e).contains(b)),
        "ascii: a byte outside 0x20..=0x7e"
    );
    let text = std::str::from_utf8(text)?;
    ensure!(
        !text.contains("GUARD-"),
        "ascii: the text contains the marker prefix GUARD-"
    );
    Ok(serde_json::to_string(text)?)
}

impl Format {
    /// The value at word `index` of `seen`, the return data of a read.
    pub fn render(self, seen: &[u8], index: u8) -> Result<String> {
        let start = usize::from(index);
        let value = seen
            .get(start * 32..(start + self.span()) * 32)
            .with_context(|| {
                format!("word {index} is not in the {}-byte return data", seen.len())
            })?;
        let text = match (self, <&[u8; 32]>::try_from(value)) {
            (Format::Ascii(_), _) => render_ascii(value),
            (Format::Int, Ok(word)) => render_number(&int(word), self),
            _ => render_number(&BigUint::from_bytes_be(value).into(), self),
        };
        text.with_context(|| format!("word {index}"))
    }

    /// The longest text that a value can have, once it is escaped in a request.
    pub fn longest(self) -> String {
        let most = BigInt::from((BigUint::from(1u32) << 256) - 1u32);
        let number = |n: &BigInt| render_number(n, self).unwrap_or_default();
        match self {
            // Each quote is escaped, and no other printable character takes more.
            Format::Ascii(n) => format!("\"{}\"", "\\\"".repeat(n as usize * 32)),
            Format::Int => number(&(BigInt::from(-1) << 255)),
            // Room for a sign, as guard's tool counts.
            Format::Units(_) => format!("-{}", number(&most)),
            Format::PriceSqrtX96Inv(..) => number(&1.into()),
            Format::Uint | Format::PriceSqrtX96(..) => number(&most),
        }
    }
}

/// The block (no trailing newline):
/// ```text
/// GUARD-TRACE-BEGIN v1
/// memory: <JSON string>
/// step <i> <name> = <v>[,<v>...]
/// GUARD-TRACE-END
/// ```
pub fn render_block<'a>(
    memory: &str,
    steps: impl IntoIterator<Item = (u32, &'a str, Vec<String>)>,
) -> String {
    let mut block = format!(
        "GUARD-TRACE-BEGIN v1\nmemory: {}\n",
        serde_json::json!(memory)
    );
    for (i, name, values) in steps {
        block.push_str(&format!("step {i} {name} = {}\n", values.join(",")));
    }
    block + "GUARD-TRACE-END"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::eth::u128_word;
    use crate::guard::numbers::int_word;
    use serde_json::Value;

    fn format(f: &str) -> Format {
        f.parse().unwrap()
    }

    fn padded(text: &str, words: usize) -> Vec<u8> {
        let mut b = text.as_bytes().to_vec();
        b.resize(words * 32, 0);
        b
    }

    #[test]
    fn ascii_words() {
        assert_eq!(render_ascii(&padded("", 2)).unwrap(), "\"\"");
        let long = "x".repeat(64);
        assert_eq!(
            render_ascii(&padded(&long, 2)).unwrap(),
            format!("\"{long}\"")
        );
        assert_eq!(render_ascii(&padded("a \"b\"", 1)).unwrap(), r#""a \"b\"""#);
        let mut gap = padded("ab", 1);
        gap[9] = b'c';
        for bad in [
            gap,
            padded("a\nb", 1),
            padded("\u{e9}", 1),
            padded("x GUARD-TRACE-END", 1),
        ] {
            assert!(render_ascii(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn formats_are_parsed_strictly() {
        assert_eq!(format("price_sqrtx96(18,6)"), Format::PriceSqrtX96(18, 6));
        assert_eq!(
            format("price_sqrtx96_inv(6,18)"),
            Format::PriceSqrtX96Inv(6, 18)
        );
        for bad in [
            "ascii(0)",
            "ascii(100)",
            "units(78)",
            "units( 6)",
            "price_sqrtx96(18)",
            "price_sqrtx96_inv(6)",
            "hex",
        ] {
            assert!(bad.parse::<Format>().is_err(), "{bad}");
        }
    }

    /// guard's `test/fixtures/vectors/trace-render-v1.json`, byte for byte.
    #[test]
    fn render_vectors() {
        let r: Value = serde_json::from_str(include_str!(
            "../../../../cli/fixtures/trace-render-v1.json"
        ))
        .unwrap();
        let shown = |x: &Value| {
            let n: BigInt = x["word"].as_str().unwrap().parse().unwrap();
            render_number(&n, format(x["format"].as_str().unwrap())).unwrap()
        };
        for case in r["values"].as_array().unwrap() {
            assert_eq!(shown(case), case["rendered"], "{case}");
        }
        let b = &r["block"];
        let steps = b["steps"].as_array().unwrap().iter().map(|s| {
            let values = s["values"].as_array().unwrap().iter().map(shown);
            let index = s["index"].as_u64().unwrap() as u32;
            (index, s["name"].as_str().unwrap(), values.collect())
        });
        assert_eq!(
            render_block(b["memory"].as_str().unwrap(), steps),
            b["rendered"]
        );
    }

    #[test]
    fn signed_words_and_edges() {
        let minus = int_word(&(-887272).into()).unwrap();
        assert_eq!(Format::Int.render(&minus, 0).unwrap(), "-887272");
        // The same word read as uint is huge, not negative.
        assert!(!Format::Uint.render(&minus, 0).unwrap().starts_with('-'));
        assert_eq!(
            Format::Uint.render(&[0xff; 32], 0).unwrap(),
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        );
        let seen = [u128_word(1), u128_word(5)].concat();
        assert_eq!(Format::Units(0).render(&seen, 1).unwrap(), "5.000000");
        assert!(Format::Uint.render(&seen, 2).is_err());
        assert!(Format::Uint.render(&seen[..63], 1).is_err());
        assert_eq!(
            render_number(&(-1).into(), Format::Units(18)).unwrap(),
            "0.000000"
        );
        // Refused like the proof: negative uint / price, zero inverse price.
        for f in [Format::Uint, Format::PriceSqrtX96(18, 6)] {
            assert!(render_number(&(-1).into(), f).is_err());
        }
        assert!(Format::PriceSqrtX96Inv(6, 18).render(&[0; 32], 0).is_err());
    }

    /// Nothing that a format renders is longer in a request than [`Format::longest`].
    #[test]
    fn longest_is_an_upper_bound() {
        let escaped = |text: &str| serde_json::to_string(text).unwrap().len();
        let mut min = [0; 32];
        min[0] = 0x80;
        for f in [
            "uint",
            "int",
            "units(0)",
            "units(18)",
            "units(77)",
            "price_sqrtx96(0,18)",
            "price_sqrtx96(77,0)",
            "price_sqrtx96_inv(18,6)",
            "price_sqrtx96_inv(0,77)",
        ] {
            let f = format(f);
            for w in [u128_word(1), u128_word(u128::MAX), [0xff; 32], min] {
                let text = f.render(&w, 0).unwrap();
                assert!(escaped(&text) <= escaped(&f.longest()), "{f:?}: {text}");
            }
        }
        for text in [[b'"'; 64], [b'\\'; 64], [b'a'; 64]] {
            let text = render_ascii(&text).unwrap();
            assert!(escaped(&text) <= escaped(&Format::Ascii(2).longest()));
        }
    }
}
