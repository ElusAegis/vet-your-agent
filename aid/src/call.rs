//! Calls to contracts: function signatures, and arguments of static types as ABI words.

use tiny_keccak::{Hasher, Keccak};

use crate::document::{Action, Finish, NumberRule, ReadCall};

/// Stands for the account that runs the agent.
pub const ACCOUNT: &str = "<account>";

pub type Word = [u8; 32];

pub fn keccak256(bytes: &[u8]) -> Word {
    let mut hash = [0; 32];
    let mut keccak = Keccak::v256();
    keccak.update(bytes);
    keccak.finalize(&mut hash);
    hash
}

/// The first four bytes of a call to `function`, for example `answer(uint8)`.
pub fn selector(function: &str) -> [u8; 4] {
    let hash = keccak256(function.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

/// A word of an action's call data that gets a number of the model, times its unit, or the hash of its text. In the
/// data it is zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hole {
    pub offset: usize,
    /// The model's argument.
    pub arg: String,
}

/// The types of `function`'s arguments.
pub fn types(function: &str) -> Result<Vec<&str>, String> {
    let error = || format!("{function:?} is not a function signature");
    let (name, rest) = function.split_once('(').ok_or_else(error)?;
    let known = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let types = rest
        .strip_suffix(')')
        .filter(|_| !name.is_empty() && name.bytes().all(known));
    match types.ok_or_else(error)? {
        "" => Ok(vec![]),
        types => Ok(types.split(',').collect()),
    }
}

/// See [`ReadCall::data`].
pub fn encode(function: &str, args: &[String]) -> Result<([u8; 4], Vec<Option<Word>>), String> {
    let types = types(function)?;
    if types.len() != args.len() {
        let (takes, given) = (types.len(), args.len());
        return Err(format!("{function} takes {takes} arguments, not {given}"));
    }
    let words = types.into_iter().zip(args).map(|(kind, arg)| {
        if kind == "address" && arg == ACCOUNT {
            return Ok(None);
        }
        let word = word(kind, arg).map_err(|e| format!("{function}: argument {arg:?} {e}"));
        word.map(Some)
    });
    Ok((selector(function), words.collect::<Result<_, _>>()?))
}

impl ReadCall {
    /// The call data in parts: the selector, then a word for each argument, or `None` where it is [`ACCOUNT`].
    ///
    /// # Errors
    /// If an argument does not fit its type. No error for the read of an [`crate::Aid`].
    pub fn data(&self) -> Result<([u8; 4], Vec<Option<Word>>), String> {
        encode(&self.function, &self.args)
    }
}

impl Action {
    /// The call data, with zeros where a number of the model or the hash of its text goes, and these places. `tool` is
    /// the tool that makes the call.
    ///
    /// # Errors
    /// If an argument does not fit its type. No error for the action of an [`crate::Aid`].
    pub fn data(&self, tool: &Finish) -> Result<(Vec<u8>, Vec<Hole>), String> {
        let mut args = self.args.clone();
        let mut holes = Vec::new();
        for (at, arg) in args.iter_mut().enumerate() {
            let named = arg.strip_prefix('<').and_then(|a| a.strip_suffix('>'));
            let Some(name) = named.and_then(|name| tool.values().find(|value| *value == name))
            else {
                continue;
            };
            holes.push(Hole {
                offset: 4 + 32 * at,
                arg: name.to_owned(),
            });
            // What takes the most room must fit the type of the function's argument.
            *arg = match tool.numbers.get(name) {
                Some(rule) => rule.largest()?.to_string(),
                None => format!("0x{}", "ff".repeat(32)),
            };
        }
        let (selector, words) = encode(&self.function, &args)?;
        let mut data = selector.to_vec();
        for word in words {
            let missing = format!("{}: {ACCOUNT} goes only into a read", self.function);
            data.extend(word.ok_or(missing)?);
        }
        for hole in &holes {
            data[hole.offset..][..32].fill(0);
        }
        Ok((data, holes))
    }
}

impl NumberRule {
    /// What the call gets for the number 1.
    ///
    /// # Errors
    /// If `unit` is not a whole number from 1 to 2^128 - 1.
    pub fn unit(&self) -> Result<u128, String> {
        let text = self.unit.as_deref().unwrap_or("1");
        decimal(text)?;
        let unit = text.parse::<u128>().ok().filter(|unit| *unit > 0);
        unit.ok_or_else(|| format!("the unit {text} is not a number from 1 to 2^128 - 1"))
    }

    /// The largest value that the call can get.
    pub(crate) fn largest(&self) -> Result<u128, String> {
        let most = u128::from(self.to).checked_mul(self.unit()?);
        most.ok_or_else(|| {
            "the largest number times its unit does not fit into 128 bits".to_owned()
        })
    }
}

/// One argument of a static type as an ABI word.
fn word(kind: &str, arg: &str) -> Result<Word, String> {
    let bits = |rest: &str| {
        let bits = rest.parse::<usize>().ok();
        bits.filter(|n| (8..=256).contains(n) && n % 8 == 0 && n.to_string() == rest)
    };
    let fits = |ok: bool| ok.then_some(()).ok_or(format!("does not fit {kind}"));
    let mut word = [0; 32];
    match kind {
        "address" => {
            let bytes = hex(arg, 20).ok_or("is not an address")?;
            word[12..].copy_from_slice(&bytes);
        }
        "bool" => {
            word[31] = arg
                .parse::<bool>()
                .map_err(|_| "is not true or false")?
                .into()
        }
        "bytes32" => word.copy_from_slice(&hex(arg, 32).ok_or("is not 32 bytes")?),
        _ => {
            if let Some(bits) = kind.strip_prefix("uint").and_then(bits) {
                word = decimal(arg)?;
                fits(bit_length(&word) <= bits)?;
            } else if let Some(bits) = kind.strip_prefix("int").and_then(bits) {
                let digits = arg.strip_prefix('-').unwrap_or(arg);
                word = decimal(digits)?;
                if digits.len() < arg.len() {
                    if bit_length(&word) == 0 {
                        return Err("is not a plain decimal number".to_owned());
                    }
                    minus_one(&mut word);
                    fits(bit_length(&word) < bits)?;
                    word.iter_mut().for_each(|byte| *byte = !*byte);
                } else {
                    fits(bit_length(&word) < bits)?;
                }
            } else {
                return Err(format!("has the type {kind}, which is not built"));
            }
        }
    }
    Ok(word)
}

/// `0x` and `length` bytes in hex, in lower case: one address has one spelling.
pub fn hex(text: &str, length: usize) -> Option<Vec<u8>> {
    let digits = text.strip_prefix("0x")?;
    if digits.len() != 2 * length
        || !digits
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let byte = |i| u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).ok();
    (0..length).map(byte).collect()
}

/// Plain decimal digits, in their shortest form, as a word.
fn decimal(text: &str) -> Result<Word, String> {
    let error = "is not a plain decimal number";
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !digits || (text.starts_with('0') && text != "0") {
        return Err(error.to_owned());
    }
    let mut word = [0; 32];
    for digit in text.bytes() {
        let mut carry = u16::from(digit - b'0');
        for byte in word.iter_mut().rev() {
            carry += u16::from(*byte) * 10;
            *byte = carry.to_be_bytes()[1];
            carry >>= 8;
        }
        if carry != 0 {
            return Err("has more than 256 bits".to_owned());
        }
    }
    Ok(word)
}

fn bit_length(word: &Word) -> usize {
    let first = word.iter().position(|byte| *byte != 0);
    first.map_or(0, |at| 8 * (32 - at) - word[at].leading_zeros() as usize)
}

/// Of a word that is not zero.
fn minus_one(word: &mut Word) {
    for byte in word.iter_mut().rev() {
        let (less, borrow) = byte.overflowing_sub(1);
        *byte = less;
        if !borrow {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(word: Word) -> String {
        word.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn selectors_are_those_of_solidity() {
        assert_eq!(
            selector("transfer(address,uint256)"),
            [0xa9, 0x05, 0x9c, 0xbb]
        );
    }

    #[test]
    fn words_are_those_of_the_abi() {
        let max = format!("{}", u128::MAX);
        for (kind, arg, want) in [
            ("uint8", "255", format!("{:0>64}", "ff")),
            ("uint256", &max, format!("{:0>64}", "f".repeat(32))),
            ("int8", "-128", format!("{:f>64}", "80")),
            ("int8", "127", format!("{:0>64}", "7f")),
            ("int256", "-1", "f".repeat(64)),
            ("int256", "-256", format!("{:f>64}", "00")),
            ("bool", "true", format!("{:0>64}", "1")),
        ] {
            assert_eq!(text(word(kind, arg).unwrap()), want, "{kind} {arg}");
        }
        // 2^256 - 1 and 2^256.
        let most = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(text(word("uint256", most).unwrap()), "f".repeat(64));
        let over = most.replace("935", "936");
        for (kind, arg) in [
            ("uint256", &*over),
            ("uint8", "256"),
            ("int8", "128"),
            ("int8", "-129"),
            ("int8", "-0"),
            ("uint8", "01"),
            ("uint8", "+1"),
            ("uint8", ""),
            ("uint7", "1"),
            ("uint08", "1"),
            ("bool", "1"),
            ("string", "a"),
            ("address", "0x12"),
        ] {
            assert!(word(kind, arg).is_err(), "{kind} {arg}");
        }
    }
}
