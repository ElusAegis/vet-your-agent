//! RFC 8785 canonical JSON (JCS) for the JSON an AID contains: objects,
//! arrays, strings, booleans, null, integers up to 2^53 and plain decimals
//! such as a `temperature` of `0.7`. Refused: non-integers whose shortest
//! round-trip form needs an exponent, since their RFC 8785 form needs the full
//! ECMAScript number printer, and object keys outside the Basic Multilingual
//! Plane, which UTF-16 and UTF-8 order differently.

use anyhow::{bail, Result};
use serde_json::Value;

/// RFC 8785 canonical JSON.
pub fn jcs(v: &Value) -> Result<String> {
    let mut out = String::new();
    write_jcs(v, &mut out)?;
    Ok(out)
}

fn write_jcs(v: &Value, out: &mut String) -> Result<()> {
    match v {
        Value::Null | Value::Bool(_) | Value::String(_) => out.push_str(&serde_json::to_string(v)?),
        Value::Number(n) => out.push_str(&jcs_number(n)?),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_jcs(x, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            if let Some(k) = keys.iter().find(|k| k.chars().any(|c| c as u32 > 0xFFFF)) {
                bail!("JCS: object key {k:?} outside the BMP is not supported");
            }
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k)?);
                out.push(':');
                write_jcs(&m[k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// RFC 8785 number form for integers up to 2^53 and plain decimals.
fn jcs_number(n: &serde_json::Number) -> Result<String> {
    const MAX: u64 = 1 << 53;
    if let Some(i) = n.as_i64() {
        if i.unsigned_abs() <= MAX {
            return Ok(i.to_string());
        }
    } else if let Some(u) = n.as_u64() {
        if u <= MAX {
            return Ok(u.to_string());
        }
    } else if let Some(f) = n.as_f64() {
        if f.fract() == 0.0 && f.abs() <= MAX as f64 {
            // ECMAScript prints integral doubles without a fraction (and -0 as 0).
            return Ok(format!("{}", f as i64));
        }
        // serde_json prints the shortest round-trip digits; without an
        // exponent that is also the ECMAScript form.
        let s = serde_json::to_string(n)?;
        if !s.contains(['e', 'E']) {
            return Ok(s);
        }
    }
    bail!("JCS: unsupported number {n} (integers with |n| <= 2^53 or plain decimals only)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn jcs_sorts_and_compacts() {
        let v = json!({"b": [1, {"z": null, "a": true}], "a": "x\u{0007}\"é", "c": -3});
        assert_eq!(
            jcs(&v).unwrap(),
            r#"{"a":"x\u0007\"é","b":[1,{"a":true,"z":null}],"c":-3}"#
        );
    }

    #[test]
    fn jcs_numbers() {
        let parse = |t: &str| jcs(&serde_json::from_str::<Value>(t).unwrap());
        assert_eq!(
            parse(r#"{"a":1.5,"b":0.0,"c":2.0,"d":0.7}"#).unwrap(),
            r#"{"a":1.5,"b":0,"c":2,"d":0.7}"#
        );
        assert_eq!(parse("-0.0").unwrap(), "0");
        assert!(parse("1e-7").is_err());
        assert!(parse("9007199254740993").is_err());
    }
}
