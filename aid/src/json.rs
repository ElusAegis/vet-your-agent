//! JSON without a key given twice, and its canonical form (RFC 8785).

use std::fmt;

use serde::de::value::{MapDeserializer, SeqDeserializer};
use serde::de::{DeserializeSeed, Error, IntoDeserializer, MapAccess, SeqAccess, Visitor};
use serde::{forward_to_deserialize_any, Deserializer};
use serde_json::{Map, Number, Value};

use crate::Problems;

/// Every JSON reader takes the whole numbers below this as they stand.
pub const MAX_WHOLE: u64 = 1 << 53;

/// Of a key given twice, readers may take either value, so such a text is refused.
pub fn parse(text: &str) -> Result<Value, Problems> {
    let mut from = serde_json::Deserializer::from_str(text);
    let value = Strict.deserialize(&mut from);
    value
        .and_then(|value| from.end().map(|()| value))
        .map_err(|e| Problems::one("", format!("is not JSON: {e}")))
}

struct Strict;

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<Value, D::Error> {
        from.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
        let number = Number::from_f64(v).ok_or_else(|| E::custom("not a finite number"))?;
        Ok(number.into())
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut from: A) -> Result<Value, A::Error> {
        let mut list = Vec::new();
        while let Some(value) = from.next_element_seed(Self)? {
            list.push(value);
        }
        Ok(list.into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut from: A) -> Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some(key) = from.next_key::<String>()? {
            if map.contains_key(&key) {
                return Err(A::Error::custom(format!("duplicate key {key:?}")));
            }
            let value = from.next_value_seed(Self)?;
            map.insert(key, value);
        }
        Ok(map.into())
    }
}

/// A value in the one shape that the format gives it. By itself serde also reads a struct from a list, and a word of an
/// enum from `{"word": null}`: such a document would pass here, and a website that looks for the members would not find
/// them.
pub struct Exact(pub Value);

impl IntoDeserializer<'_, serde_json::Error> for Exact {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> Deserializer<'de> for Exact {
    type Error = serde_json::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Array(list) => {
                let mut list = SeqDeserializer::new(list.into_iter().map(Exact));
                let value = visitor.visit_seq(&mut list)?;
                list.end().map(|()| value)
            }
            Value::Object(map) => {
                let mut map = MapDeserializer::new(map.into_iter().map(|(k, v)| (k, Exact(v))));
                let value = visitor.visit_map(&mut map)?;
                map.end().map(|()| value)
            }
            other => other.deserialize_any(visitor),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Null => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Object(_) => self.deserialize_any(visitor),
            _ => Err(Error::custom("is not an object")),
        }
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        words: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        let good = match &self.0 {
            Value::String(_) => true,
            Value::Object(map) => map.len() == 1 && !map.values().any(Value::is_null),
            _ => false,
        };
        match good {
            true => self.0.deserialize_enum(name, words, visitor),
            false => Err(Error::custom(format!("is not one of {}", words.join(", ")))),
        }
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf unit unit_struct seq
        tuple tuple_struct map identifier ignored_any
    }
}

/// The canonical form of `value`. Every number must be one that all readers write the same way ([`plain`]).
pub fn canonical(value: &Value) -> Result<String, Problems> {
    let mut out = String::new();
    write(value, "", &mut out)?;
    Ok(out)
}

fn write(value: &Value, path: &str, out: &mut String) -> Result<(), Problems> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => out.push_str(&value.to_string()),
        Value::Number(number) => {
            if !plain(number) {
                let message =
                    format!("write the number {number} as an integer below 2^53, or as a decimal with at most 8 characters, such as 0.25");
                return Err(Problems::one(path, message));
            }
            out.push_str(&number.to_string());
        }
        Value::Array(list) => {
            out.push('[');
            for (i, value) in list.iter().enumerate() {
                out.push_str(if i == 0 { "" } else { "," });
                write(value, &format!("{path}[{i}]"), out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            // The order of UTF-16 units, which is not that of UTF-8 for the rarest characters.
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                out.push_str(if i == 0 { "" } else { "," });
                out.push_str(&Value::from(key.as_str()).to_string());
                out.push(':');
                let dot = if path.is_empty() { "" } else { "." };
                write(&map[key], &format!("{path}{dot}{key}"), out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Whether everybody writes `number` the same way: an integer below 2^53, or a decimal of at most 8 characters. The agent sends a number
/// as its parser reads it, and the proof has it in its canonical form: `1.0` would stay `1.0` for the one and become
/// `1` for the other.
fn plain(number: &Number) -> bool {
    let whole = number
        .as_i64()
        .map(i64::unsigned_abs)
        .or_else(|| number.as_u64());
    if let Some(whole) = whole {
        return whole < MAX_WHOLE;
    }
    let text = number.to_string();
    let fraction = number.as_f64().is_some_and(|n| n.fract() != 0.0);
    fraction && text.len() <= 8 && !text.contains(['e', 'E'])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(text: &str) -> Result<String, Problems> {
        canonical(&parse(text)?)
    }

    #[test]
    fn one_form_for_each_document() {
        let want = "{\"\u{20ac}\":[1,0.25,true,null],\"\u{1f600}\":\"a\\n\u{e9}\",\"\u{fb33}\":-2}";
        let text = "{ \"\u{fb33}\": -2, \"\\ud83d\\ude00\": \"a\\u000a\u{e9}\", \"\u{20ac}\": [1, 0.250, true, null] }";
        assert_eq!(form(text).unwrap(), want);
    }

    #[test]
    fn what_readers_read_differently_is_refused() {
        for (text, want) in [
            (r#"{"a":{"b":1,"b":2}}"#, "duplicate key \"b\""),
            (r#"{"a":[1.0]}"#, "a[0]: write the number 1.0"),
            (r#"{"a":-0.0}"#, "as an integer"),
            (r#"{"a":0.1234567890123456}"#, "as an integer"),
            (r#"{"a":1e30}"#, "as an integer"),
            (r#"{"a":0.0000001}"#, "as an integer"),
            (r#"{"a":9007199254740992}"#, "as an integer"),
            (r#"{"a":1} 2"#, "is not JSON"),
            (r#"{"a":1,}"#, "is not JSON"),
        ] {
            let error = form(text).unwrap_err().to_string();
            assert!(error.contains(want), "{text}: {error}");
        }
    }
}
