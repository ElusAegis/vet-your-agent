//! JSON that gives a key twice in one object. Of the two values, readers may
//! take either one, so neither an AID nor a reply may have such a key.

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::HashSet;

/// Whether any JSON object in `s` repeats a key (`false` for invalid JSON).
pub fn has_duplicate_keys(s: &str) -> bool {
    struct Seen;
    struct V;
    impl<'de> de::Deserialize<'de> for Seen {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(V)
        }
    }
    impl<'de> Visitor<'de> for V {
        type Value = Seen;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_bool<E>(self, _: bool) -> Result<Seen, E> {
            Ok(Seen)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Seen, E> {
            Ok(Seen)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Seen, E> {
            Ok(Seen)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Seen, E> {
            Ok(Seen)
        }
        fn visit_str<E>(self, _: &str) -> Result<Seen, E> {
            Ok(Seen)
        }
        fn visit_unit<E>(self) -> Result<Seen, E> {
            Ok(Seen)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Seen, A::Error> {
            while a.next_element::<Seen>()?.is_some() {}
            Ok(Seen)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Seen, A::Error> {
            let mut keys = HashSet::new();
            while let Some(k) = a.next_key::<String>()? {
                if !keys.insert(k) {
                    return Err(de::Error::custom("duplicate key"));
                }
                a.next_value::<Seen>()?;
            }
            Ok(Seen)
        }
    }
    let mut d = serde_json::Deserializer::from_str(s);
    matches!(
        <Seen as de::Deserialize>::deserialize(&mut d),
        Err(e) if e.to_string().starts_with("duplicate key")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_counts_once_in_each_object() {
        assert!(has_duplicate_keys(r#"[{"a": {"b": 1, "b": 2}}]"#));
        for good in [r#"{"a": {"b": 1}, "b": [{"b": 2}]}"#, "{", "1"] {
            assert!(!has_duplicate_keys(good), "{good}");
        }
    }
}
