//! Decision helpers shared with the witness (guard `attester/src/tee/evaluate.rs`; keep in sync): the prompt's
//! CANDIDATE lines, the stated distribution and the draw.

use anyhow::{bail, ensure, Context, Result};

pub const DIST_TOTAL: u64 = crate::wire::DIST_TOTAL;

/// A JSON object's entries in order, duplicates kept (the witness refuses duplicate keys; so does the enclave).
struct Entries(Vec<(String, serde_json::Value)>);

impl<'de> serde::Deserialize<'de> for Entries {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Entries;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut m: A,
            ) -> std::result::Result<Entries, A::Error> {
                let mut v = Vec::new();
                while let Some(e) = m.next_entry()? {
                    v.push(e);
                }
                Ok(Entries(v))
            }
        }
        d.deserialize_map(V)
    }
}

fn reject_duplicate_keys(json: &str) -> Result<()> {
    let e: Entries = serde_json::from_str(json).context("distribution must be a JSON object")?;
    let mut keys: Vec<&String> = e.0.iter().map(|(k, _)| k).collect();
    let n = keys.len();
    keys.sort();
    keys.dedup();
    ensure!(keys.len() == n, "duplicate key in the distribution");
    Ok(())
}

/// `reason` of a no-op drawn from a stated distribution.
pub const SAMPLED_NO_ACTION_REASON: &str = "stated-distribution draw";

/// The menu lines of the prompt: `CANDIDATE <id> <single-line guard JSON>`, in order.
pub fn parse_candidates(user_text: &str) -> Result<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in user_text.lines() {
        let Some(rest) = line.strip_prefix("CANDIDATE ") else {
            continue;
        };
        let (id, json) = rest
            .split_once(' ')
            .context("CANDIDATE line without JSON")?;
        ensure!(
            !id.is_empty() && id != "noAction",
            "bad candidate id {id:?}"
        );
        ensure!(
            out.iter().all(|(i, _)| i != id),
            "candidate id {id} appears twice"
        );
        out.push((id.to_string(), json.to_string()));
    }
    Ok(out)
}

/// The single ```` ```distribution ```` block: a JSON object of integer weights (basis points) over the candidate
/// ids and `noAction`, summing to 10000. Returns the weights in menu order, `noAction` last.
pub fn parse_distribution(text: &str, ids: &[String]) -> Result<Vec<u64>> {
    let lines: Vec<&str> = text.lines().collect();
    let opens: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.trim_start().starts_with("```distribution"))
        .map(|(i, _)| i)
        .collect();
    let start = match opens.as_slice() {
        [i] => *i,
        [] => bail!("no ```distribution block in the model response"),
        _ => bail!("more than one ```distribution block in the model response"),
    };
    ensure!(
        lines[start].trim() == "```distribution",
        "malformed ```distribution fence"
    );
    let end = (start + 1..lines.len())
        .find(|&i| lines[i].trim() == "```")
        .context("unterminated ```distribution block")?;
    let json = lines[start + 1..end].join("\n");
    reject_duplicate_keys(&json)?;
    let v: serde_json::Value = serde_json::from_str(&json).context("distribution JSON")?;
    let obj = v
        .as_object()
        .context("distribution must be a JSON object")?;
    let mut weights = vec![0u64; ids.len() + 1];
    for (k, w) in obj {
        let w = w
            .as_u64()
            .with_context(|| format!("weight of {k} must be a non-negative integer"))?;
        let i = if k == "noAction" {
            ids.len()
        } else {
            ids.iter()
                .position(|id| id == k)
                .with_context(|| format!("distribution names {k}, which is not on the menu"))?
        };
        weights[i] = w;
    }
    let total: u64 = weights
        .iter()
        .try_fold(0u64, |a, &w| a.checked_add(w))
        .context("overflow")?;
    ensure!(
        total == DIST_TOTAL,
        "distribution weights sum to {total}, expected {DIST_TOTAL}"
    );
    Ok(weights)
}

/// Index drawn by `draw` in `[0, 10000)`: the first entry whose cumulative weight exceeds it.
pub fn pick(weights: &[u64], draw: u64) -> usize {
    let mut acc = 0;
    for (i, &w) in weights.iter().enumerate() {
        acc += w;
        if draw < acc {
            return i;
        }
    }
    weights.len() - 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distribution_and_pick() {
        let ids = vec!["a1".to_string(), "a2".to_string()];
        let w = parse_distribution(
            "x\n```distribution\n{\"a1\": 2500, \"noAction\": 7500}\n```\n",
            &ids,
        )
        .unwrap();
        assert_eq!(w, vec![2500, 0, 7500]);
        assert_eq!(pick(&w, 0), 0);
        assert_eq!(pick(&w, 2499), 0);
        assert_eq!(pick(&w, 2500), 2);
        assert_eq!(pick(&w, 9999), 2);
        assert!(parse_distribution("```distribution\n{\"a1\": 1}\n```", &ids).is_err());
        assert!(parse_distribution("```distribution\n{\"a9\": 10000}\n```", &ids).is_err());
        assert!(
            parse_distribution("```distribution\n{\"a1\": -1, \"a2\": 10001}\n```", &ids).is_err()
        );
        assert!(parse_distribution(
            "```distribution\n{\"a1\": 10000}\n```\n```distribution\n{\"a1\": 10000}\n```",
            &ids
        )
        .is_err());
    }

    #[test]
    fn candidates() {
        let c = parse_candidates("CANDIDATE a1 {\"intent\":{}}\nfoo\nCANDIDATE a2 {}\n").unwrap();
        assert_eq!(c.len(), 2);
        assert!(parse_candidates("CANDIDATE a1 {}\nCANDIDATE a1 {}\n").is_err());
    }
}
