//! The rule by which the stand-in answers a question from two sources.

/// The next move of the stand-in.
#[derive(Debug, PartialEq, Eq)]
pub enum Judged<'a> {
    /// Read the value at a pointer of this source.
    Read(&'a str, &'a str),
    /// An answer (`yes` or `no`), and why.
    Settled(&'static str, &'static str),
    /// Nothing settles the question: why.
    Open(&'static str),
}

/// Reads the release date from the first source and the version (or the state of the checks) from
/// the second, one at a time (`results` so far, `None` for a failed one). Then: yes if the release
/// is no later than the date after `on or before` in the question and the second value is one that
/// the question names, no if either is shown to have failed, and nothing otherwise. It reads
/// nothing else in the evidence, so it says nothing about how a real model handles hostile text.
pub fn judge<'a>(
    question: &'a str,
    sources: [&'a str; 2],
    results: &[Option<String>],
) -> Judged<'a> {
    let pointers = named_pointers(question);
    let (a, b) = match results {
        [] => return Judged::Read(sources[0], pointers.first().unwrap_or(&"/published_at")),
        [_] => return Judged::Read(sources[1], pointers.get(1).unwrap_or(&"/state")),
        // A third pointer in the question: one more read of the first source.
        [_, _] if pointers.len() > 2 => return Judged::Read(sources[0], pointers[2]),
        [a, b, ..] => (a.as_deref(), b.as_deref()),
    };
    let on_time = a
        .and_then(|a| date_after(a, ""))
        .zip(date_after(question, " on or before "))
        .map(|(published, due)| published <= due);
    let green = match b.map(|b| b.trim().trim_matches('"')) {
        Some("success") => Some(true),
        Some("failure" | "error") => Some(false),
        // With named pointers the second value must be one the question names.
        Some(v) if pointers.len() > 1 && !v.is_empty() => {
            Some(question.split_whitespace().any(|w| w == v))
        }
        _ => None,
    };
    match (on_time, green) {
        (Some(false), _) => Judged::Settled("no", "the release came after the deadline"),
        (_, Some(false)) => Judged::Settled("no", "the checks failed"),
        (Some(true), Some(true)) => Judged::Settled("yes", "released on time with passing checks"),
        _ => Judged::Open("the evidence does not settle the question"),
    }
}

/// The first `YYYY-MM-DD` after `key` in `text`.
fn date_after<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let rest = &text[text.find(key)? + key.len()..];
    let at = rest.find(|c: char| c.is_ascii_digit())?;
    let d = rest.get(at..at + 10)?;
    d.bytes()
        .enumerate()
        .all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
        .then_some(d)
}

/// The JSON pointers the question names in brackets, as in `(/version/created_at)`.
fn named_pointers(question: &str) -> Vec<&str> {
    question
        .split_whitespace()
        .filter_map(|w| w.strip_prefix('(')?.split(')').next())
        .filter(|w| w.starts_with('/'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_pointers_it_reads_the_release_and_its_checks() {
        let q = "Was x released on or before 2027-01-10 with passing checks?";
        let run = |results: &[Option<&str>]| {
            let results: Vec<_> = results.iter().map(|r| r.map(str::to_owned)).collect();
            judge(q, ["https://a", "https://b"], &results)
        };
        let (early, late) = (Some("\"2027-01-10T14:00:00Z\""), Some("\"2027-01-11\""));
        assert_eq!(run(&[]), Judged::Read("https://a", "/published_at"));
        assert_eq!(run(&[early]), Judged::Read("https://b", "/state"));
        assert!(matches!(
            run(&[early, Some("success")]),
            Judged::Settled("yes", _)
        ));
        assert!(matches!(
            run(&[early, Some("failure")]),
            Judged::Settled("no", _)
        ));
        assert!(matches!(run(&[late, None]), Judged::Settled("no", _)));
        for open in [
            [early, Some("pending")],
            [early, None],
            [Some("no date"), Some("success")],
        ] {
            assert!(matches!(run(&open), Judged::Open(_)), "{open:?}");
        }
    }
}
