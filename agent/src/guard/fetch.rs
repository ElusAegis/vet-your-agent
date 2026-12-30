//! What the model may fetch (guard `docs/PROOF.md`, section 6).

use super::{native, sites};
use ai_passport::fetch::{parse_https_url, request_bytes, Extractor, FetchUrl};
use anyhow::{ensure, Context, Result};
use serde_json::Value;

/// Loop entries per slot (`CommittedSlotVerifier.MAX_LOOP_STEPS`); also the cap on
/// `run.maxSteps`.
pub const MAX_LOOP_STEPS: u32 = 16;
/// What a call adds to the next request beside its echo and its result: the two message
/// wrappers, the result's keys and `"continue"`, and the call id (at most 128 bytes, at most six
/// times that once escaped).
const CALL_FRAMING: usize = 1024;
/// The longest result that is not a value: refusals and fixed errors.
pub const SHORT_RESULT: usize = 512;
/// Room for a commit-first session's hold request, which shares the send capacity.
pub const HOLD_ROOM: usize = 1024;

/// The limits of the page tool, and of the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchPolicy {
    /// Rules for websites, see [`sites`].
    pub sites: Vec<String>,
    /// The start tool whose values may be the addresses: a URL must stand there in the first
    /// message, so nothing the model reads later (a page that says "see also ...") can send it to
    /// another address. `None`: every address of the sites.
    pub links_from: Option<String>,
    /// What a page may be read as, `json` or `text` ([`Extractor::kind`]).
    pub formats: Vec<String>,
    /// Fetch calls per slot (refused ones count).
    pub calls: u32,
    pub request_bytes: u32,
    /// Response capacity of one fetch session (head and body).
    pub page_bytes: u32,
    /// Longest result, once escaped.
    pub result_bytes: u32,
    /// Most bytes that all results of a slot add to its requests, once escaped.
    pub all_results_bytes: u32,
    /// Notarised steps (model calls and fetches) per slot.
    pub max_steps: u32,
}

/// The limits of an AID without a page tool. `result_bytes` still bounds the
/// results of local tools.
impl Default for FetchPolicy {
    fn default() -> Self {
        Self {
            sites: Vec::new(),
            links_from: None,
            formats: Vec::new(),
            calls: 0,
            request_bytes: 2048,
            page_bytes: 16384,
            result_bytes: 2048,
            all_results_bytes: u32::MAX,
            max_steps: 0,
        }
    }
}

/// Error texts of fetches refused before any traffic (the attester's).
pub mod refusals {
    pub const BAD_URL: &str = "bad url";
    pub const HOST: &str = "host not allowed";
    pub const EXTRACTOR: &str = "extractor not allowed";
    pub const FETCH_LIMIT: &str = "fetch limit reached";
    pub const REQUEST_SIZE: &str = "request too large";
    pub const URL: &str = "url not in trace";
}

/// A fetch refused before any traffic: the URL, if it parses, and the error text.
#[derive(Debug)]
pub struct Refusal {
    pub url: Option<Box<FetchUrl>>,
    pub error: &'static str,
}

impl FetchPolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_LOOP_STEPS).contains(&self.max_steps),
            "run.maxSteps must be 1..={MAX_LOOP_STEPS}"
        );
        ensure!(
            self.page_bytes >= 256 && self.request_bytes >= 64,
            "limits.requestBytes / pageBytes too small"
        );
        Ok(())
    }

    /// The largest request a slot can send, given its first request of `first` bytes: each model
    /// step after the first follows one call, which adds its echo (at most
    /// [`native::MAX_ECHO`]), framing and result (at most `result_bytes` once escaped).
    /// A fetch that goes out takes two notarised steps, a refused one or a local tool one; only
    /// fetches that go out and local tools return values, the rest short errors. All results
    /// together add at most `all_results_bytes`: the framing has room for the fixed errors that
    /// stand for a result over a bound.
    pub fn worst_request(&self, first: usize, local_tools: bool) -> usize {
        let echo = native::MAX_ECHO + CALL_FRAMING;
        let value = (self.result_bytes as usize).max(SHORT_RESULT);
        let all = self.all_results_bytes as usize;
        (0..=self.calls)
            .map_while(|fetched| {
                // Model steps after the first: the steps left once the first and the fetches have theirs.
                let calls = self.max_steps.checked_sub(1 + fetched)? as usize;
                let fetched = fetched as usize;
                (calls >= fetched).then(|| {
                    let values = if local_tools { calls } else { fetched };
                    let results = values * value + (calls - values) * SHORT_RESULT;
                    first + calls * echo + results.min(all)
                })
            })
            .max()
            .unwrap_or(first)
    }

    /// The longest request after one of `bytes` with a call between them that reads no page: it was
    /// refused, or a local tool gave a few numbers.
    pub fn after_request(bytes: usize) -> usize {
        bytes + native::MAX_ECHO + CALL_FRAMING + SHORT_RESULT
    }

    /// Whether the first message allows the address `url`.
    fn links_to(&self, first_message: &str, url: &str) -> bool {
        let step = self.links_from.as_ref();
        step.is_none_or(|step| url_in_message(first_message, step, url))
    }

    /// The decision on a fetch before any traffic. `ordinal` counts this fetch (1-based, refused
    /// ones included), `user_agent` is the AID's, and `first_message` has the addresses of
    /// `links_from`.
    pub fn preflight(
        &self,
        url: &str,
        wanted: &Extractor,
        ordinal: u32,
        user_agent: &str,
        first_message: &str,
    ) -> Result<FetchUrl, Refusal> {
        let Ok(mut parsed) = parse_https_url(url) else {
            return Err(Refusal {
                url: None,
                error: refusals::BAD_URL,
            });
        };
        parsed.user_agent = user_agent.to_owned();
        let error = if !sites::allows(&self.sites, url) {
            refusals::HOST
        } else if !self.formats.iter().any(|f| f == wanted.kind()) {
            refusals::EXTRACTOR
        } else if ordinal > self.calls {
            refusals::FETCH_LIMIT
        } else if request_bytes(&parsed).len() > self.request_bytes as usize {
            refusals::REQUEST_SIZE
        } else if !self.links_to(first_message, url) {
            refusals::URL
        } else {
            return Ok(parsed);
        };
        Err(Refusal {
            url: Some(Box::new(parsed)),
            error,
        })
    }
}

/// Where `overrides` (`HOST[:PORT]=ADDR:PORT`, `--fetch-resolve`) send the
/// connection for `u`, if anywhere.
pub fn connect_to(overrides: &[String], u: &FetchUrl) -> Result<Option<(String, u16)>> {
    let key = u.allow_key();
    for entry in overrides {
        let wrong = || format!("--fetch-resolve '{entry}': expected HOST[:PORT]=ADDR:PORT");
        let (from, to) = entry.split_once('=').with_context(wrong)?;
        if from == key || from == u.host {
            let (host, port) = to.rsplit_once(':').with_context(wrong)?;
            return Ok(Some((host.to_owned(), port.parse().with_context(wrong)?)));
        }
    }
    Ok(None)
}

/// Whether `url` is a string value of the start tool `step` in the first message, alone after its
/// name (`docket.source: "https://..."`, guard `docs/TOOL-CALLS.md`).
fn url_in_message(first: &str, step: &str, url: &str) -> bool {
    first
        .lines()
        .skip_while(|l| *l != native::BEGIN)
        // The line after the label is the memory.
        .skip(2)
        .take_while(|l| *l != native::END)
        .filter_map(|l| l.strip_prefix(step)?.strip_prefix('.')?.split_once(": "))
        .any(|(_, value)| serde_json::from_str::<Value>(value).is_ok_and(|v| v == url))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::native::{neutral, Readings};
    use ai_passport::fetch::traced_request;

    fn json() -> Extractor {
        Extractor::Json(String::new())
    }

    fn policy() -> FetchPolicy {
        FetchPolicy {
            sites: vec!["api.coingecko.com".into(), "localhost:8443".into()],
            formats: vec!["json".into()],
            calls: 2,
            max_steps: 8,
            ..Default::default()
        }
    }

    #[test]
    fn worst_request_of_the_dao_slot() {
        let dao = |calls: u32, max_steps: u32| FetchPolicy {
            result_bytes: 12288,
            calls,
            max_steps,
            ..Default::default()
        };
        let call = native::MAX_ECHO + CALL_FRAMING;
        // Three fetches that go out, each followed by a model step: three values.
        assert_eq!(
            dao(3, 7).worst_request(6000, false),
            6000 + 3 * (call + 12288)
        );
        assert!(dao(3, 7).worst_request(6000, false) <= 64 * 1024 - HOLD_ROOM);
        // Four fetches (the old DAO AID) could not fit 64 KiB.
        assert!(dao(4, 9).worst_request(6000, false) > 64 * 1024 - HOLD_ROOM);
        // Local tools return values in one step each.
        assert_eq!(
            dao(3, 7).worst_request(6000, true),
            6000 + 6 * (call + 12288)
        );
        // Longer values, but no more in total. The longest request then has two full values and
        // two refused calls, and still fits.
        let capped = FetchPolicy {
            result_bytes: 16384,
            all_results_bytes: 36864,
            ..dao(3, 7)
        };
        assert_eq!(
            capped.worst_request(6000, false),
            6000 + 4 * call + 2 * 16384 + 2 * SHORT_RESULT
        );
        assert!(capped.worst_request(6000, false) <= 64 * 1024 - HOLD_ROOM);
        // Steps that only leave room for refused calls: short errors.
        assert_eq!(
            dao(0, 3).worst_request(100, false),
            100 + 2 * (call + SHORT_RESULT)
        );
    }

    #[test]
    fn url_must_be_a_whole_string_value_of_the_readings() {
        let trace = "GUARD-CONTEXT x\n\nGUARD-TRACE-BEGIN v1\nmemory: \"https://m/\"\nstep 1 docket = 7,\"see https://t/\",\"https://a/x,1\",\"https://b/y\"\nGUARD-TRACE-END\nstep 9 x: \"https://h/\"";
        let names = Readings {
            step: "docket".into(),
            values: ["number", "question", "first", "second"]
                .map(String::from)
                .into(),
        };
        let first = neutral(trace, &[names]).unwrap();
        let linked = FetchPolicy {
            sites: ["a", "b", "h", "m", "t"].map(String::from).into(),
            links_from: Some("docket".into()),
            ..policy()
        };
        for good in ["https://a/x,1", "https://b/y"] {
            assert!(
                linked.preflight(good, &json(), 1, "x", &first).is_ok(),
                "{good}"
            );
        }
        for bad in [
            "https://a/",
            "https://a/x",
            "https://t/",
            "https://m/",
            "https://h/",
        ] {
            let refusal = linked.preflight(bad, &json(), 1, "x", &first).unwrap_err();
            assert_eq!(refusal.error, refusals::URL, "{bad}");
        }
        // Another start tool that shows it does not count.
        let other = FetchPolicy {
            links_from: Some("doc".into()),
            ..linked.clone()
        };
        let refusal = other.preflight("https://b/y", &json(), 1, "x", &first);
        assert_eq!(refusal.unwrap_err().error, refusals::URL);
    }

    #[test]
    fn preflight() {
        let p = policy();
        let agent = "Mozilla/5.0 (compatible)";
        let check = |p: &FetchPolicy, url: &str, n| p.preflight(url, &json(), n, agent, "");
        // The AID's User-Agent is sent, and counts; the trace hashes the plain request.
        let url = "https://api.coingecko.com/v3?x=1";
        let u = check(&p, url, 1).unwrap();
        let sent = String::from_utf8(request_bytes(&u)).unwrap();
        assert!(sent.contains("\r\nUser-Agent: Mozilla/5.0 (compatible)\r\n"));
        let plain = parse_https_url(url).unwrap();
        assert_eq!(traced_request(&u), request_bytes(&plain));
        let exact = |bytes: usize| FetchPolicy {
            request_bytes: bytes as u32,
            ..p.clone()
        };
        assert!(check(&exact(sent.len()), url, 1).is_ok());
        assert!(check(&exact(sent.len() - 1), url, 1).is_err());
        assert!(check(&p, "https://localhost:8443/m", 2).is_ok());
        let long = format!("https://api.coingecko.com/{}", "a".repeat(3000));
        for (url, n, want) in [
            ("https://evil.com/", 1, refusals::HOST),
            ("https://localhost/m", 1, refusals::HOST),
            ("http://api.coingecko.com/", 1, refusals::BAD_URL),
            ("https://api.coingecko.com/", 3, refusals::FETCH_LIMIT),
            (&long, 1, refusals::REQUEST_SIZE),
        ] {
            assert_eq!(check(&p, url, n).unwrap_err().error, want);
        }
        let part = Extractor::Part { from: 0, to: 9 };
        let refusal = p.preflight(url, &part, 1, agent, "").unwrap_err();
        assert_eq!(refusal.error, refusals::EXTRACTOR);
        let text = FetchPolicy {
            formats: vec!["text".into()],
            ..p.clone()
        };
        assert!(text.preflight(url, &part, 1, agent, "").is_ok());
    }

    #[test]
    fn overrides_name_where_to_connect() {
        let u = parse_https_url("https://localhost:8443/x").unwrap();
        let to = |entry: &str| connect_to(&[entry.to_owned()], &u);
        let there = Some(("127.0.0.1".to_owned(), 9));
        assert_eq!(to("localhost=127.0.0.1:9").unwrap(), there);
        assert_eq!(to("localhost:8443=127.0.0.1:9").unwrap(), there);
        assert_eq!(to("other=127.0.0.1:9").unwrap(), None);
        for bad in ["localhost", "localhost=a", "localhost=a:b"] {
            assert!(to(bad).is_err(), "{bad}");
        }
    }
}
