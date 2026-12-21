//! What a presentation discloses.
//!
//! [`Disclosure::Selective`] is the historical behaviour: the transcript is
//! committed part by part (request line, target, each header, JSON body
//! fields, ...) and the presentation reveals everything except the values of
//! the provider's auth header and of a few tracking response headers.
//!
//! [`Disclosure::AllButAuthHeader`] is what the GUARD action envelope (v1.1,
//! rule 3) requires: the session holds exactly one request and one response,
//! and every byte of both is disclosed except one contiguous range, the value
//! of the single auth header (`x-api-key` or `authorization`). The prover
//! commits to exactly the ranges it reveals: `sent = [0, a) ∪ [b, len)` with
//! `[a, b)` the auth header value, and `recv = [0, len)`.

use crate::fetch::merge_ranges;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::ops::Range;
use tlsn::transcript::Transcript;
use tlsn_formats::http::HttpTranscript;

/// How much of the transcript a presentation discloses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Disclosure {
    /// Per-part commitments; auth and tracking header values are hidden.
    #[default]
    Selective,
    /// One request and one response; everything disclosed except the value of
    /// the one auth header.
    AllButAuthHeader,
}

/// Ranges committed and revealed under [`Disclosure::AllButAuthHeader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullDisclosure {
    pub sent: Vec<Range<usize>>,
    pub recv: Vec<Range<usize>>,
    /// The undisclosed auth header value.
    pub redacted: Range<usize>,
}

/// Compute the [`Disclosure::AllButAuthHeader`] ranges of `transcript`.
///
/// `auth_headers` are the (case-insensitive) names of the provider's auth
/// headers; exactly one of them must occur, exactly once.
pub fn full_disclosure_ranges(
    transcript: &Transcript,
    auth_headers: &[&str],
) -> Result<FullDisclosure> {
    let http = HttpTranscript::parse(transcript).context("parsing HTTP transcript")?;
    ensure!(
        http.requests.len() == 1 && http.responses.len() == 1,
        "full disclosure needs exactly one request and one response per TLS session, got {} and {}",
        http.requests.len(),
        http.responses.len()
    );
    let req = &http.requests[0];
    let auth: Vec<_> = req
        .headers
        .iter()
        .filter(|h| {
            auth_headers
                .iter()
                .any(|n| h.name.as_str().eq_ignore_ascii_case(n))
        })
        .collect();
    let [header] = auth.as_slice() else {
        bail!(
            "full disclosure needs exactly one auth header ({}), found {}",
            auth_headers.join(" or "),
            auth.len()
        );
    };
    let value = header.value.indices().clone().into_inner();
    let redacted = match value.as_slice() {
        [r] if !r.is_empty() => r.clone(),
        _ => bail!("auth header value is empty or not contiguous"),
    };
    let (len_sent, len_recv) = (transcript.sent().len(), transcript.received().len());
    let sent = [0..redacted.start, redacted.end..len_sent]
        .into_iter()
        .filter(|r| !r.is_empty())
        .collect();
    let recv: Vec<Range<usize>> = std::iter::once(0..len_recv)
        .filter(|r| !r.is_empty())
        .collect();
    Ok(FullDisclosure {
        sent,
        recv,
        redacted,
    })
}

/// Split `0..len` into disjoint ranges: the merged `disclosed` ranges and the
/// gaps between them, in order. `disclosed` must lie inside `0..len`.
pub fn partition(disclosed: &[Range<usize>], len: usize) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut at = 0;
    for r in merge_ranges(disclosed.to_vec()) {
        if at < r.start {
            out.push(at..r.start);
        }
        at = r.end;
        out.push(r);
    }
    if at < len {
        out.push(at..len);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks that `parts` is disjoint, ordered, and covers `0..len`.
    fn assert_covers(parts: &[Range<usize>], len: usize) {
        let mut at = 0;
        for r in parts {
            assert!(r.start == at && r.end > at, "{parts:?}");
            at = r.end;
        }
        assert_eq!(at, len, "{parts:?}");
    }

    #[test]
    fn partition_covers_everything_and_keeps_each_disclosed_range() {
        let cases: [&[Range<usize>]; 6] = [
            &[],
            &[0..4, 4..10],
            &[2..4, 6..8],
            &[0..3, 9..10],
            // Unsorted, touching and overlapping.
            &[5..7, 0..3, 2..5],
            &[4..4, 9..9],
        ];
        for disclosed in cases {
            let parts = partition(disclosed, 10);
            assert_covers(&parts, 10);
            for r in merge_ranges(disclosed.to_vec()) {
                assert!(parts.contains(&r), "{r:?} not in {parts:?}");
            }
        }
        assert!(partition(&[], 0).is_empty());
        assert_eq!(
            partition(&[2..4, 6..8], 10),
            vec![0..2, 2..4, 4..6, 6..8, 8..10]
        );
    }

    fn transcript(req: &str, resp: &str) -> Transcript {
        Transcript::new(req.as_bytes().to_vec(), resp.as_bytes().to_vec())
    }

    const RESP: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";

    #[test]
    fn hides_only_the_auth_value() {
        let req = "POST /v1/messages HTTP/1.1\r\nhost: x\r\nx-api-key: secret\r\ncontent-length: 2\r\n\r\n{}";
        let t = transcript(req, RESP);
        let d = full_disclosure_ranges(&t, &["x-api-key"]).unwrap();
        assert_eq!(&req[d.redacted.clone()], "secret");
        assert_eq!(d.sent, vec![0..d.redacted.start, d.redacted.end..req.len()]);
        assert_eq!(d.recv.len(), 1);
        assert_eq!(d.recv[0], 0..RESP.len());
    }

    #[test]
    fn rejects_missing_or_duplicate_auth_and_two_requests() {
        let none = "POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 0\r\n\r\n";
        assert!(full_disclosure_ranges(&transcript(none, RESP), &["x-api-key"]).is_err());
        let two =
            "POST / HTTP/1.1\r\nx-api-key: a\r\nAuthorization: b\r\ncontent-length: 0\r\n\r\n";
        assert!(
            full_disclosure_ranges(&transcript(two, RESP), &["x-api-key", "authorization"])
                .is_err()
        );
        let twice = format!("{none}{none}");
        assert!(full_disclosure_ranges(
            &transcript(&twice, &format!("{RESP}{RESP}")),
            &["x-api-key"]
        )
        .is_err());
    }
}
