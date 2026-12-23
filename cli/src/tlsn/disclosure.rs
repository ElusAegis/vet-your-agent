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
//!
//! Both disclose the chunk framing of a chunked response.

use crate::fetch::merge_ranges;
use crate::http_response::{request_end, response_bodies};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::ops::Range;
use tlsn::transcript::{Transcript, TranscriptCommitConfigBuilder};
use tlsn_formats::http::{DefaultHttpCommitter, HttpCommit, HttpTranscript};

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

/// Parse `transcript`, with strict framing of the responses.
///
/// `HttpTranscript::parse` alone panics on a chunk that is cut short.
pub(crate) fn parse_transcript(transcript: &Transcript) -> Result<HttpTranscript> {
    response_bodies(transcript.received()).context("checking the HTTP responses")?;
    HttpTranscript::parse(transcript).context("parsing HTTP transcript")
}

/// Commit to the parts that [`Disclosure::Selective`] can reveal.
pub(crate) fn commit_selective(
    builder: &mut TranscriptCommitConfigBuilder<'_>,
    http: &HttpTranscript,
) -> Result<()> {
    DefaultHttpCommitter::default().commit_transcript(builder, http)?;
    // The default committer covers the JSON in the chunks, not the framing between them.
    for body in http.responses.iter().filter_map(|r| r.body.as_ref()) {
        if body.chunks.is_some() {
            builder.commit_recv(body)?;
        }
    }
    Ok(())
}

/// Compute the [`Disclosure::AllButAuthHeader`] ranges of `transcript`.
///
/// `auth_headers` are the (case-insensitive) names of the provider's auth
/// headers; exactly one of them must occur, exactly once.
pub fn full_disclosure_ranges(
    transcript: &Transcript,
    auth_headers: &[&str],
) -> Result<FullDisclosure> {
    let http = parse_transcript(transcript)?;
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

type Ranges = Vec<Range<usize>>;

/// What a committed session discloses of `sent` and of `received` bytes. As
/// [`full_disclosure_ranges`], but any whole reply counts there, one that is
/// no valid HTTP message or JSON included, so only the requests are read:
/// the hold request, if any, and the real one. Each hides its auth header.
pub fn request_disclosure_ranges(
    transcript: &Transcript,
    auth_headers: &[&str],
) -> Result<(Ranges, Ranges)> {
    let (sent, len_recv) = (transcript.sent(), transcript.received().len());
    let (mut shown, mut from, mut at) = (Vec::new(), 0, 0);
    while at < sent.len() {
        let value = header_value(&sent[at..], auth_headers)?;
        shown.push(from..at + value.start);
        from = at + value.end;
        at += request_end(&sent[at..])?;
    }
    ensure!(from > 0, "no request was sent");
    shown.push(from..at);
    Ok((shown, Vec::from_iter((len_recv > 0).then_some(0..len_recv))))
}

/// Where the value of the one header named in `names` is in `request`.
fn header_value(request: &[u8], names: &[&str]) -> Result<Range<usize>> {
    let mut found = Vec::new();
    let mut at = 0;
    for line in request.split_inclusive(|b| *b == b'\n') {
        let text = line.strip_suffix(b"\r\n").context("a bare line feed")?;
        if text.is_empty() {
            break;
        }
        if let Some(colon) = text.iter().position(|b| *b == b':') {
            let (name, value) = (&text[..colon], &text[colon + 1..]);
            if names
                .iter()
                .any(|n| name.eq_ignore_ascii_case(n.as_bytes()))
            {
                let start = at + text.len() - value.trim_ascii_start().len();
                found.push(start..start + value.trim_ascii().len());
            }
        }
        at += line.len();
    }
    match found.as_slice() {
        [r] if !r.is_empty() => Ok(r.clone()),
        _ => bail!(
            "the request needs exactly one {} header with a value",
            names.join(" or ")
        ),
    }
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

    #[test]
    fn auth_header_value_is_found() {
        let value = |r: &str| header_value(r.as_bytes(), &["x-api-key"]).map(|v| r[v].to_string());
        let request =
            "POST / HTTP/1.1\r\nhost: h\r\nX-Api-Key: sk 1\r\na: b\r\n\r\nx-api-key: body";
        assert_eq!(value(request).unwrap(), "sk 1");
        assert!(value("GET / HTTP/1.1\r\nhost: h\r\n\r\nx-api-key: body").is_err());
        assert!(value("GET / HTTP/1.1\r\nx-api-key: \r\n\r\n").is_err());
        assert!(value("GET / HTTP/1.1\r\nx-api-key: a\r\nx-api-key: b\r\n\r\n").is_err());
    }

    #[test]
    fn hides_the_key_in_both_requests() {
        let both = [REQ, REQ].concat();
        let (sent, recv) =
            request_disclosure_ranges(&transcript(&both, RESP), &["x-api-key"]).unwrap();
        let key = REQ.find("secret").unwrap();
        let shown = |r: &Range<usize>| both[r.clone()].to_string();
        assert_eq!(sent.len(), 3);
        assert_eq!(shown(&sent[0]), REQ[..key]);
        assert_eq!(shown(&sent[1]), [&REQ[key + 6..], &REQ[..key]].concat());
        assert_eq!(shown(&sent[2]), REQ[key + 6..]);
        assert_eq!(recv, std::slice::from_ref(&(0..RESP.len())));

        let cut = &both[..both.len() - 1];
        let bare = [REQ, "HEAD / HTTP/1.1\r\n\r\n"].concat();
        for bad in ["", cut, &bare] {
            let t = transcript(bad, RESP);
            assert!(request_disclosure_ranges(&t, &["x-api-key"]).is_err());
        }
    }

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

    const CHUNKED: &str = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
        request-id: r\r\ntransfer-encoding: chunked\r\n\r\n\
        3\r\n{\"a\r\n4;x=y\r\n\":\"b\r\n2\r\n\"}\r\n0\r\n\r\n";
    const REQ: &str = "POST / HTTP/1.1\r\nx-api-key: secret\r\ncontent-length: 2\r\n\r\n{}";

    #[test]
    fn discloses_every_byte_of_a_chunked_response() {
        let d = full_disclosure_ranges(&transcript(REQ, CHUNKED), &["x-api-key"]).unwrap();
        assert_eq!(d.recv.len(), 1);
        assert_eq!(d.recv[0], 0..CHUNKED.len());
        assert_eq!(&REQ[d.redacted], "secret");
    }

    #[test]
    fn selective_commits_to_chunk_framing() {
        let t = transcript(REQ, CHUNKED);
        let http = parse_transcript(&t).unwrap();
        let mut builder = TranscriptCommitConfigBuilder::new(&t);
        commit_selective(&mut builder, &http).unwrap();
        let config = builder.build().unwrap();
        let body = CHUNKED.find("\r\n\r\n").unwrap() + 4..CHUNKED.len();
        assert!(config
            .iter_hash()
            .any(|((_, ranges), _)| ranges.clone().into_inner() == [body.clone()]));
    }

    #[test]
    fn malformed_chunks_are_errors() {
        for (from, to) in [
            ("4;x=y", "ffffffffffffffff"),
            ("2\r\n\"}", "fff\r\n\"}"),
            ("0\r\n\r\n", ""),
        ] {
            let resp = CHUNKED.replace(from, to);
            assert!(parse_transcript(&transcript(REQ, &resp)).is_err(), "{to}");
        }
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
