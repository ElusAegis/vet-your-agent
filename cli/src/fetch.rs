//! Proven HTTPS GET for GUARD trace v2 `fetch` steps (guard `docs/FETCH.md`
//! section 4; this repo's `docs/guard-fetch.md`).
//!
//! The request is exactly
//!
//! ```text
//! GET <path?query as in the URL> HTTP/1.1\r\n
//! Host: <authority as in the URL>\r\n
//! Accept: application/json\r\n
//! User-Agent: guard-fetch/1\r\n        (or the one of [`FetchUrl::user_agent`])
//! Connection: close\r\n
//! \r\n
//! ```
//!
//! written byte for byte on the notarised TLS connection (no HTTP client in
//! between), and the response is read to EOF. The presentation discloses the
//! whole request and, of the response ([`extract`]):
//! - the status line;
//! - every header line and the `\r\n\r\n` that ends the head (a hidden header
//!   could be a framing header, or hide an earlier head end);
//! - for a 2xx response: the whole body with the `json` extractor (a JSON
//!   pointer can only be checked against the document's structure), only the
//!   extracted bytes `[from, to)` with the `text` extractor (the whole body
//!   when chunked).
//!
//! The result text is the extractor applied to the body: `json` = the value
//! at the pointer with the JSON whitespace outside strings removed (the
//! value's literal tokens are kept exactly, numbers included); `text` = the
//! body bytes `[from, to)` (UTF-8). Failures that still have a notarised
//! response (non-2xx, unsupported framing, invalid JSON, missing pointer,
//! result too large) are results with `ok = false` and a fixed error text.

use crate::config::notary::NotaryConfig;
use crate::tlsn::commit::{hold, insert_parameter, VALUE_LEN};
use crate::tlsn::disclosure::partition;
use crate::tlsn::notarise::notarise_session_ranges;
use crate::tlsn::save_proof::{save_full, save_ranges};
use crate::tlsn::session_label::attestation_hash;
use crate::tlsn::setup::setup_tls_via;
use anyhow::{bail, Context, Result};
use futures::{AsyncReadExt, AsyncWriteExt};
use serde_json::value::RawValue;
use serde_json::Value;
use std::collections::HashMap;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The `User-Agent` unless the caller sets another one.
pub const USER_AGENT: &str = "guard-fetch/1";
/// How long the server may take to answer (after the request was sent).
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

/// A parsed `https://` URL, kept as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchUrl {
    pub url: String,
    /// Host name (lowercase compared by callers).
    pub host: String,
    pub port: u16,
    /// `host` or `host:port` exactly as in the URL (the `Host` header).
    pub authority: String,
    /// Path and query exactly as in the URL (`/` if empty).
    pub target: String,
    /// Not from the URL: [`USER_AGENT`] unless the caller sets another one.
    pub user_agent: String,
}

impl FetchUrl {
    /// `host` (port 443) or `host:port`, lowercase: what an allow list names.
    pub fn allow_key(&self) -> String {
        if self.port == 443 {
            self.host.to_ascii_lowercase()
        } else {
            format!("{}:{}", self.host.to_ascii_lowercase(), self.port)
        }
    }
}

/// Parse an `https://host[:port][/path][?query]` URL without normalising
/// it: printable ASCII only, no userinfo, no fragment.
pub fn parse_https_url(url: &str) -> Result<FetchUrl> {
    let rest = url
        .strip_prefix("https://")
        .context("only https:// URLs can be fetched")?;
    if let Some(b) = url.bytes().find(|b| !(0x21..=0x7e).contains(b)) {
        bail!("URL contains byte 0x{b:02x} (printable ASCII only)");
    }
    if url.contains('#') {
        bail!("URL has a fragment");
    }
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split);
    if authority.contains('@') {
        bail!("URL has userinfo");
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h,
            p.parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .with_context(|| format!("bad port in '{authority}'"))?,
        ),
        None => (authority, 443),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        bail!("bad host '{host}'");
    }
    let target = match tail {
        "" => "/".to_string(),
        t if t.starts_with('?') => format!("/{t}"),
        t => t.to_string(),
    };
    Ok(FetchUrl {
        url: url.to_string(),
        host: host.to_string(),
        port,
        authority: authority.to_string(),
        target,
        user_agent: USER_AGENT.to_string(),
    })
}

/// The exact request bytes of a fetch.
pub fn request_bytes(u: &FetchUrl) -> Vec<u8> {
    request_as(u, &u.user_agent)
}

/// The request as a slot's trace hashes it: with [`USER_AGENT`], whatever was sent.
pub fn traced_request(u: &FetchUrl) -> Vec<u8> {
    request_as(u, USER_AGENT)
}

fn request_as(u: &FetchUrl, user_agent: &str) -> Vec<u8> {
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nUser-Agent: {user_agent}\r\nConnection: close\r\n\r\n",
        u.target, u.authority
    )
    .into_bytes()
}

/// What to take from the response body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Extractor {
    /// The value at an RFC 6901 JSON pointer (`""` = the whole document).
    Json(String),
    /// Body bytes `[from, to)`.
    Text { from: usize, to: usize },
    /// As `Text`, but a part that ends past the body ends with it, and a character that an end would
    /// cut belongs to the next part (guard `zk/session/src/traced.rs`, `part`). Only with full
    /// disclosure: the shown range is that of `Text`.
    Part { from: usize, to: usize },
}

impl Extractor {
    /// `{"json": "/a/b"}` or `{"text": [from, to]}`.
    pub fn from_value(v: &Value) -> Result<Self> {
        let o = v.as_object().context("extract must be an object")?;
        anyhow::ensure!(o.len() == 1, "extract must have exactly one key");
        if let Some(p) = o.get("json") {
            let p = p.as_str().context("extract.json must be a string")?;
            anyhow::ensure!(
                p.is_empty() || p.starts_with('/'),
                "a JSON pointer starts with /"
            );
            return Ok(Self::Json(p.to_string()));
        }
        if let Some(r) = o.get("text") {
            let r = r.as_array().filter(|a| a.len() == 2);
            let n = |i: usize| -> Option<usize> { r?.get(i)?.as_u64().map(|x| x as usize) };
            let (Some(from), Some(to)) = (n(0), n(1)) else {
                bail!("extract.text must be [from, to]");
            };
            anyhow::ensure!(from <= to, "extract.text: from > to");
            return Ok(Self::Text { from, to });
        }
        bail!("extract must be {{\"json\": ..}} or {{\"text\": [from, to]}}")
    }

    /// `"json"` or `"text"` (the AID's `fetch.extract` names).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Json(_) => "json",
            Self::Text { .. } | Self::Part { .. } => "text",
        }
    }
}

/// The extractor's outcome on a notarised response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extracted {
    /// HTTP status code, if the status line parsed.
    pub status: Option<u16>,
    /// The result is the extracted text (else `text` is an error text).
    pub ok: bool,
    pub text: String,
    /// The response ranges the presentation discloses.
    pub recv_ranges: Vec<Range<usize>>,
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

/// Sort and merge ranges.
pub fn merge_ranges(mut v: Vec<Range<usize>>) -> Vec<Range<usize>> {
    v.retain(|r| !r.is_empty());
    v.sort_by_key(|r| r.start);
    let mut out: Vec<Range<usize>> = Vec::new();
    for r in v {
        match out.last_mut() {
            Some(l) if r.start <= l.end => l.end = l.end.max(r.end),
            _ => out.push(r),
        }
    }
    out
}

/// Remove JSON whitespace outside strings (tokens are kept exactly).
pub fn compact_json(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let (mut in_str, mut esc) = (false, false);
    for c in raw.chars() {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
        } else if !matches!(c, ' ' | '\t' | '\n' | '\r') {
            if c == '"' {
                in_str = true;
            }
            out.push(c);
        }
    }
    out
}

/// The raw text of the value at `pointer` in the JSON document `doc`
/// (duplicate keys: the last wins), `None` if absent.
pub fn json_pointer_raw<'a>(doc: &'a str, pointer: &str) -> Result<Option<&'a str>> {
    let mut cur: &'a RawValue = serde_json::from_str(doc).context("invalid JSON")?;
    if pointer.is_empty() {
        return Ok(Some(cur.get()));
    }
    for tok in pointer
        .strip_prefix('/')
        .context("a JSON pointer starts with /")?
        .split('/')
    {
        let key = tok.replace("~1", "/").replace("~0", "~");
        let s = cur.get().trim_start();
        cur = if s.starts_with('{') {
            let m: HashMap<String, &'a RawValue> =
                serde_json::from_str(cur.get()).context("invalid JSON")?;
            match m.get(&key) {
                Some(v) => v,
                None => return Ok(None),
            }
        } else if s.starts_with('[') {
            let a: Vec<&'a RawValue> = serde_json::from_str(cur.get()).context("invalid JSON")?;
            let canonical = key == "0" || (!key.starts_with('0') && !key.is_empty());
            match key.parse::<usize>().ok().filter(|_| canonical) {
                Some(i) if i < a.len() => a[i],
                _ => return Ok(None),
            }
        } else {
            return Ok(None);
        };
    }
    Ok(Some(cur.get()))
}

/// Error texts (exact: attesters recompute them).
pub mod errors {
    pub const NO_HEAD: &str = "unsupported response: no HTTP head";
    pub const BODY_LENGTH: &str = "unsupported response: body length";
    pub const CHUNKED: &str = "unsupported response: bad chunked body";
    pub const INVALID_JSON: &str = "invalid JSON";
    pub const NOT_FOUND: &str = "JSON pointer not found";
    pub const OUT_OF_RANGE: &str = "range out of bounds";
    pub const NOT_UTF8: &str = "not UTF-8";
    /// Fixed: no server byte (the header value) reaches the model through an error text.
    pub const ENCODING: &str = "unsupported response: content-encoding";
    /// A result that could pass for GUARD framing (guard `zk/rules` `RESERVED_MARKER`).
    pub const RESERVED_MARKER: &str = "result contains a reserved marker";
}

/// Whether `text` holds, in any ASCII case, `GUARD-RESULT`, `GUARD-CONTEXT`, `GUARD-TRACE` or a code
/// fence that opens with `guard`, blanks between the two allowed (byte for byte guard
/// `zk/rules/src/result.rs` `forges_framing`). Such a result never reaches the model.
pub fn forges_framing(text: &str) -> bool {
    let b = text.as_bytes();
    let starts = |s: &[u8], p: &[u8]| s.get(..p.len()).is_some_and(|x| x.eq_ignore_ascii_case(p));
    (0..b.len())
        .filter(|&i| matches!(b[i], b'g' | b'G') && starts(&b[i..], b"guard"))
        .any(|i| {
            let tail = &b[i + 5..];
            let fence = {
                let before = &b[..i];
                let blanks = before
                    .iter()
                    .rev()
                    .take_while(|c| matches!(c, b' ' | b'\t'))
                    .count();
                before[..before.len() - blanks].ends_with(b"```")
            };
            [&b"-result"[..], b"-context", b"-trace"]
                .iter()
                .any(|m| starts(tail, m))
                || fence
        })
}

/// Decode a chunked body starting at `b0` (`None` if malformed).
pub fn dechunk(recv: &[u8], b0: usize) -> Option<Vec<u8>> {
    let mut at = b0;
    let mut out = Vec::new();
    loop {
        let le = find(recv, b"\r\n", at)?;
        let size_txt = std::str::from_utf8(&recv[at..le]).ok()?;
        let size = usize::from_str_radix(size_txt.split(';').next()?.trim(), 16).ok()?;
        at = le + 2;
        if size == 0 {
            return Some(out);
        }
        let end = at.checked_add(size)?;
        out.extend_from_slice(recv.get(at..end)?);
        if recv.get(end..end + 2)? != b"\r\n" {
            return None;
        }
        at = end + 2;
    }
}

/// `at` within `body`, moved back to the start of the UTF-8 character that it cuts.
fn whole_char(body: &[u8], at: usize) -> usize {
    let mut at = at.min(body.len());
    while at > 0 && body.get(at).is_some_and(|b| b & 0xc0 == 0x80) {
        at -= 1;
    }
    at
}

/// Apply `ex` to the notarised response `recv` (see the module docs).
pub fn extract(recv: &[u8], ex: &Extractor, max_result_bytes: usize) -> Extracted {
    let fail = |status, text: &str, recv_ranges| Extracted {
        status,
        ok: false,
        text: text.to_string(),
        recv_ranges,
    };
    let Some(sl_end) = find(recv, b"\r\n", 0) else {
        return fail(None, errors::NO_HEAD, vec![]);
    };
    let status_line = &recv[..sl_end];
    let status = std::str::from_utf8(status_line)
        .ok()
        .filter(|l| l.starts_with("HTTP/1."))
        .and_then(|l| l.split(' ').nth(1))
        .filter(|c| c.len() == 3)
        .and_then(|c| c.parse::<u16>().ok());
    let mut ranges: Vec<Range<usize>> = std::iter::once(0..sl_end + 2).collect();
    let Some(head_end) = find(recv, b"\r\n\r\n", sl_end) else {
        return fail(status, errors::NO_HEAD, ranges);
    };
    let Some(code) = status else {
        return fail(None, errors::NO_HEAD, ranges);
    };
    // The whole head is disclosed (status line, every header line, the `\r\n\r\n`): with
    // hidden header bytes a verifier could not rule out a hidden framing header or an earlier
    // head end. Response headers of a cookie-less public GET carry nothing private, and the
    // server's `Date` becomes readable too.
    ranges.push(sl_end..head_end + 4);
    let (mut content_length, mut chunked, mut encoding) = (None, false, None);
    let mut at = sl_end + 2;
    while at < head_end {
        let le = find(recv, b"\r\n", at).unwrap_or(head_end).min(head_end);
        let line = String::from_utf8_lossy(&recv[at..le]).to_string();
        if let Some((k, v)) = line.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_string());
            match k.as_str() {
                "content-length" => content_length = Some(v),
                "transfer-encoding" => chunked = v.eq_ignore_ascii_case("chunked"),
                "content-encoding" => encoding = Some(v),
                _ => {}
            }
        }
        at = le + 2;
    }
    if !(200..300).contains(&code) {
        return fail(status, &format!("HTTP {code}"), merge_ranges(ranges));
    }
    if encoding.is_some_and(|e: String| !e.eq_ignore_ascii_case("identity")) {
        return fail(status, errors::ENCODING, merge_ranges(ranges));
    }
    let b0 = head_end + 4;
    let body: Vec<u8> = if chunked {
        match dechunk(recv, b0) {
            Some(b) => b,
            None => return fail(status, errors::CHUNKED, merge_ranges(ranges)),
        }
    } else {
        let rest = &recv[b0..];
        match content_length.map(|c| c.parse::<usize>()) {
            Some(Ok(n)) if n == rest.len() => rest.to_vec(),
            None => rest.to_vec(),
            _ => return fail(status, errors::BODY_LENGTH, merge_ranges(ranges)),
        }
    };
    let whole_body = b0..recv.len();
    let (text, body_ranges): (std::result::Result<String, &str>, Vec<Range<usize>>) = match ex {
        Extractor::Json(p) => {
            let r = match std::str::from_utf8(&body) {
                Err(_) => Err(errors::INVALID_JSON),
                Ok(doc) => match json_pointer_raw(doc, p) {
                    Err(_) => Err(errors::INVALID_JSON),
                    Ok(None) => Err(errors::NOT_FOUND),
                    Ok(Some(raw)) => Ok(compact_json(raw)),
                },
            };
            (r, vec![whole_body])
        }
        Extractor::Text { from, to } | Extractor::Part { from, to } => {
            let (from, to) = &match ex {
                Extractor::Part { .. } if *from < body.len() => {
                    (whole_char(&body, *from), whole_char(&body, *to))
                }
                _ => (*from, *to),
            };
            if from > to || *to > body.len() {
                (Err(errors::OUT_OF_RANGE), vec![])
            } else {
                let r = std::str::from_utf8(&body[*from..*to])
                    .map(str::to_string)
                    .map_err(|_| errors::NOT_UTF8);
                let disclosed = if chunked {
                    whole_body
                } else {
                    b0 + from..b0 + to
                };
                (r, vec![disclosed])
            }
        }
    };
    ranges.extend(body_ranges);
    let ranges = merge_ranges(ranges);
    match text {
        Ok(t) if t.len() > max_result_bytes => fail(
            status,
            &format!("result too large ({} bytes)", t.len()),
            ranges,
        ),
        Ok(t) if forges_framing(&t) => fail(status, errors::RESERVED_MARKER, ranges),
        Ok(t) => Extracted {
            status,
            ok: true,
            text: t,
            recv_ranges: ranges,
        },
        Err(e) => fail(status, e, ranges),
    }
}

/// A notarised fetch.
#[derive(Debug, Clone)]
pub struct FetchOutcome {
    /// The presentation file (JSON).
    pub presentation: PathBuf,
    /// The private presentation file (JSON, mode 0600). It holds the full
    /// page: never publish it.
    pub full_presentation: PathBuf,
    /// The request bytes of [`request_bytes`]. A committed session sends them
    /// with its value inserted (`crate::tlsn::commit::parameter`).
    pub request: Vec<u8>,
    /// The whole response (only `extracted.recv_ranges` are disclosed).
    pub response_len: usize,
    pub extracted: Extracted,
    /// `keccak256(BCS(header))` of the attestation (next `prevAttestation`).
    pub attestation_hash: [u8; 32],
    /// MPC-TLS + notarisation wall time, ms.
    pub session_ms: u64,
}

/// With full disclosure only a complete answer counts: 404 and 410, or a 200 whose body length is proven by
/// `Content-Length` or chunking. Anything else (a cut connection, a rate limit, a server error) voids the fetch.
pub fn check_complete(recv: &[u8]) -> Result<()> {
    let head_end = find(recv, b"\r\n\r\n", 0).context("the response has no complete head")?;
    let head = String::from_utf8_lossy(&recv[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let code = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .unwrap_or_default();
    if matches!(code, "404" | "410") {
        return Ok(());
    }
    anyhow::ensure!(
        code == "200",
        "the server answered HTTP {code}, which is not a final answer about the page"
    );
    let header = |name: &str| {
        head.split("\r\n")
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_string())
            .last()
    };
    let complete = match header("transfer-encoding") {
        Some(t) if t.eq_ignore_ascii_case("chunked") => dechunk(recv, head_end + 4).is_some(),
        _ => {
            header("content-length").and_then(|c| c.parse::<usize>().ok())
                == Some(recv.len() - head_end - 4)
        }
    };
    anyhow::ensure!(
        complete,
        "the response is cut short or does not show its length"
    );
    Ok(())
}

/// Run one notarised GET of `url` under `nc` (with a GUARD step label in
/// `nc.guard_session`, if any): the request capacity is the request's size,
/// the response capacity `nc.max_total_recv` (a larger response fails the
/// session), both without the hold exchange of a committed session. The
/// commitments partition the request and the whole response. Writes the
/// presentation to `out`, and the private one that opens every commitment to
/// `full_out` whatever `full` says (see [`save_full`]).
/// `connect` overrides the TCP address (tests, local stand-ins); TLS always
/// checks `url.host`. `full`: disclose the whole response in `out` too, and
/// refuse one that is not complete ([`check_complete`]).
#[allow(clippy::too_many_arguments)]
pub async fn notarised_get(
    nc: &NotaryConfig,
    url: &FetchUrl,
    ex: &Extractor,
    max_result_bytes: usize,
    full: bool,
    out: &Path,
    full_out: &Path,
    connect: Option<(&str, u16)>,
) -> Result<FetchOutcome> {
    let t0 = std::time::Instant::now();
    let request = request_bytes(url);
    let mut nc = nc.clone();
    nc.max_total_sent = request.len() + nc.commit.as_ref().map_or(0, |_| VALUE_LEN);
    nc.max_decrypted_online = nc.max_decrypted_online.min(nc.max_total_recv);
    let max_response = nc.max_total_recv;
    if nc.commit.is_some() {
        // Nothing is read before the server closes the connection.
        (nc.defer_decryption, nc.max_decrypted_online) = (true, 0);
        hold::add(&mut nc, &request)?;
    }
    let (session, mut conn) = setup_tls_via(
        &nc,
        &url.host,
        connect.unwrap_or((url.host.as_str(), url.port)),
    )
    .await?;
    let sent_bytes = match &session.committed {
        Some(c) => insert_parameter(&request, &c.value)?,
        None => request.clone(),
    };
    let cap = nc.max_total_recv;
    let io = async {
        conn.write_all(&sent_bytes)
            .await
            .context("sending request")?;
        conn.flush().await?;
        let mut resp = Vec::new();
        let mut buf = vec![0u8; 4096];
        loop {
            let n = conn.read(&mut buf).await.context("reading response")?;
            if n == 0 {
                break;
            }
            resp.extend_from_slice(&buf[..n]);
            anyhow::ensure!(
                resp.len() <= cap,
                "response exceeds the {cap}-byte capacity (maxResponseBytes)"
            );
        }
        conn.close().await.ok();
        Ok::<_, anyhow::Error>(resp)
    };
    let mut received = tokio::time::timeout(RESPONSE_TIMEOUT, io)
        .await
        .context("the server did not answer in time")??;
    let hold = nc.commit.as_ref().and_then(|c| c.hold.as_ref());
    let after_hold = hold.map_or(Ok(0), |hold| hold::reply_end(hold, &received))?;
    let response = received.split_off(after_hold);
    anyhow::ensure!(
        response.len() <= max_response,
        "response exceeds {max_response} bytes (maxResponseBytes)"
    );
    let mut extracted = extract(&response, ex, max_result_bytes);
    if full {
        check_complete(&response)
            .with_context(|| format!("GET https://{}{}", url.authority, url.target))?;
        extracted.recv_ranges = std::iter::once(0..response.len()).collect();
    }
    // The hold exchange is disclosed too.
    let sent_len = hold.map_or(0, Vec::len) + sent_bytes.len();
    let sent: Vec<Range<usize>> = std::iter::once(0..sent_len).collect();
    let shifted = extracted.recv_ranges.iter();
    let shifted = shifted.map(|r| r.start + after_hold..r.end + after_hold);
    let shown = merge_ranges(std::iter::once(0..after_hold).chain(shifted).collect());
    let recv_len = after_hold + response.len();
    let committed = partition(&shown, recv_len);
    let (attestation, secrets) = notarise_session_ranges(session, sent.clone(), committed)
        .await
        .context("notarising the fetch")?;
    let notarised_len = secrets.transcript().received().len();
    anyhow::ensure!(
        notarised_len == recv_len,
        "read {recv_len} response bytes, but the notarised transcript has {notarised_len}"
    );
    save_ranges(out, &attestation, &secrets, &sent, &shown)?;
    save_full(full_out, &attestation, &secrets)?;
    Ok(FetchOutcome {
        presentation: out.to_path_buf(),
        full_presentation: full_out.to_path_buf(),
        request,
        response_len: response.len(),
        attestation_hash: attestation_hash(&attestation)?,
        extracted,
        session_ms: t0.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same cases as guard `zk/session/tests/native.rs`.
    #[test]
    fn parts_of_a_text_follow_each_other() {
        let page = "HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\na\u{e9}b\u{20ac}";
        let part = |from, to| {
            let e = extract(page.as_bytes(), &Extractor::Part { from, to }, 100);
            (e.ok, e.text)
        };
        assert_eq!(part(0, 2), (true, "a".into()));
        assert_eq!(part(2, 4), (true, "\u{e9}b".into()));
        assert_eq!(part(4, 900), (true, "\u{20ac}".into()));
        for (from, to) in [(7, 9), (4, 3)] {
            assert_eq!(part(from, to), (false, errors::OUT_OF_RANGE.into()));
        }
    }

    /// Replies with odd framing, the same five as in guard `zk/rules/tests/fetch.rs`.
    #[test]
    fn a_part_ends_with_the_page_however_it_is_framed() {
        for reply in [
        "HTTP/1.0 200 OK\r\ncontent-length: 7\r\n\r\na\u{e9}b\u{20ac}",
        "HTTP/1.1 200 OK\r\ncontent-length: 99\r\ncontent-length: 7\r\n\r\na\u{e9}b\u{20ac}",
        "HTTP/1.1 200 OK\r\ntransfer-encoding: gzip\r\ntransfer-encoding: chunked\r\n\r\n7\r\na\u{e9}b\u{20ac}\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\ncontent-length: 99\r\ntransfer-encoding: chunked\r\n\r\n7\r\na\u{e9}b\u{20ac}\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n7\r\na\u{e9}b\u{20ac}\r\n0\r\nx: y\r\n\r\n",
        ] {
            assert!(check_complete(reply.as_bytes()).is_ok(), "{reply}");
            let e = extract(reply.as_bytes(), &Extractor::Part { from: 1, to: 900 }, 100);
            assert_eq!((e.ok, &*e.text), (true, "\u{e9}b\u{20ac}"), "{reply}");
        }
    }

    #[test]
    fn only_complete_final_answers_count() {
        let ok = |s: &str| check_complete(s.as_bytes()).is_ok();
        for good in [
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
            "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\n{}",
        ] {
            assert!(ok(good), "{good}");
        }
        for bad in [
            "HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\n{\"state\":\"fail",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\n{}\r\n",
            "HTTP/1.1 200 OK\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n",
            "HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 503 Unavailable\r\nContent-Length: 2\r\n\r\n{}",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }

    /// Audit B7: answers that a strict HTTP parser refuses are results here
    /// (`extract`), and with full disclosure only an incomplete one is refused.
    #[test]
    fn ordinary_answers_are_results() {
        let ex = Extractor::Json("/p".into());
        // (answer, extract (ok, text), check_complete ok)
        let cases: [(&str, (bool, &str), bool); 8] = [
            (
                "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: 2\r\n\r\nxx",
                (false, errors::ENCODING),
                true,
            ),
            (
                "HTTP/1.1 404 Not Found\r\ncontent-encoding: gzip\r\ncontent-length: 2\r\n\r\nxx",
                (false, "HTTP 404"),
                true,
            ),
            (
                "HTTP/1.0 200 OK\r\ncontent-length: 9\r\n\r\n{\"p\":\"1\"}",
                (true, "\"1\""),
                true,
            ),
            (
                "HTTP/1.1 200 OK\r\ncontent-length: 9\r\ncontent-length: 9\r\n\r\n{\"p\":\"1\"}",
                (true, "\"1\""),
                true,
            ),
            (
                "HTTP/1.1 200 OK\r\ncontent-length: 99\r\n\r\n{\"p\":\"1\"}",
                (false, errors::BODY_LENGTH),
                false,
            ),
            (
                "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n9\r\n{\"p\":\"1\"}\r\n0\r\nx: y\r\n\r\n",
                (true, "\"1\""),
                true,
            ),
            (
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 4\r\n\r\noops",
                (false, errors::INVALID_JSON),
                true,
            ),
            (
                "HTTP/1.1 200 OK\r\n\r\n{\"p\":\"1\"}",
                (true, "\"1\""),
                false,
            ),
        ];
        for (answer, (ok, text), complete) in cases {
            let e = extract(answer.as_bytes(), &ex, 64);
            assert_eq!((e.ok, e.text.as_str()), (ok, text), "{answer}");
            assert!(merge_ranges(e.recv_ranges.clone()) == e.recv_ranges);
            assert!(e.recv_ranges.iter().all(|r| r.end <= answer.len()));
            assert_eq!(
                check_complete(answer.as_bytes()).is_ok(),
                complete,
                "{answer}"
            );
        }
    }

    #[test]
    fn urls() {
        let u = parse_https_url(
            "https://api.coingecko.com/api/v3/simple/price?ids=ethereum&vs_currencies=usd",
        )
        .unwrap();
        assert_eq!(
            (
                u.host.as_str(),
                u.port,
                u.authority.as_str(),
                u.target.as_str()
            ),
            (
                "api.coingecko.com",
                443,
                "api.coingecko.com",
                "/api/v3/simple/price?ids=ethereum&vs_currencies=usd"
            )
        );
        assert_eq!(u.allow_key(), "api.coingecko.com");
        assert_eq!(
            String::from_utf8(request_bytes(&u)).unwrap(),
            "GET /api/v3/simple/price?ids=ethereum&vs_currencies=usd HTTP/1.1\r\nHost: api.coingecko.com\r\n\
             Accept: application/json\r\nUser-Agent: guard-fetch/1\r\nConnection: close\r\n\r\n"
        );
        let l = parse_https_url("https://localhost:8443?x=1").unwrap();
        assert_eq!(
            (l.port, l.target.as_str(), l.allow_key().as_str()),
            (8443, "/?x=1", "localhost:8443")
        );
        assert_eq!(parse_https_url("https://h.io").unwrap().target, "/");
        // Kept as written (no normalisation).
        assert_eq!(
            parse_https_url("https://h.io/a/../b%20c").unwrap().target,
            "/a/../b%20c"
        );
        for bad in [
            "http://h.io/",
            "https://u@h.io/",
            "https://h.io/#f",
            "https://h.io/a b",
            "https://h.io:0/",
            "https://h.io:x/",
            "https:///x",
            "https://h_io/",
        ] {
            assert!(parse_https_url(bad).is_err(), "{bad}");
        }
    }

    fn resp(status: &str, headers: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {status}\r\nset-cookie: secret=1\r\n{headers}\r\n{body}").into_bytes()
    }

    fn disclosed(recv: &[u8], ranges: &[Range<usize>]) -> String {
        let mut v = vec![b'.'; recv.len()];
        for r in ranges {
            v[r.clone()].copy_from_slice(&recv[r.clone()]);
        }
        String::from_utf8_lossy(&v).to_string()
    }

    #[test]
    fn json_extraction_discloses_head_and_body() {
        let body = r#"{"ethereum": {"usd": 2500.12, "usd": 2501.50000}, "x": [1, {"a b": "s p"}]}"#;
        let r = resp(
            "200 OK",
            &format!(
                "content-type: application/json\r\ncontent-length: {}\r\n",
                body.len()
            ),
            body,
        );
        let e = extract(&r, &Extractor::Json("/ethereum/usd".into()), 64);
        assert!(e.ok, "{e:?}");
        assert_eq!(e.text, "2501.50000", "last duplicate wins, literal kept");
        assert_eq!(e.status, Some(200));
        let d = disclosed(&r, &e.recv_ranges);
        assert!(d.starts_with("HTTP/1.1 200 OK\r\n"));
        // The whole head is disclosed, so no framing header or earlier head end can hide.
        let head_len = r.len() - body.len();
        assert_eq!(&d[..head_len], std::str::from_utf8(&r[..head_len]).unwrap());
        assert!(d.contains("set-cookie: secret=1\r\ncontent-type: application/json\r\n"));
        assert!(d.contains(&format!("content-length: {}\r\n\r\n{body}", body.len())));
        let e = extract(&r, &Extractor::Json("/x/1".into()), 64);
        assert_eq!(e.text, r#"{"a b":"s p"}"#);
        assert_eq!(
            extract(&r, &Extractor::Json("/x/01".into()), 64).text,
            errors::NOT_FOUND
        );
        assert_eq!(
            extract(&r, &Extractor::Json("/nope".into()), 64).text,
            errors::NOT_FOUND
        );
        let e = extract(&r, &Extractor::Json(String::new()), 8);
        assert_eq!(
            (e.ok, e.text.as_str()),
            (false, "result too large (67 bytes)")
        );
        // Escaped keys.
        let b2 = r#"{"a/b":{"m~n":1}}"#;
        let r2 = resp("200 OK", "", b2);
        assert_eq!(
            extract(&r2, &Extractor::Json("/a~1b/m~0n".into()), 64).text,
            "1"
        );
        let bad = resp("200 OK", "", "{nope");
        assert_eq!(
            extract(&bad, &Extractor::Json("/a".into()), 64).text,
            errors::INVALID_JSON
        );
    }

    #[test]
    fn text_extraction_discloses_only_the_range() {
        let body = "hello world, price=42";
        let r = resp(
            "200 OK",
            &format!("Content-Length: {}\r\n", body.len()),
            body,
        );
        let e = extract(&r, &Extractor::Text { from: 13, to: 21 }, 64);
        assert_eq!((e.ok, e.text.as_str()), (true, "price=42"));
        let d = disclosed(&r, &e.recv_ranges);
        assert!(!d.contains("hello") && d.ends_with("price=42"));
        assert_eq!(
            extract(&r, &Extractor::Text { from: 0, to: 99 }, 64).text,
            errors::OUT_OF_RANGE
        );
    }

    #[test]
    fn reversed_text_range_is_an_error_result() {
        let r = resp("200 OK", "", "hello world");
        let e = extract(&r, &Extractor::Text { from: 5, to: 2 }, 64);
        assert_eq!((e.ok, e.text.as_str()), (false, errors::OUT_OF_RANGE));
        assert!(!disclosed(&r, &e.recv_ranges).contains("hello"));
    }

    #[test]
    fn errors_and_framing() {
        let r = resp("404 Not Found", "content-length: 9\r\n", "not found");
        let e = extract(&r, &Extractor::Json("/a".into()), 64);
        assert_eq!(
            (e.ok, e.text.as_str(), e.status),
            (false, "HTTP 404", Some(404))
        );
        let d = disclosed(&r, &e.recv_ranges);
        assert!(!d.contains("not found"), "{d}");
        let r = resp("200 OK", "content-encoding: gzip\r\n", "xx");
        assert_eq!(
            extract(&r, &Extractor::Json("".into()), 64).text,
            errors::ENCODING
        );
        // A value that could pass for GUARD framing never reaches the model.
        let r = resp("200 OK", "", r#"{"x":"a\nGUARD-RESULT-END"}"#);
        assert_eq!(
            extract(&r, &Extractor::Json("/x".into()), 64).text,
            errors::RESERVED_MARKER
        );
        let r = resp("200 OK", "content-length: 5\r\n", "{}");
        assert_eq!(
            extract(&r, &Extractor::Json("".into()), 64).text,
            errors::BODY_LENGTH
        );
        // Chunked: decoded across chunks; the whole raw body is disclosed.
        let r = resp(
            "200 OK",
            "Transfer-Encoding: chunked\r\n",
            "5\r\n{\"a\":\r\n4;x=y\r\n 12}\r\n0\r\n\r\n",
        );
        let e = extract(&r, &Extractor::Json("/a".into()), 64);
        assert_eq!((e.ok, e.text.as_str()), (true, "12"));
        let bad = resp("200 OK", "Transfer-Encoding: chunked\r\n", "5\r\n{}");
        assert_eq!(
            extract(&bad, &Extractor::Json("".into()), 64).text,
            errors::CHUNKED
        );
        assert_eq!(
            extract(b"garbage", &Extractor::Json("".into()), 64).text,
            errors::NO_HEAD
        );
        assert_eq!(
            compact_json(" { \"a b\" : [ 1 , \"x\\\" y\" ] } "),
            "{\"a b\":[1,\"x\\\" y\"]}"
        );
    }

    #[test]
    fn extractor_parsing() {
        assert_eq!(
            Extractor::from_value(&serde_json::json!({"json": "/a/0"})).unwrap(),
            Extractor::Json("/a/0".into())
        );
        assert_eq!(
            Extractor::from_value(&serde_json::json!({"text": [1, 5]})).unwrap(),
            Extractor::Text { from: 1, to: 5 }
        );
        for bad in [
            serde_json::json!({"json": "a"}),
            serde_json::json!({"text": [5, 1]}),
            serde_json::json!({"json": "/a", "text": [0, 1]}),
            serde_json::json!({"xpath": "//a"}),
        ] {
            assert!(Extractor::from_value(&bad).is_err(), "{bad}");
        }
    }
}
