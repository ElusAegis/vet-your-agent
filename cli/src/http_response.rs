//! Strict HTTP/1.1 response framing over the received bytes of a session.
//!
//! The rules are those of the GUARD attester: exact CRLFs, unique framing
//! headers, `content-length` or `chunked` but not both, chunk sizes of 1 to 16
//! hex digits with an optional extension, a terminal chunk, no trailers and
//! no compression. A response with neither header extends to the end of the
//! stream. Malformed input is an error, never a panic.

use anyhow::{bail, ensure, Context, Result};

/// Headers that decide how a body is framed or decoded; each may occur once.
const FRAMING_HEADERS: [&str; 3] = ["content-length", "transfer-encoding", "content-encoding"];

/// How the end of a body is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Chunked,
    Length(usize),
    ToEnd,
}

/// The body of the only response in `recv`, without chunk framing.
///
/// Fails unless `recv` holds exactly one well-formed response.
pub fn response_body(recv: &[u8]) -> Result<Vec<u8>> {
    let mut bodies = response_bodies(recv)?;
    ensure!(
        bodies.len() == 1,
        "expected exactly one HTTP response, got {}",
        bodies.len()
    );
    Ok(bodies.remove(0))
}

/// The bodies of all responses in `recv`, in order, without chunk framing.
pub fn response_bodies(recv: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut bodies = Vec::new();
    let mut pos = 0;
    while pos < recv.len() {
        let (body, next) =
            parse_response(recv, pos).with_context(|| format!("HTTP response at byte {pos}"))?;
        bodies.push(body);
        pos = next;
    }
    Ok(bodies)
}

/// The status of the response that `recv` starts with, and where it ends. It
/// must show its length, or have no body because it answers a HEAD request
/// (`to_head`).
pub(crate) fn first_response(recv: &[u8], to_head: bool) -> Result<(u16, usize)> {
    let (line, pos) = take_line(recv, 0).context("status line")?;
    let status = line
        .strip_prefix(b"HTTP/1.1 ")
        .and_then(|l| std::str::from_utf8(l.get(..3)?).ok()?.parse().ok())
        .context("not an HTTP/1.1 response")?;
    if to_head {
        // Its headers are those of the body that a GET would get.
        let mut pos = pos;
        loop {
            let (line, next) = take_line(recv, pos).context("header")?;
            pos = next;
            if line.is_empty() {
                return Ok((status, pos));
            }
        }
    }
    let (framing, _) = parse_headers(recv, pos)?;
    ensure!(
        framing != Framing::ToEnd,
        "the response does not show its length"
    );
    Ok((status, parse_response(recv, 0)?.1))
}

/// Where the first request in `sent` ends.
pub(crate) fn request_end(sent: &[u8]) -> Result<usize> {
    let (_, pos) = take_line(sent, 0).context("request line")?;
    let (framing, pos) = parse_headers(sent, pos)?;
    let body = match framing {
        Framing::Length(len) => len,
        Framing::ToEnd => 0,
        Framing::Chunked => bail!("a chunked request"),
    };
    let end = pos.checked_add(body).filter(|&end| end <= sent.len());
    end.context("truncated request")
}

/// The body of the response at `start`, and where the response ends.
fn parse_response(recv: &[u8], start: usize) -> Result<(Vec<u8>, usize)> {
    let (status, pos) = take_line(recv, start).context("status line")?;
    no_bare_cr_lf(status).context("status line")?;
    ensure!(status.starts_with(b"HTTP/1.1 "), "not an HTTP/1.1 response");
    let (framing, pos) = parse_headers(recv, pos)?;
    match framing {
        Framing::Chunked => dechunk(recv, pos),
        Framing::Length(len) => {
            let end = pos.checked_add(len).context("body length overflows")?;
            let body = recv.get(pos..end).context("truncated body")?;
            Ok((body.to_vec(), end))
        }
        Framing::ToEnd => Ok((recv.get(pos..).unwrap_or_default().to_vec(), recv.len())),
    }
}

/// The header block at `pos`: the body framing it declares, and where it ends.
fn parse_headers(recv: &[u8], mut pos: usize) -> Result<(Framing, usize)> {
    let mut values: [Option<&[u8]>; FRAMING_HEADERS.len()] = [None; FRAMING_HEADERS.len()];
    loop {
        let (line, next) = take_line(recv, pos).context("header")?;
        pos = next;
        if line.is_empty() {
            return Ok((framing(values)?, pos));
        }
        let (name, value) = parse_header(line)?;
        let framing_header = FRAMING_HEADERS
            .iter()
            .position(|h| name.eq_ignore_ascii_case(h.as_bytes()));
        if let Some(i) = framing_header {
            ensure!(
                values[i].replace(value).is_none(),
                "duplicate header {}",
                FRAMING_HEADERS[i]
            );
        }
    }
}

/// Name and value of a header line, the value without leading blanks.
fn parse_header(line: &[u8]) -> Result<(&[u8], &[u8])> {
    no_bare_cr_lf(line).context("header line")?;
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .context("header without ':'")?;
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    ensure!(
        !name.is_empty() && name.iter().all(u8::is_ascii_graphic),
        "malformed header name"
    );
    let blanks = value
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count();
    Ok((name, &value[blanks..]))
}

/// The framing declared by the values of [`FRAMING_HEADERS`], in that order.
fn framing([length, transfer, content]: [Option<&[u8]>; 3]) -> Result<Framing> {
    ensure!(
        content.is_none_or(|v| v.eq_ignore_ascii_case(b"identity")),
        "compressed bodies are not supported"
    );
    match (transfer, length) {
        (Some(_), Some(_)) => bail!("both content-length and transfer-encoding"),
        (Some(v), None) if v.eq_ignore_ascii_case(b"chunked") => Ok(Framing::Chunked),
        (Some(v), None) => bail!(
            "unsupported transfer-encoding {:?}",
            String::from_utf8_lossy(v)
        ),
        (None, Some(v)) => parse_length(v).map(Framing::Length),
        (None, None) => Ok(Framing::ToEnd),
    }
}

/// The chunked body at `pos`, joined, and where its terminal chunk ends.
fn dechunk(recv: &[u8], mut pos: usize) -> Result<(Vec<u8>, usize)> {
    let mut body = Vec::new();
    loop {
        let (line, start) = take_line(recv, pos).context("chunk size")?;
        let size = parse_chunk_size(line)?;
        let end = start.checked_add(size).context("chunk size overflows")?;
        let next = end.checked_add(2).context("chunk size overflows")?;
        let data = recv.get(start..end).context("truncated chunk")?;
        ensure!(
            recv.get(end..next) == Some(b"\r\n"),
            "chunk not followed by CRLF"
        );
        if size == 0 {
            return Ok((body, next));
        }
        body.extend_from_slice(data);
        pos = next;
    }
}

/// The line at `pos` without its CRLF, and where the next line starts.
fn take_line(recv: &[u8], pos: usize) -> Result<(&[u8], usize)> {
    let rest = recv.get(pos..).unwrap_or_default();
    let len = rest
        .windows(2)
        .position(|w| w == b"\r\n")
        .context("line is not terminated by CRLF")?;
    Ok((&rest[..len], pos + len + 2))
}

fn no_bare_cr_lf(line: &[u8]) -> Result<()> {
    ensure!(
        !line.iter().any(|&b| b == b'\r' || b == b'\n'),
        "bare CR or LF"
    );
    Ok(())
}

/// Decimal digits only, no sign.
fn parse_length(value: &[u8]) -> Result<usize> {
    let digits = std::str::from_utf8(value)
        .context("bad content-length")?
        .trim();
    ensure!(
        (1..=19).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()),
        "bad content-length {digits:?}"
    );
    digits.parse().context("bad content-length")
}

/// 1 to 16 hex digits, optionally followed by `;` and an extension.
fn parse_chunk_size(line: &[u8]) -> Result<usize> {
    let line = std::str::from_utf8(line).context("chunk size is not UTF-8")?;
    let size = line.split(';').next().unwrap_or_default().trim();
    ensure!(
        (1..=16).contains(&size.len()) && size.bytes().all(|b| b.is_ascii_hexdigit()),
        "bad chunk size {size:?}"
    );
    usize::from_str_radix(size, 16).context("bad chunk size")
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHUNKED: &str = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";

    fn chunked(body: &str) -> Vec<u8> {
        format!("{CHUNKED}{body}").into_bytes()
    }

    #[test]
    fn joins_chunks() {
        let recv = chunked("3\r\nabc\r\n2;x=y\r\nde\r\n00A\r\n0123456789\r\n0\r\n\r\n");
        assert_eq!(response_body(&recv).unwrap(), b"abcde0123456789");
        assert_eq!(response_body(&chunked("0\r\n\r\n")).unwrap(), b"");
        let data_with_crlf = chunked("6\r\na\r\n0\r\n\r\n0\r\n\r\n");
        assert_eq!(response_body(&data_with_crlf).unwrap(), b"a\r\n0\r\n");
    }

    #[test]
    fn reads_unchunked_bodies() {
        let length = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(response_body(length).unwrap(), b"{}");
        let to_end = b"HTTP/1.1 200 OK\r\na: b\r\n\r\nrest";
        assert_eq!(response_body(to_end).unwrap(), b"rest");
    }

    #[test]
    fn needs_exactly_one_response() {
        let one = chunked("1\r\na\r\n0\r\n\r\n");
        let two = [&one[..], b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\nb"].concat();
        assert_eq!(
            response_bodies(&two).unwrap(),
            [b"a".to_vec(), b"b".to_vec()]
        );
        assert!(response_body(&two).is_err());
        assert!(response_body(b"").is_err());
        assert!(response_body(&[&one[..], b"x"].concat()).is_err());
    }

    #[test]
    fn rejects_malformed_chunks() {
        for body in [
            "",
            "0",
            "0\r\n",
            "0\r\n\r",
            "2\r\nab\r\n",
            "2\r\nabc\r\n0\r\n\r\n",
            "3\r\nab\r\n0\r\n\r\n",
            "2\nab\n0\n\n",
            "\r\nab\r\n0\r\n\r\n",
            ";x\r\nab\r\n0\r\n\r\n",
            "+2\r\nab\r\n0\r\n\r\n",
            "0x2\r\nab\r\n0\r\n\r\n",
            "g\r\nab\r\n0\r\n\r\n",
            "00000000000000002\r\nab\r\n0\r\n\r\n",
            "ffffffffffffffff\r\nab\r\n0\r\n\r\n",
            "fffffffffffffffe\r\nab\r\n0\r\n\r\n",
            "7fffffffffffffff\r\nab\r\n0\r\n\r\n",
            "2\r\nab\r\n0\r\ntrailer: x\r\n\r\n",
        ] {
            assert!(response_body(&chunked(body)).is_err(), "{body:?}");
        }
    }

    #[test]
    fn rejects_ambiguous_headers() {
        for headers in [
            "transfer-encoding: chunked\r\ncontent-length: 5",
            "content-length: 5\r\nTransfer-Encoding: chunked",
            "transfer-encoding: chunked\r\ntransfer-encoding: chunked",
            "transfer-encoding: gzip, chunked",
            "content-encoding: gzip\r\ntransfer-encoding: chunked",
            "x: a\ntransfer-encoding: chunked",
            "transfer-encoding : chunked",
            "no colon",
            "content-length: 18446744073709551615",
            "content-length: +5",
            "content-length: 6",
        ] {
            let recv = format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\n0\r\n\r\n");
            assert!(response_body(recv.as_bytes()).is_err(), "{headers:?}");
        }
    }

    #[test]
    fn mutated_input_never_panics() {
        let seed = chunked("3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n");
        let alphabet = b"\r\n:;0123456789abcdefF x\t\0\xff";
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut random = move |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % bound as u64) as usize
        };
        for _ in 0..20_000 {
            let mut recv = seed.clone();
            for _ in 0..=random(5) {
                let at = random(recv.len());
                match random(4) {
                    0 => recv[at] = alphabet[random(alphabet.len())],
                    1 => recv.insert(at, alphabet[random(alphabet.len())]),
                    2 => recv.truncate(at + 1),
                    _ => drop(recv.splice(at..at, *b"ffffffffffffffff")),
                }
            }
            let _ = response_bodies(&recv);
        }
    }
}
