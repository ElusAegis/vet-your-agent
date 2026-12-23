//! The hold request (guard `docs/SESSIONS.md` section 3): servers close a
//! connection that says nothing while it waits for the block after its
//! commitment, but not one that has had a reply. So such a connection first
//! carries one harmless request, fixed to the byte by the one that follows.
//!
//! Its reply is not read when it comes: nothing is decrypted before the
//! connection is over, and then both replies are there. [`AfterHold`] keeps
//! the first one from the HTTP client, [`strip`] takes the exchange out of a
//! presentation.

use super::find;
use crate::config::notary::NotaryConfig;
use crate::http_response::{first_response, request_end};
use crate::verify::PresentationSummary;
use anyhow::{ensure, Context as _, Result};
use futures::{AsyncRead, AsyncWrite};
use serde_json::{json, Value};
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

/// Room for the reply. Heads with a content security policy pass 1 KB.
pub const MAX_REPLY: usize = 4096;

/// The hold request that goes before `next`, with or without its value.
pub fn request(next: &[u8]) -> Result<Vec<u8>> {
    request_with(next, "Hello")
}

/// The request that names the page connection of `commitment` on the model
/// connection of a run (guard `docs/SESSIONS.md` section 9): the hold request
/// of `model_call`, with the commitment as its message.
pub(super) fn announcement(model_call: &[u8], commitment: &[u8; 32]) -> Result<Vec<u8>> {
    ensure!(model_call.starts_with(b"POST "), "not a model call");
    request_with(model_call, &hex::encode(commitment))
}

fn request_with(next: &[u8], message: &str) -> Result<Vec<u8>> {
    let end = find(next, b"\r\n\r\n").context("the request has no head")?;
    let head = std::str::from_utf8(&next[..end])?;
    let (first, headers) = head.split_once("\r\n").context("no header")?;
    let headers = headers
        .split("\r\n")
        .filter(|l| !l.eq_ignore_ascii_case("connection: close"));
    let Some(path) = first.strip_prefix("POST ") else {
        let lines: Vec<_> = std::iter::once("HEAD / HTTP/1.1").chain(headers).collect();
        return Ok((lines.join("\r\n") + "\r\n\r\n").into_bytes());
    };
    let path = path.strip_suffix(" HTTP/1.1").context("not HTTP/1.1")?;
    let next: Value = serde_json::from_slice(&next[end + 4..]).context("the request's body")?;
    let messages = json!([{"content": message, "role": "user"}]);
    let body = json!({"messages": messages, "model": next["model"]}).to_string();
    let mut request = format!("POST {path}/count_tokens HTTP/1.1\r\n");
    for line in headers {
        match line.starts_with("content-length: ") {
            true => request += &format!("content-length: {}", body.len()),
            false => request += line,
        }
        request += "\r\n";
    }
    Ok((request + "\r\n" + &body).into_bytes())
}

/// Gives the session its hold request and the room for it, if the source of
/// its random value needs one. `next` is the request that follows. A page of a
/// run has none: its request leaves right after the announcement.
pub fn add(nc: &mut NotaryConfig, next: &[u8]) -> Result<()> {
    if let Some(c) = &mut nc.commit {
        if c.run.is_none() && c.committer.source.random().from_next_block() {
            let hold = request(next)?;
            nc.max_total_sent += hold.len();
            nc.max_total_recv += MAX_REPLY;
            c.hold = Some(hold);
        }
    }
    Ok(())
}

/// Where the reply to `hold` ends in `received`. An error unless it is
/// complete: a 200 of the model API, any final head of a page's server.
pub fn reply_end(hold: &[u8], received: &[u8]) -> Result<usize> {
    let to_head = hold.starts_with(b"HEAD ");
    let (status, end) =
        first_response(received, to_head).context("the reply to the hold request")?;
    ensure!(
        status == 200 || to_head && status > 200,
        "the hold request was answered with HTTP {status}"
    );
    Ok(end)
}

/// Checks the hold exchange at the start of `sum` and takes it out, so that
/// everything after sees one request and its reply.
pub fn strip(sum: &mut PresentationSummary) -> Result<()> {
    let sent = request_end(&sum.sent)?;
    // Hidden bytes are zeros here, so both requests hide the same: the API key.
    ensure!(
        sum.sent[..sent] == request(&sum.sent[sent..])?,
        "the first request is not the hold request of the second"
    );
    let received = reply_end(&sum.sent[..sent], &sum.recv)?;
    let shown = sum.recv_disclosed.first();
    ensure!(
        shown.is_some_and(|r| r.start == 0 && r.end >= received),
        "the reply to the hold request is not disclosed"
    );
    sum.sent.drain(..sent);
    sum.recv.drain(..received);
    cut(&mut sum.sent_disclosed, sent);
    cut(&mut sum.recv_disclosed, received);
    Ok(())
}

/// `ranges` of what is left without the first `n` bytes.
pub(super) fn cut(ranges: &mut Vec<Range<usize>>, n: usize) {
    for r in ranges.iter_mut() {
        *r = r.start.saturating_sub(n)..r.end.saturating_sub(n);
    }
    ranges.retain(|r| !r.is_empty());
}

/// A connection whose reader does not see the reply to the hold request.
pub struct AfterHold<T> {
    io: T,
    /// Until its reply has been taken out.
    hold: Option<Vec<u8>>,
    buffer: Vec<u8>,
}

impl<T> AfterHold<T> {
    pub fn new(io: T, hold: Option<Vec<u8>>) -> Self {
        Self {
            io,
            hold,
            buffer: Vec::new(),
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for AfterHold<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while let Some(hold) = &this.hold {
            let mut part = [0; 4096];
            let n = ready!(Pin::new(&mut this.io).poll_read(cx, &mut part))?;
            this.buffer.extend_from_slice(&part[..n]);
            match reply_end(hold, &this.buffer) {
                Ok(end) => {
                    this.buffer.drain(..end);
                    this.hold = None;
                }
                // More may come.
                Err(_) if n > 0 => {}
                Err(e) => return Poll::Ready(Err(io::Error::other(format!("{e:#}")))),
            }
        }
        if this.buffer.is_empty() {
            return Pin::new(&mut this.io).poll_read(cx, buf);
        }
        let n = buf.len().min(this.buffer.len());
        buf[..n].copy_from_slice(&this.buffer[..n]);
        this.buffer.drain(..n);
        Poll::Ready(Ok(n))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for AfterHold<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_close(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlsn::commit::insert_parameter;
    use futures::{io::Cursor, AsyncReadExt};

    const MODEL: &str = "POST /v1/messages HTTP/1.1\r\nhost: api.anthropic.com\r\naccept-encoding: identity\r\n\
        connection: close\r\ncontent-type: application/json\r\nx-api-key: secret\r\n\
        anthropic-version: 2023-06-01\r\ncontent-length: 42\r\n\r\n{\"max_tokens\":9,\"messages\":[],\"model\":\"m\"}";
    const MODEL_HOLD: &str =
        "POST /v1/messages/count_tokens HTTP/1.1\r\nhost: api.anthropic.com\r\n\
        accept-encoding: identity\r\ncontent-type: application/json\r\nx-api-key: secret\r\n\
        anthropic-version: 2023-06-01\r\ncontent-length: 60\r\n\r\n\
        {\"messages\":[{\"content\":\"Hello\",\"role\":\"user\"}],\"model\":\"m\"}";
    const PAGE: &str = "GET /a?b=c HTTP/1.1\r\nHost: h:8443\r\nAccept: application/json\r\n\
        User-Agent: guard-fetch/1\r\nConnection: close\r\n\r\n";
    const PAGE_HOLD: &str = "HEAD / HTTP/1.1\r\nHost: h:8443\r\nAccept: application/json\r\n\
        User-Agent: guard-fetch/1\r\n\r\n";
    const COUNT: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";
    const CHUNKED: &str =
        "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
    /// A reply to a HEAD names the length of a body that it does not have.
    const HEAD: &str = "HTTP/1.1 405 No\r\ncontent-length: 7\r\ncontent-encoding: gzip\r\n\r\n";
    const REPLY: &str = "HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nyes";

    #[test]
    fn hold_requests_are_exact() {
        let hold = request(MODEL.as_bytes()).unwrap();
        assert_eq!(String::from_utf8(hold).unwrap(), MODEL_HOLD);
        for page in [
            PAGE.as_bytes().to_vec(),
            insert_parameter(PAGE.as_bytes(), &[7; 32]).unwrap(),
        ] {
            let hold = request(&page).unwrap();
            assert_eq!(String::from_utf8(hold).unwrap(), PAGE_HOLD);
        }
        assert!(request(b"").is_err());
        let announced = announcement(MODEL.as_bytes(), &[0xab; 32]).unwrap();
        let expected = MODEL_HOLD
            .replace("Hello", &"ab".repeat(32))
            .replace("content-length: 60", "content-length: 119");
        assert_eq!(String::from_utf8(announced).unwrap(), expected);
        assert!(announcement(PAGE.as_bytes(), &[0xab; 32]).is_err());
        // The vectors of the SP1 program.
        let vectors: Value =
            serde_json::from_str(include_str!("../../../fixtures/session-v3.json")).unwrap();
        for v in ["model", "page"].map(|k| &vectors[k]) {
            for next in ["pinned", "request"] {
                let hold = request(v[next].as_str().unwrap().as_bytes()).unwrap();
                assert_eq!(String::from_utf8(hold).unwrap(), v["holdRequest"]);
            }
        }
    }

    async fn read(hold: &str, received: &str, size: usize) -> io::Result<String> {
        let io = Cursor::new(received.as_bytes().to_vec());
        let mut io = AfterHold::new(io, Some(hold.into()));
        let (mut all, mut buf) = (Vec::new(), vec![0; size]);
        loop {
            match io.read(&mut buf).await? {
                0 => return Ok(String::from_utf8(all).unwrap()),
                n => all.extend_from_slice(&buf[..n]),
            }
        }
    }

    #[tokio::test]
    async fn reader_skips_exactly_the_first_reply() {
        for (hold, first) in [
            (MODEL_HOLD, COUNT),
            (MODEL_HOLD, CHUNKED),
            (PAGE_HOLD, HEAD),
        ] {
            for size in [1, 7, 9000] {
                let received = format!("{first}{REPLY}");
                assert_eq!(read(hold, &received, size).await.unwrap(), REPLY);
            }
            assert_eq!(read(hold, first, 64).await.unwrap(), "");
        }
        let busy = COUNT.replace("200 OK", "429 Too Many Requests");
        let hint = COUNT.replace("200 OK", "103 Early Hints");
        let endless = COUNT.replace("content-length: 2", "a: b");
        for (hold, first, why) in [
            (MODEL_HOLD, busy.as_str(), "HTTP 429"),
            (MODEL_HOLD, &endless, "does not show its length"),
            (PAGE_HOLD, &hint, "HTTP 103"),
        ] {
            let e = read(hold, &format!("{first}{REPLY}"), 64).await;
            assert!(e.unwrap_err().to_string().contains(why), "{why}");
        }
        let cut = read(MODEL_HOLD, &COUNT[..COUNT.len() - 1], 64).await;
        assert!(cut.is_err());
    }

    /// A presentation of both exchanges that hides the `hidden` ranges.
    fn summary(sent: &str, recv: &str, hidden: &[Range<usize>]) -> PresentationSummary {
        let mut bytes = sent.as_bytes().to_vec();
        let mut shown = Vec::new();
        let mut at = 0;
        for r in hidden {
            bytes[r.clone()].fill(0);
            shown.push(at..r.start);
            at = r.end;
        }
        shown.push(at..sent.len());
        PresentationSummary {
            notary_key: vec![],
            signature_alg: String::new(),
            server_name: String::new(),
            time: 0,
            sent: bytes,
            recv: recv.as_bytes().to_vec(),
            sent_disclosed: shown,
            recv_disclosed: std::iter::once(0..recv.len()).collect(),
            guard_sessions: vec![],
            guard_steps: vec![],
            client_random: None,
            handshake: None,
            attestation_hash: [0; 32],
        }
    }

    #[test]
    fn strip_leaves_the_real_exchange() {
        let both = format!("{MODEL_HOLD}{MODEL}");
        let recv = format!("{COUNT}{REPLY}");
        let first = both.find("secret").unwrap();
        let second = both.rfind("secret").unwrap();
        let keys = [first..first + 6, second..second + 6];
        let mut sum = summary(&both, &recv, &keys);
        strip(&mut sum).unwrap();
        assert_eq!(sum.sent, MODEL.replace("secret", "\0\0\0\0\0\0").as_bytes());
        assert_eq!(sum.recv, REPLY.as_bytes());
        let key = MODEL.find("secret").unwrap();
        assert_eq!(sum.sent_disclosed, [0..key, key + 6..MODEL.len()]);
        assert_eq!(sum.recv_disclosed, std::slice::from_ref(&(0..REPLY.len())));

        // The key hidden in one request only, or more than the key in one.
        for hidden in [
            &keys[..1],
            &keys[1..],
            &[first - 1..first + 6, keys[1].clone()],
        ] {
            assert!(strip(&mut summary(&both, &recv, hidden)).is_err());
        }
        let mut hides_reply = summary(&both, &recv, &keys);
        hides_reply.recv_disclosed[0].start = 1;
        assert!(strip(&mut hides_reply).is_err());
        for (sent, recv) in [
            (MODEL.to_string(), REPLY.to_string()),
            (both.replace("Hello", "Hallo"), recv.clone()),
            (both.replace("/count_tokens", ""), recv.clone()),
            (both.clone(), recv.replacen("200", "429", 1)),
        ] {
            assert!(strip(&mut summary(&sent, &recv, &[])).is_err());
        }

        let page = format!("{PAGE_HOLD}{PAGE}");
        let mut sum = summary(&page, &format!("{HEAD}{REPLY}"), &[]);
        strip(&mut sum).unwrap();
        assert_eq!(sum.sent, PAGE.as_bytes());
        assert_eq!(sum.recv, REPLY.as_bytes());
    }
}
