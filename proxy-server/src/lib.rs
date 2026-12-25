//! Attestation proxy server for AI Passport.
//!
//! This proxy server forwards HTTP requests to backend APIs while recording
//! a transcript of all request/response pairs. Clients can request an attestation
//! of the transcript at the end of their session.
//!
//! ## Usage
//!
//! The proxy accepts HTTPS connections and forwards requests based on the `Host` header.
//! To get an attestation, send a request to `/__attest` on the same connection.
//!
//! Hosts without a public address are refused, and so is the proxy itself. A
//! connection may send and receive 32 MiB in all, take 10 minutes for one request
//! and be idle for an hour. A request over the 32 MiB is answered with status 413
//! and not forwarded; what came before it can still be attested. The proxy serves
//! 256 connections at once and keeps 2 GiB for all of them: a request over that is
//! answered with status 503. A peer that reads nothing for a minute is cut off.
//!
//! "Public" is judged by the address alone. A private network that uses global
//! addresses, such as IPv6 in a cloud, needs a firewall. Bodies that are not UTF-8,
//! such as compressed ones, are attested with replacement characters.
//!
//! ## Example Flow
//!
//! ```text
//! 1. Client connects to proxy via TLS
//! 2. Client sends: POST /v1/messages, Host: api.anthropic.com
//! 3. Proxy forwards to api.anthropic.com, records request/response
//! 4. Client sends: GET /__attest, X-Censor-Headers: x-api-key
//! 5. Proxy returns JSON attestation with censored transcript
//! ```

pub mod proxy;
pub mod transcript;

pub use proxy::{run_server, ProxyConfig};
pub use transcript::{Attestation, TranscriptEntry};
