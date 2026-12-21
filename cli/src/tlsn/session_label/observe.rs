//! GUARD trace v1 oracle observations (guard `docs/TRACE.md` sections 2, 4
//! and 8): the witness side of an `oracle` step, shared with the agent.
//!
//! A witness answers `POST /observe {"chainId", "account", "slot", "step",
//! "name", "source"}`: it fetches `source` (`GET <url>#<json-pointer>*<scale>`)
//! only if the URL starts with one of its allowed prefixes, takes the JSON
//! number at the pointer, multiplies it by `scale` (a power of ten),
//! truncates towards zero to `int256`, and signs the EIP-712
//!
//! ```text
//! ToolObservation(address account,uint64 slot,uint32 step,bytes32 toolId,bytes32 inputHash,int256 value,uint64 observedAt)
//! domain {name: "GUARD Trace", version: "1", chainId}   (no verifyingContract)
//! toolId = keccak256(bytes(name)), inputHash = keccak256(bytes(source))
//! ```
//!
//! It signs **at most one** observation per `(chainId, account, slot, step)`:
//! the observation is appended to an fsync'ed log before it is returned, and
//! a repeat request returns the stored one unchanged (no value shopping).
//!
//! Numbers: the JSON number is taken in its shortest round-trip decimal form
//! (`serde_json`'s `Display`; exact for integers and for decimals with up to
//! 15 significant digits, as an API writes them) and scaled with exact
//! decimal arithmetic, never through a float product.

use super::{hex0x, keccak256, parse_address, recover, unix_now, ChainView, SessionSigner};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

pub const TRACE_DOMAIN_NAME: &str = "GUARD Trace";
pub const TRACE_DOMAIN_VERSION: &str = "1";
pub const OBSERVATION_TYPE: &str = "ToolObservation(address account,uint64 slot,uint32 step,bytes32 toolId,bytes32 inputHash,int256 value,uint64 observedAt)";
const DOMAIN_TYPE: &str = "EIP712Domain(string name,string version,uint256 chainId)";

/// Largest `/observe` request body the witness reads.
pub const MAX_OBSERVE_REQUEST_BYTES: usize = 4096;
/// Largest source document the witness fetches.
pub const MAX_SOURCE_BYTES: usize = 256 * 1024;
/// Timeout of one source fetch (below guard-witness's 10 s request timeout).
pub const SOURCE_TIMEOUT: Duration = Duration::from_secs(8);
/// Longest tool name / source string accepted.
pub const MAX_NAME_BYTES: usize = 128;
pub const MAX_SOURCE_STRING_BYTES: usize = 2048;
/// Largest power of ten a source may scale by.
pub const MAX_SCALE_EXP: u32 = 77;

// ================================================================ int256

/// A two's complement `int256` (big-endian), as signed in observations and
/// printed as a decimal string in JSON.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Int256(pub [u8; 32]);

impl Int256 {
    pub const ZERO: Int256 = Int256([0; 32]);

    pub fn is_negative(&self) -> bool {
        self.0[0] & 0x80 != 0
    }

    /// `|self|` as a big-endian 256-bit unsigned magnitude.
    pub fn magnitude(&self) -> [u8; 32] {
        if self.is_negative() {
            negate(&self.0)
        } else {
            self.0
        }
    }

    pub fn from_i128(v: i128) -> Self {
        let mut w = if v < 0 { [0xff; 32] } else { [0; 32] };
        w[16..].copy_from_slice(&v.to_be_bytes());
        Self(w)
    }

    /// From a sign and a magnitude; fails outside `[-2^255, 2^255 - 1]`.
    pub fn from_sign_magnitude(negative: bool, mag: &[u8; 32]) -> Result<Self> {
        let zero = mag.iter().all(|&b| b == 0);
        if zero {
            return Ok(Self::ZERO);
        }
        if negative {
            // |v| <= 2^255
            let min = {
                let mut m = [0u8; 32];
                m[0] = 0x80;
                m
            };
            if mag.as_slice() > min.as_slice() {
                bail!("value below int256 minimum");
            }
            Ok(Self(negate(mag)))
        } else {
            if mag[0] & 0x80 != 0 {
                bail!("value above int256 maximum");
            }
            Ok(Self(*mag))
        }
    }

    /// Parse `-?[0-9]+`.
    pub fn from_dec(s: &str) -> Result<Self> {
        let t = s.trim();
        let (neg, digits) = match t.strip_prefix('-') {
            Some(d) => (true, d),
            None => (false, t),
        };
        let mag = dec_to_u256(digits).with_context(|| format!("int256 '{s}'"))?;
        Self::from_sign_magnitude(neg, &mag).with_context(|| format!("int256 '{s}'"))
    }

    pub fn to_dec(&self) -> String {
        let m = u256_to_dec(&self.magnitude());
        if self.is_negative() {
            format!("-{m}")
        } else {
            m
        }
    }
}

impl Ord for Int256 {
    fn cmp(&self, o: &Self) -> Ordering {
        let mut a = self.0;
        let mut b = o.0;
        a[0] ^= 0x80;
        b[0] ^= 0x80;
        a.cmp(&b)
    }
}

impl PartialOrd for Int256 {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl std::fmt::Display for Int256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_dec())
    }
}

impl Serialize for Int256 {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_dec())
    }
}

impl<'de> Deserialize<'de> for Int256 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Int256::from_dec(&s).map_err(serde::de::Error::custom)
    }
}

/// Two's complement negation of a 256-bit big-endian word.
fn negate(w: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 1u16;
    for i in (0..32).rev() {
        let v = (!w[i]) as u16 + carry;
        out[i] = v as u8;
        carry = v >> 8;
    }
    out
}

/// Decimal digits to a 256-bit big-endian word (fails on overflow).
pub fn dec_to_u256(digits: &str) -> Result<[u8; 32]> {
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        bail!("expected decimal digits, got '{digits}'");
    }
    let mut w = [0u8; 32];
    for d in digits.bytes().map(|c| (c - b'0') as u32) {
        let mut carry = d;
        for byte in w.iter_mut().rev() {
            let v = (*byte as u32) * 10 + carry;
            *byte = (v & 0xff) as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            bail!("'{digits}' does not fit in 256 bits");
        }
    }
    Ok(w)
}

/// A 256-bit big-endian word as decimal.
pub fn u256_to_dec(w: &[u8; 32]) -> String {
    let mut n = *w;
    let mut digits = Vec::new();
    loop {
        let mut rem = 0u32;
        for b in n.iter_mut() {
            let v = (rem << 8) | *b as u32;
            *b = (v / 10) as u8;
            rem = v % 10;
        }
        digits.push(b'0' + rem as u8);
        if n.iter().all(|&b| b == 0) {
            break;
        }
    }
    digits.reverse();
    String::from_utf8(digits).expect("ascii")
}

// ================================================================ EIP-712

fn u64_word(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn addr_word(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

/// The trace domain separator `{name: "GUARD Trace", version: "1", chainId}`.
pub fn trace_domain_separator(chain_id: u64) -> [u8; 32] {
    let mut enc = Vec::with_capacity(128);
    enc.extend_from_slice(&keccak256(DOMAIN_TYPE.as_bytes()));
    enc.extend_from_slice(&keccak256(TRACE_DOMAIN_NAME.as_bytes()));
    enc.extend_from_slice(&keccak256(TRACE_DOMAIN_VERSION.as_bytes()));
    enc.extend_from_slice(&u64_word(chain_id));
    keccak256(&enc)
}

/// The EIP-712 digest a witness signs for one observation
/// (`TraceVerifier.hashObservation`).
#[allow(clippy::too_many_arguments)]
pub fn observation_digest(
    chain_id: u64,
    account: &[u8; 20],
    slot: u64,
    step: u32,
    tool_id: &[u8; 32],
    input_hash: &[u8; 32],
    value: &Int256,
    observed_at: u64,
) -> [u8; 32] {
    let mut enc = Vec::with_capacity(8 * 32);
    enc.extend_from_slice(&keccak256(OBSERVATION_TYPE.as_bytes()));
    enc.extend_from_slice(&addr_word(account));
    enc.extend_from_slice(&u64_word(slot));
    enc.extend_from_slice(&u64_word(step as u64));
    enc.extend_from_slice(tool_id);
    enc.extend_from_slice(input_hash);
    enc.extend_from_slice(&value.0);
    enc.extend_from_slice(&u64_word(observed_at));
    let struct_hash = keccak256(&enc);
    let mut m = Vec::with_capacity(66);
    m.extend_from_slice(b"\x19\x01");
    m.extend_from_slice(&trace_domain_separator(chain_id));
    m.extend_from_slice(&struct_hash);
    keccak256(&m)
}

// ================================================================ source

/// A parsed oracle `source`: `GET <url>#<json-pointer>*<scale>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleSource {
    pub url: String,
    /// RFC 6901 pointer ("" = the whole document).
    pub pointer: String,
    /// `scale = 10^scale_exp`.
    pub scale_exp: u32,
}

impl std::str::FromStr for OracleSource {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let rest = s
            .strip_prefix("GET ")
            .with_context(|| format!("oracle source '{s}' must start with 'GET '"))?;
        let (url, frag) = rest.split_once('#').with_context(|| {
            format!("oracle source '{s}': expected <url>#<json-pointer>*<scale>")
        })?;
        let (pointer, scale) = frag
            .rsplit_once('*')
            .with_context(|| format!("oracle source '{s}': expected #<json-pointer>*<scale>"))?;
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            bail!("oracle source '{s}': the URL must be http(s)");
        }
        if url.chars().any(|c| c.is_whitespace()) {
            bail!("oracle source '{s}': the URL contains whitespace");
        }
        if !(pointer.is_empty() || pointer.starts_with('/')) {
            bail!("oracle source '{s}': the JSON pointer must be empty or start with '/'");
        }
        Ok(Self {
            url: url.to_string(),
            pointer: pointer.to_string(),
            scale_exp: parse_scale(scale).with_context(|| format!("oracle source '{s}'"))?,
        })
    }
}

/// `1e<N>` or a decimal power of ten (`1`, `10`, `100`, ...).
pub fn parse_scale(s: &str) -> Result<u32> {
    let e = if let Some(n) = s.strip_prefix("1e").or_else(|| s.strip_prefix("1E")) {
        if n.is_empty() || !n.bytes().all(|c| c.is_ascii_digit()) {
            bail!("scale '{s}' is not a power of ten");
        }
        n.parse::<u32>()
            .map_err(|_| anyhow!("scale '{s}' too large"))?
    } else if let Some(z) = s.strip_prefix('1') {
        if !z.bytes().all(|c| c == b'0') {
            bail!("scale '{s}' is not a power of ten");
        }
        z.len() as u32
    } else {
        bail!("scale '{s}' is not a power of ten (1e<N> or 1, 10, 100, ...)");
    };
    if e > MAX_SCALE_EXP {
        bail!("scale 1e{e} is above 1e{MAX_SCALE_EXP}");
    }
    Ok(e)
}

/// `trunc(n * 10^exp)` as `int256`, with exact decimal arithmetic on `n`'s
/// shortest round-trip decimal form.
pub fn scale_number(n: &serde_json::Number, exp: u32) -> Result<Int256> {
    scale_decimal(&n.to_string(), exp)
}

/// `trunc(x * 10^exp)` for a JSON-style decimal `x` (`-?d+(.d+)?([eE][+-]?d+)?`).
pub fn scale_decimal(text: &str, exp: u32) -> Result<Int256> {
    let (neg, t) = match text.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, text),
    };
    let (mant, e10) = match t.find(['e', 'E']) {
        Some(i) => (
            &t[..i],
            t[i + 1..]
                .trim_start_matches('+')
                .parse::<i64>()
                .with_context(|| format!("number '{text}'"))?,
        ),
        None => (t, 0),
    };
    let (int_part, frac_part) = mant.split_once('.').unwrap_or((mant, ""));
    if int_part.is_empty()
        || !int_part.bytes().all(|c| c.is_ascii_digit())
        || !frac_part.bytes().all(|c| c.is_ascii_digit())
    {
        bail!("number '{text}' is not a plain decimal");
    }
    let digits = format!("{int_part}{frac_part}");
    // value = digits * 10^(e10 - frac_len + exp)
    let shift = e10 - frac_part.len() as i64 + exp as i64;
    let digits = digits.trim_start_matches('0');
    let scaled: String = if shift >= 0 {
        if digits.is_empty() {
            String::new()
        } else {
            if digits.len() as i64 + shift > 80 {
                bail!("number '{text}' * 1e{exp} does not fit int256");
            }
            format!("{digits}{}", "0".repeat(shift as usize))
        }
    } else {
        let cut = (-shift) as usize;
        if cut >= digits.len() {
            String::new()
        } else {
            digits[..digits.len() - cut].to_string()
        }
    };
    if scaled.is_empty() {
        return Ok(Int256::ZERO);
    }
    if scaled.len() > 78 {
        bail!("number '{text}' * 1e{exp} does not fit int256");
    }
    let mag = dec_to_u256(&scaled).with_context(|| format!("number '{text}' * 1e{exp}"))?;
    Int256::from_sign_magnitude(neg, &mag)
        .with_context(|| format!("number '{text}' * 1e{exp} does not fit int256"))
}

/// Is `url` under `prefix`? A prefix that ends at a host or path segment
/// boundary must be followed by `/`, `?`, `#` or the end, so that
/// `https://api.example.org` does not allow `https://api.example.org.evil/`.
pub fn url_allowed(url: &str, prefix: &str) -> bool {
    if prefix.is_empty() || !url.starts_with(prefix) {
        return false;
    }
    if prefix.ends_with(['/', '?', '&', '=']) {
        return true;
    }
    matches!(
        url[prefix.len()..].chars().next(),
        None | Some('/' | '?' | '#')
    )
}

/// Fetch `src` and return the scaled value.
pub async fn fetch_source(http: &reqwest::Client, src: &OracleSource) -> Result<Int256> {
    let mut resp = http
        .get(&src.url)
        .send()
        .await
        .with_context(|| format!("GET {}", src.url))?;
    if !resp.status().is_success() {
        bail!("GET {}: HTTP {}", src.url, resp.status());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("GET {}", src.url))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_SOURCE_BYTES {
            bail!("GET {}: body larger than {MAX_SOURCE_BYTES} bytes", src.url);
        }
    }
    value_at(&body, src)
}

/// The scaled number at `src.pointer` in the JSON document `body`.
pub fn value_at(body: &[u8], src: &OracleSource) -> Result<Int256> {
    let doc: serde_json::Value =
        serde_json::from_slice(body).with_context(|| format!("{}: not JSON", src.url))?;
    let v = doc
        .pointer(&src.pointer)
        .with_context(|| format!("{}: nothing at JSON pointer '{}'", src.url, src.pointer))?;
    let n = v.as_number().with_context(|| {
        format!(
            "{}: the value at '{}' is not a JSON number ({v})",
            src.url, src.pointer
        )
    })?;
    scale_number(n, src.scale_exp)
}

// ================================================================ wire types

pub(crate) mod addr_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(a: &[u8; 20], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::hex0x(a))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 20], D::Error> {
        let s = String::deserialize(d)?;
        super::parse_address(&s).map_err(serde::de::Error::custom)
    }
}

mod b32_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(a: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::hex0x(a))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let mut out = [0u8; 32];
        hex::decode_to_slice(s.trim_start_matches("0x"), &mut out)
            .map_err(serde::de::Error::custom)?;
        Ok(out)
    }
}

/// `POST /observe` body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObserveRequest {
    pub chain_id: u64,
    #[serde(with = "addr_hex")]
    pub account: [u8; 20],
    pub slot: u64,
    /// 1-based step index in the trace.
    pub step: u32,
    /// The AID tool name (`toolId = keccak256(name)`).
    pub name: String,
    /// The AID oracle source (`inputHash = keccak256(source)`).
    pub source: String,
}

impl ObserveRequest {
    pub fn tool_id(&self) -> [u8; 32] {
        keccak256(self.name.as_bytes())
    }

    pub fn input_hash(&self) -> [u8; 32] {
        keccak256(self.source.as_bytes())
    }

    fn key(&self) -> ObsKey {
        (self.chain_id, self.account, self.slot, self.step)
    }
}

/// `POST /observe` answer: one signed observation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    #[serde(with = "addr_hex")]
    pub witness: [u8; 20],
    pub value: Int256,
    pub observed_at: u64,
    /// `0x` + 65-byte `r || s || v`.
    pub signature: String,
}

impl Observation {
    /// Does the signature recover to `witness` for this request's step?
    pub fn verify_for(&self, req: &ObserveRequest) -> Result<()> {
        let d = observation_digest(
            req.chain_id,
            &req.account,
            req.slot,
            req.step,
            &req.tool_id(),
            &req.input_hash(),
            &self.value,
            self.observed_at,
        );
        let sig = hex::decode(self.signature.trim_start_matches("0x"))
            .context("observation signature hex")?;
        let signer = recover(&d, &sig)?;
        if signer != self.witness {
            bail!(
                "observation signed by {}, not the claimed witness {}",
                hex0x(&signer),
                hex0x(&self.witness)
            );
        }
        Ok(())
    }
}

// ================================================================ log

type ObsKey = (u64, [u8; 20], u64, u32);

/// One logged observation: the request and what was signed.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoredObservation {
    pub request: ObserveRequest,
    #[serde(with = "b32_hex")]
    pub tool_id: [u8; 32],
    #[serde(with = "b32_hex")]
    pub input_hash: [u8; 32],
    pub observation: Observation,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind")]
enum ObsLine {
    #[serde(rename = "observation")]
    Observation(StoredObservation),
}

struct ObsWriter {
    file: File,
    len: u64,
    poisoned: bool,
}

/// The witness's append-only, fsync'ed log of signed observations: one per
/// `(chainId, account, slot, step)` (SAFETY-CRITICAL like the ack log: a
/// rolled-back log lets the witness sign a second value for a step, which is
/// equivocation). One process per log (`flock`); signature-checked on load.
pub struct ObservationLog {
    path: PathBuf,
    witness: [u8; 20],
    writer: Mutex<ObsWriter>,
    index: RwLock<HashMap<ObsKey, StoredObservation>>,
}

impl ObservationLog {
    pub fn open(path: &Path, witness: [u8; 20]) -> Result<Self> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening observation log {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => bail!(
                "observation log {} is locked by another process (one witness per log)",
                path.display()
            ),
            Err(TryLockError::Error(e)) => {
                return Err(e).with_context(|| format!("locking {}", path.display()))
            }
        }
        let mut index = HashMap::new();
        let mut keep = 0u64;
        let mut reader = BufReader::new(&file);
        let mut buf = Vec::new();
        for i in 0usize.. {
            buf.clear();
            let n = reader.read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            if buf.last() != Some(&b'\n') {
                tracing::warn!(
                    "observation log {}: dropping an unterminated last line",
                    path.display()
                );
                break;
            }
            keep += n as u64;
            let line = std::str::from_utf8(&buf).context("observation log is not UTF-8")?;
            if line.trim().is_empty() {
                continue;
            }
            let at = format!("{}:{}", path.display(), i + 1);
            let ObsLine::Observation(o) =
                serde_json::from_str(line).with_context(|| format!("{at}: malformed line"))?;
            if o.observation.witness != witness {
                bail!(
                    "{at}: observation by {}, not this witness",
                    hex0x(&o.observation.witness)
                );
            }
            if o.tool_id != o.request.tool_id() || o.input_hash != o.request.input_hash() {
                bail!("{at}: toolId / inputHash do not match the request");
            }
            o.observation
                .verify_for(&o.request)
                .with_context(|| at.clone())?;
            if index.insert(o.request.key(), o).is_some() {
                bail!("{at}: a second observation for the same (chainId, account, slot, step)");
            }
        }
        drop(reader);
        if file.metadata()?.len() > keep {
            file.set_len(keep)?;
            file.sync_data()?;
        }
        file.seek(SeekFrom::End(0))?;
        Ok(Self {
            path: path.to_path_buf(),
            witness,
            writer: Mutex::new(ObsWriter {
                file,
                len: keep,
                poisoned: false,
            }),
            index: RwLock::new(index),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.index.read().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The stored observation for `req`'s `(chainId, account, slot, step)`.
    pub fn get(&self, req: &ObserveRequest) -> Option<StoredObservation> {
        self.index
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&req.key())
            .cloned()
    }

    /// Append `o` (fsync'ed) unless its key is taken; returns what is stored
    /// for the key afterwards (the earlier one if there was one).
    pub fn record(&self, o: StoredObservation) -> Result<StoredObservation> {
        let mut w = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        if w.poisoned {
            bail!("observation log disabled after an fsync failure; restart the witness");
        }
        if o.observation.witness != self.witness {
            bail!("not this witness's observation");
        }
        if let Some(old) = self.get(&o.request) {
            return Ok(old);
        }
        let mut line = serde_json::to_vec(&ObsLine::Observation(o.clone()))?;
        line.push(b'\n');
        let before = w.len;
        let res = w.file.write_all(&line).and_then(|_| w.file.sync_data());
        if let Err(e) = res {
            w.poisoned = true;
            let _ = w.file.set_len(before);
            return Err(e).context("appending to the observation log (stopped until restart)");
        }
        w.len = before + line.len() as u64;
        self.index
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(o.request.key(), o.clone());
        Ok(o)
    }
}

// ================================================================ observer

/// The witness's `/observe` service.
pub struct Observer {
    pub log: Arc<ObservationLog>,
    pub signer: Arc<SessionSigner>,
    pub chain_id: u64,
    /// URL prefixes the witness fetches (`--observe-allow`); empty: none.
    allow: Vec<String>,
    /// With a chain view: refuse unless `slot == account.nextSlot()`.
    chain: Option<Arc<dyn ChainView>>,
    http: reqwest::Client,
    clock: fn() -> u64,
    /// One request at a time per `(chainId, account, slot, step)`, so two
    /// concurrent requests can never get two different signed values.
    inflight: Mutex<HashMap<ObsKey, Arc<tokio::sync::Mutex<()>>>>,
}

impl Observer {
    pub fn new(
        log: Arc<ObservationLog>,
        signer: Arc<SessionSigner>,
        chain_id: u64,
        allow: Vec<String>,
    ) -> Result<Self> {
        if log.witness != signer.address {
            bail!("the observation log belongs to another witness");
        }
        Ok(Self {
            log,
            signer,
            chain_id,
            allow,
            chain: None,
            http: reqwest::Client::builder()
                .timeout(SOURCE_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .context("building the source client")?,
            clock: unix_now,
            inflight: Mutex::new(HashMap::new()),
        })
    }

    /// Check `slot == nextSlot()` of the account over `chain` before signing.
    pub fn with_slot_check(mut self, chain: Arc<dyn ChainView>) -> Self {
        self.chain = Some(chain);
        self
    }

    /// Use `http` for source fetches (tests: `.no_proxy()`).
    pub fn with_http(mut self, http: reqwest::Client) -> Self {
        self.http = http;
        self
    }

    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    pub fn allowed(&self) -> &[String] {
        &self.allow
    }

    /// Handle one request: the stored observation for its step, else fetch,
    /// sign, log (fsync) and return.
    pub async fn observe(&self, req: &ObserveRequest) -> Result<Observation> {
        if req.chain_id != self.chain_id {
            bail!(
                "chainId {} is not the witness's chain {}",
                req.chain_id,
                self.chain_id
            );
        }
        if req.step == 0 {
            bail!("step indices start at 1");
        }
        if req.name.is_empty() || req.name.len() > MAX_NAME_BYTES {
            bail!("name must be 1..={MAX_NAME_BYTES} bytes");
        }
        if req.source.len() > MAX_SOURCE_STRING_BYTES {
            bail!("source longer than {MAX_SOURCE_STRING_BYTES} bytes");
        }
        if let Some(o) = self.log.get(req) {
            return Ok(o.observation);
        }
        let src: OracleSource = req.source.parse()?;
        if !self.allow.iter().any(|p| url_allowed(&src.url, p)) {
            bail!(
                "source URL {} is not under an allowed prefix (--observe-allow)",
                src.url
            );
        }
        let lock = {
            let mut m = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
            m.entry(req.key()).or_default().clone()
        };
        let res = {
            let _g = lock.lock().await;
            self.observe_locked(req, &src).await
        };
        {
            let mut m = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
            if m.get(&req.key()).is_some_and(|a| Arc::strong_count(a) <= 2) {
                m.remove(&req.key());
            }
        }
        res
    }

    async fn observe_locked(
        &self,
        req: &ObserveRequest,
        src: &OracleSource,
    ) -> Result<Observation> {
        if let Some(o) = self.log.get(req) {
            return Ok(o.observation);
        }
        if let Some(chain) = &self.chain {
            let block = chain.block_number().await?;
            let s = chain.slot_state(&req.account, block).await?;
            if s.next_slot != req.slot {
                bail!(
                    "slot {} is not the account's nextSlot {}",
                    req.slot,
                    s.next_slot
                );
            }
        }
        let value = fetch_source(&self.http, src).await?;
        let observed_at = (self.clock)();
        let (tool_id, input_hash) = (req.tool_id(), req.input_hash());
        let d = observation_digest(
            req.chain_id,
            &req.account,
            req.slot,
            req.step,
            &tool_id,
            &input_hash,
            &value,
            observed_at,
        );
        let sig = self.signer.sign_digest(&d)?;
        let stored = StoredObservation {
            request: req.clone(),
            tool_id,
            input_hash,
            observation: Observation {
                witness: self.signer.address,
                value,
                observed_at,
                signature: hex0x(&sig),
            },
        };
        let log = self.log.clone();
        let stored = tokio::task::spawn_blocking(move || log.record(stored))
            .await
            .map_err(|e| anyhow!("observation log task: {e}"))??;
        Ok(stored.observation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector() -> serde_json::Value {
        serde_json::from_str(include_str!("../../../fixtures/trace-v1.json")).unwrap()
    }

    fn b32(v: &serde_json::Value) -> [u8; 32] {
        let mut o = [0u8; 32];
        hex::decode_to_slice(v.as_str().unwrap().trim_start_matches("0x"), &mut o).unwrap();
        o
    }

    /// guard `test/Trace.t.sol` `test_writeVectors`: the observation digest
    /// and the witness's signature byte for byte.
    #[test]
    fn observation_vector() {
        let v = vector();
        let account = parse_address(v["account"].as_str().unwrap()).unwrap();
        let value = Int256::from_i128(2500_0000_0000);
        let d = observation_digest(
            v["chainId"].as_u64().unwrap(),
            &account,
            v["slot"].as_u64().unwrap(),
            3,
            &b32(&v["toolIdOracle"]),
            &b32(&v["oracleInputHash"]),
            &value,
            v["obsObservedAt"].as_u64().unwrap(),
        );
        assert_eq!(hex0x(&d), v["obsDigest"].as_str().unwrap());
        let mut pk = [0u8; 32];
        pk[24..].copy_from_slice(&v["obsWitnessPk"].as_u64().unwrap().to_be_bytes());
        let signer = SessionSigner::new(&pk).unwrap();
        assert_eq!(
            hex0x(&signer.address),
            v["obsWitness"].as_str().unwrap().to_ascii_lowercase()
        );
        assert_eq!(
            hex0x(&signer.sign_digest(&d).unwrap()),
            v["obsSignature"].as_str().unwrap()
        );
        assert_eq!(
            hex0x(&keccak256(
                b"GET https://api.example.org/price?ids=ethereum#/ethereum/usd*1e8"
            )),
            v["oracleInputHash"].as_str().unwrap()
        );
        assert_eq!(
            hex0x(&keccak256(b"eth_usd")),
            v["toolIdOracle"].as_str().unwrap()
        );
        // The same, through the wire type.
        let req = ObserveRequest {
            chain_id: 31337,
            account,
            slot: 4,
            step: 3,
            name: "eth_usd".into(),
            source: "GET https://api.example.org/price?ids=ethereum#/ethereum/usd*1e8".into(),
        };
        let obs = Observation {
            witness: signer.address,
            value,
            observed_at: v["obsObservedAt"].as_u64().unwrap(),
            signature: v["obsSignature"].as_str().unwrap().into(),
        };
        obs.verify_for(&req).unwrap();
        let mut other = req.clone();
        other.slot = 5;
        assert!(obs.verify_for(&other).is_err());
    }

    #[test]
    fn int256_roundtrip_and_order() {
        for s in [
            "0",
            "1",
            "-1",
            "250012345678",
            "-887272",
            "57896044618658097711785492504343953926634992332820282019728792003956564819967",
            "-57896044618658097711785492504343953926634992332820282019728792003956564819968",
        ] {
            assert_eq!(Int256::from_dec(s).unwrap().to_dec(), s);
        }
        assert!(Int256::from_dec(
            "57896044618658097711785492504343953926634992332820282019728792003956564819968"
        )
        .is_err());
        assert!(Int256::from_dec("1.5").is_err());
        assert_eq!(Int256::from_i128(-5), Int256::from_dec("-5").unwrap());
        let mut v: Vec<Int256> = [3i128, -7, 0, 100, -1]
            .iter()
            .map(|&x| Int256::from_i128(x))
            .collect();
        v.sort();
        assert_eq!(
            v.iter().map(|x| x.to_dec()).collect::<Vec<_>>(),
            ["-7", "-1", "0", "3", "100"]
        );
        let j = serde_json::to_string(&Int256::from_i128(-42)).unwrap();
        assert_eq!(j, "\"-42\"");
    }

    #[test]
    fn source_grammar_and_scaling() {
        let s: OracleSource =
            "GET https://api.example.org/price?ids=ethereum&vs=usd#/ethereum/usd*1e8"
                .parse()
                .unwrap();
        assert_eq!(s.url, "https://api.example.org/price?ids=ethereum&vs=usd");
        assert_eq!(s.pointer, "/ethereum/usd");
        assert_eq!(s.scale_exp, 8);
        assert_eq!(parse_scale("1000").unwrap(), 3);
        assert_eq!(parse_scale("1").unwrap(), 0);
        assert!(parse_scale("2e8").is_err());
        assert!(parse_scale("1e78").is_err());
        assert!("POST https://x#/a*1".parse::<OracleSource>().is_err());
        assert!("GET ftp://x#/a*1".parse::<OracleSource>().is_err());
        assert!("GET https://x#a*1".parse::<OracleSource>().is_err());
        assert!("GET https://x/a".parse::<OracleSource>().is_err());
        // Exact decimal scaling (a float product would give 250011999999).
        let p = |t: &str, e| scale_decimal(t, e).unwrap().to_dec();
        assert_eq!(p("2500.12", 8), "250012000000");
        assert_eq!(p("2500.123456789", 8), "250012345678");
        assert_eq!(p("-2500.123456789", 8), "-250012345678");
        assert_eq!(p("-0.000000001", 8), "0");
        assert_eq!(p("1.5e3", 2), "150000");
        assert_eq!(p("1.5E-3", 2), "0");
        assert_eq!(p("12", 0), "12");
        assert_eq!(p("0.0", 8), "0");
        assert!(scale_decimal("1e80", 0).is_err());
        let doc = br#"{"ethereum":{"usd":2500.12}}"#;
        let src: OracleSource = "GET http://127.0.0.1:1/p#/ethereum/usd*1e8"
            .parse()
            .unwrap();
        assert_eq!(value_at(doc, &src).unwrap().to_dec(), "250012000000");
        let bad: OracleSource = "GET http://127.0.0.1:1/p#/ethereum*1e8".parse().unwrap();
        assert!(value_at(doc, &bad).is_err());
    }

    #[test]
    fn allowed_prefixes() {
        assert!(url_allowed(
            "https://api.example.org/p",
            "https://api.example.org"
        ));
        assert!(url_allowed(
            "https://api.example.org",
            "https://api.example.org"
        ));
        assert!(!url_allowed(
            "https://api.example.org.evil/p",
            "https://api.example.org"
        ));
        assert!(url_allowed(
            "https://api.example.org/v3/x",
            "https://api.example.org/v3/"
        ));
        assert!(!url_allowed(
            "https://api.example.org/v30",
            "https://api.example.org/v3"
        ));
        assert!(!url_allowed("https://x", ""));
    }

    // ------------------------------------------------------------ service

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "guard-observe-{name}-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    /// A one-route HTTP server answering every GET with the current body.
    async fn price_server(body: Arc<Mutex<String>>) -> String {
        use axum::routing::get;
        let app = axum::Router::new().fallback(get(move || {
            let b = body.clone();
            async move { b.lock().unwrap().clone() }
        }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}")
    }

    fn signer() -> Arc<SessionSigner> {
        Arc::new(SessionSigner::new(&[0x57; 32]).unwrap())
    }

    fn request(base: &str, slot: u64, step: u32) -> ObserveRequest {
        ObserveRequest {
            chain_id: 31337,
            account: [0xaa; 20],
            slot,
            step,
            name: "eth_usd".into(),
            source: format!("GET {base}/simple/price?ids=ethereum#/ethereum/usd*1e8"),
        }
    }

    fn client() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    #[tokio::test]
    async fn repeat_returns_the_stored_observation() {
        let body = Arc::new(Mutex::new(r#"{"ethereum":{"usd":2500.12}}"#.to_string()));
        let base = price_server(body.clone()).await;
        let path = tmp("repeat");
        let s = signer();
        let log = Arc::new(ObservationLog::open(&path, s.address).unwrap());
        let obs = Observer::new(log.clone(), s.clone(), 31337, vec![base.clone()])
            .unwrap()
            .with_http(client());
        let req = request(&base, 4, 3);
        let a = obs.observe(&req).await.unwrap();
        assert_eq!(a.value.to_dec(), "250012000000");
        a.verify_for(&req).unwrap();
        // The source moves; the same step gets the same signed observation.
        *body.lock().unwrap() = r#"{"ethereum":{"usd":1000}}"#.to_string();
        let b = obs.observe(&req).await.unwrap();
        assert_eq!(a, b);
        // Another step (or slot) is a new observation.
        let c = obs.observe(&request(&base, 4, 4)).await.unwrap();
        assert_eq!(c.value.to_dec(), "100000000000");
        assert_eq!(log.len(), 2);
        // Persisted: a restarted witness still answers with the first value.
        drop(obs);
        drop(log);
        let log = Arc::new(ObservationLog::open(&path, s.address).unwrap());
        assert_eq!(log.len(), 2);
        let obs = Observer::new(log, s.clone(), 31337, vec![base.clone()])
            .unwrap()
            .with_http(client());
        assert_eq!(obs.observe(&req).await.unwrap(), a);
        // Another witness cannot open this log.
        let other = SessionSigner::new(&[0x58; 32]).unwrap();
        drop(obs);
        assert!(ObservationLog::open(&path, other.address).is_err());
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn concurrent_requests_get_one_value() {
        let body = Arc::new(Mutex::new(r#"{"ethereum":{"usd":7}}"#.to_string()));
        let base = price_server(body.clone()).await;
        let path = tmp("concurrent");
        let s = signer();
        let log = Arc::new(ObservationLog::open(&path, s.address).unwrap());
        let obs = Arc::new(
            Observer::new(log.clone(), s, 31337, vec![base.clone()])
                .unwrap()
                .with_http(client()),
        );
        let req = request(&base, 1, 1);
        let mut hs = Vec::new();
        for _ in 0..8 {
            let (o, r) = (obs.clone(), req.clone());
            hs.push(tokio::spawn(async move { o.observe(&r).await.unwrap() }));
        }
        let mut got = Vec::new();
        for h in hs {
            got.push(h.await.unwrap());
        }
        assert!(got.windows(2).all(|w| w[0] == w[1]));
        assert_eq!(log.len(), 1);
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn disallowed_prefix_and_wrong_chain_are_refused() {
        let body = Arc::new(Mutex::new(r#"{"ethereum":{"usd":7}}"#.to_string()));
        let base = price_server(body).await;
        let path = tmp("disallowed");
        let s = signer();
        let log = Arc::new(ObservationLog::open(&path, s.address).unwrap());
        // Nothing allowed by default.
        let none = Observer::new(log.clone(), s.clone(), 31337, vec![])
            .unwrap()
            .with_http(client());
        let e = none.observe(&request(&base, 1, 1)).await.unwrap_err();
        assert!(format!("{e:#}").contains("allowed prefix"), "{e:#}");
        let other = Observer::new(
            log.clone(),
            s.clone(),
            31337,
            vec!["https://api.example.org".into()],
        )
        .unwrap()
        .with_http(client());
        assert!(other.observe(&request(&base, 1, 1)).await.is_err());
        let ok = Observer::new(log.clone(), s, 31337, vec![base.clone()])
            .unwrap()
            .with_http(client());
        let mut wrong = request(&base, 1, 1);
        wrong.chain_id = 1;
        assert!(ok.observe(&wrong).await.is_err());
        let mut zero = request(&base, 1, 1);
        zero.step = 0;
        assert!(ok.observe(&zero).await.is_err());
        // A source that is not a number at the pointer signs nothing.
        let mut bad = request(&base, 1, 1);
        bad.source = format!("GET {base}/p#/ethereum*1e8");
        assert!(ok.observe(&bad).await.is_err());
        assert!(log.is_empty());
        std::fs::remove_file(&path).ok();
    }
}
