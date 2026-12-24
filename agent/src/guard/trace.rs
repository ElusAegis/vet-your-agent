//! GUARD trace v1 on the agent side (guard `docs/TRACE.md`): the AID
//! `trace` section, the hash chain, rendering of the `GUARD-TRACE` block,
//! memory, and the reads and witness observations behind each step.
//!
//! Per traced slot ([`prepare`]):
//! 1. `TraceVerifier.config(account)` must pin this AID's plan hash;
//! 2. memory: `memoryRoot(account)` at the pinned block; the text comes from
//!    the local store (`<out_dir>/memory/<account>/<root>.txt`, content
//!    addressed) or else from the latest `MemoryWritten(account, ..)` log
//!    (the root's `setMemory(bytes)` reset is logged the same way, with
//!    `slot = type(uint64).max`, and is taken like any other write);
//! 3. every `chain.read` is an `eth_call` at the pinned block (`seen`);
//! 4. every `oracle` step asks each configured witness (`POST /observe`,
//!    signed by the account's sessionHost key: `hostSignature`),
//!    keeps the observations signed by a member of `oracleSet(account)`
//!    within the age window, needs `k`, and takes the lower median;
//! 5. `traceHead` goes into the GUARD-CONTEXT line, the rendered block into
//!    the user message, and `trace-bundle.json` next to the manifest.
//!
//! After the reply ([`TraceOutcome::from_reply`]):
//! `inputCommitment = commit(traceHead, memRootNew)`.

use super::context::rpc;
use super::eth::{from_hex0x, hex0x, keccak256, u128_word, Address};
use ai_passport::session_label::observe::{Int256, Observation, ObserveRequest};
use ai_passport::session_label::SessionSigner;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};

pub const TRACE_VERSION: &str = "guard.trace.v1";
pub const BUNDLE_FILE: &str = "trace-bundle.json";

pub const KIND_CHAIN_READ: u8 = 1;
pub const KIND_ORACLE: u8 = 2;

/// `TraceVerifier` bounds.
pub const MAX_STEPS: usize = 32;
pub const MAX_MEMORY_BYTES: u32 = 8192;
pub const MAX_ORACLE_WITNESSES: usize = 16;

const OBSERVE_TIMEOUT: Duration = Duration::from_secs(15);

pub fn tag_header() -> [u8; 32] {
    keccak256(b"GUARD-TRACE-v1")
}
pub fn tag_step() -> [u8; 32] {
    keccak256(b"GUARD-TRACE-STEP-v1")
}
pub fn tag_plan() -> [u8; 32] {
    keccak256(b"GUARD-TRACE-PLAN-v1")
}
pub fn tag_commit() -> [u8; 32] {
    keccak256(b"GUARD-TRACE-COMMIT-v1")
}

// ================================================================ hashes (section 2)

fn w(v: u128) -> [u8; 32] {
    u128_word(v)
}

fn keccak_words(words: &[[u8; 32]]) -> [u8; 32] {
    keccak256(&words.concat())
}

/// `memRoot(m) = m.length == 0 ? 0 : keccak256(m)`.
pub fn mem_root(m: &[u8]) -> [u8; 32] {
    if m.is_empty() {
        [0; 32]
    } else {
        keccak256(m)
    }
}

/// `h0 = keccak256(abi.encode(TAG_HEADER, chainId, account, uint64 slot, aidHash, memRootPrev))`.
pub fn header(
    chain_id: u64,
    account: &Address,
    slot: u64,
    aid_hash: &[u8; 32],
    mem_root_prev: &[u8; 32],
) -> [u8; 32] {
    keccak_words(&[
        tag_header(),
        w(chain_id as u128),
        account.word(),
        w(slot as u128),
        *aid_hash,
        *mem_root_prev,
    ])
}

/// `h_i = keccak256(abi.encode(TAG_STEP, h_{i-1}, uint32 i, uint8 kind, toolId, inputHash, outputHash))`.
pub fn step_hash(
    prev: &[u8; 32],
    i: u32,
    kind: u8,
    tool_id: &[u8; 32],
    input_hash: &[u8; 32],
    output_hash: &[u8; 32],
) -> [u8; 32] {
    keccak_words(&[
        tag_step(),
        *prev,
        w(i as u128),
        w(kind as u128),
        *tool_id,
        *input_hash,
        *output_hash,
    ])
}

/// `p_i = keccak256(abi.encode(p_{i-1}, uint8 kind, toolId, inputHash))`.
pub fn plan_step(prev: &[u8; 32], kind: u8, tool_id: &[u8; 32], input_hash: &[u8; 32]) -> [u8; 32] {
    keccak_words(&[*prev, w(kind as u128), *tool_id, *input_hash])
}

/// `keccak256(abi.encode(TAG_COMMIT, traceHead, memRootNew))`.
pub fn commit(trace_head: &[u8; 32], mem_root_new: &[u8; 32]) -> [u8; 32] {
    keccak_words(&[tag_commit(), *trace_head, *mem_root_new])
}

/// `keccak256(abi.encode(target, data, checkMask, signedMask, uint16 toleranceBps))`.
pub fn chain_read_input(
    target: &Address,
    data: &[u8],
    check_mask: &[u8; 32],
    signed_mask: &[u8; 32],
    tolerance_bps: u16,
) -> [u8; 32] {
    let mut enc = Vec::with_capacity(7 * 32 + data.len());
    enc.extend_from_slice(&target.word());
    enc.extend_from_slice(&w(0xa0));
    enc.extend_from_slice(check_mask);
    enc.extend_from_slice(signed_mask);
    enc.extend_from_slice(&w(tolerance_bps as u128));
    enc.extend_from_slice(&w(data.len() as u128));
    enc.extend_from_slice(data);
    enc.resize(enc.len() + (32 - data.len() % 32) % 32, 0);
    keccak256(&enc)
}

/// `keccak256(abi.encode(int256 median))`.
pub fn oracle_output(median: &Int256) -> [u8; 32] {
    keccak256(&median.0)
}

/// `toolId = keccak256(bytes(name))`.
pub fn tool_id(name: &str) -> [u8; 32] {
    keccak256(name.as_bytes())
}

/// The lower median `sorted[(m-1)/2]` (None for no values).
pub fn lower_median(values: &[Int256]) -> Option<Int256> {
    let mut v = values.to_vec();
    v.sort();
    v.get(v.len().checked_sub(1)? / 2).copied()
}

// ================================================================ rendering (section 5)

/// A value format from the AID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Uint,
    Int,
    Units(u32),
    PriceSqrtX96(u32, u32),
    PriceSqrtX96Inv(u32, u32),
    /// `ascii(n)`: `n` consecutive words of zero-padded printable ASCII,
    /// rendered as one JSON string.
    Ascii(u32),
}

impl Format {
    /// `price_sqrtx96` / `price_sqrtx96_inv`: unsigned `chain.read` words only.
    pub fn is_price(&self) -> bool {
        matches!(self, Format::PriceSqrtX96(..) | Format::PriceSqrtX96Inv(..))
    }

    /// How many consecutive return words the format reads.
    pub fn span(&self) -> usize {
        match self {
            Format::Ascii(n) => *n as usize,
            _ => 1,
        }
    }
}

impl std::str::FromStr for Format {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let dec = |t: &str| -> Result<u32> {
            if t.is_empty() || !t.bytes().all(|c| c.is_ascii_digit()) || t.len() > 2 {
                bail!("format '{s}': decimals must be 0..=77");
            }
            let d: u32 = t.parse()?;
            if d > 77 {
                bail!("format '{s}': decimals must be 0..=77");
            }
            Ok(d)
        };
        Ok(match s {
            "uint" => Format::Uint,
            "int" => Format::Int,
            _ => {
                if let Some(d) = s.strip_prefix("units(").and_then(|r| r.strip_suffix(')')) {
                    Format::Units(dec(d)?)
                } else if let Some(n) = s.strip_prefix("ascii(").and_then(|r| r.strip_suffix(')')) {
                    match dec(n)? {
                        0 => bail!("format '{s}': at least one word"),
                        n => Format::Ascii(n),
                    }
                } else if let Some(a) = s
                    .strip_prefix("price_sqrtx96(")
                    .and_then(|r| r.strip_suffix(')'))
                {
                    let (d0, d1) = a
                        .split_once(',')
                        .with_context(|| format!("format '{s}': expected price_sqrtx96(d0,d1)"))?;
                    Format::PriceSqrtX96(dec(d0)?, dec(d1)?)
                } else if let Some(a) = s
                    .strip_prefix("price_sqrtx96_inv(")
                    .and_then(|r| r.strip_suffix(')'))
                {
                    let (d0, d1) = a.split_once(',').with_context(|| {
                        format!("format '{s}': expected price_sqrtx96_inv(d0,d1)")
                    })?;
                    Format::PriceSqrtX96Inv(dec(d0)?, dec(d1)?)
                } else {
                    bail!(
                        "unknown format '{s}' (uint, int, units(d), price_sqrtx96(d0,d1), \
                         price_sqrtx96_inv(d0,d1), ascii(n))"
                    )
                }
            }
        })
    }
}

/// Minimal unsigned big integer (little-endian u32 limbs) for exact rendering.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Big(Vec<u32>);

impl Big {
    fn from_be(b: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity(b.len() / 4 + 1);
        for chunk in b.rchunks(4) {
            let mut x = 0u32;
            for &byte in chunk {
                x = (x << 8) | byte as u32;
            }
            limbs.push(x);
        }
        Big(limbs).norm()
    }

    fn small(v: u32) -> Self {
        Big(vec![v]).norm()
    }

    fn norm(mut self) -> Self {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
        self
    }

    fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    fn mul(&self, o: &Big) -> Big {
        let mut r = vec![0u64; self.0.len() + o.0.len() + 1];
        for (i, &a) in self.0.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in o.0.iter().enumerate() {
                let t = r[i + j] + a as u64 * b as u64 + carry;
                r[i + j] = t & 0xffff_ffff;
                carry = t >> 32;
            }
            let mut k = i + o.0.len();
            while carry > 0 {
                let t = r[k] + carry;
                r[k] = t & 0xffff_ffff;
                carry = t >> 32;
                k += 1;
            }
        }
        Big(r.into_iter().map(|x| x as u32).collect()).norm()
    }

    fn pow10(n: u32) -> Big {
        let mut r = Big::small(1);
        for _ in 0..n {
            r = r.mul(&Big::small(10));
        }
        r
    }

    fn pow2(n: u32) -> Big {
        let mut v = vec![0u32; n as usize / 32 + 1];
        v[n as usize / 32] = 1 << (n % 32);
        Big(v).norm()
    }

    fn bits(&self) -> usize {
        match self.0.last() {
            None => 0,
            Some(&top) => (self.0.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }

    fn bit(&self, i: usize) -> bool {
        self.0.get(i / 32).is_some_and(|l| (l >> (i % 32)) & 1 == 1)
    }

    fn cmp(&self, o: &Big) -> std::cmp::Ordering {
        self.0
            .len()
            .cmp(&o.0.len())
            .then_with(|| self.0.iter().rev().cmp(o.0.iter().rev()))
    }

    fn sub_assign(&mut self, o: &Big) {
        let mut borrow = 0i64;
        for i in 0..self.0.len() {
            let t = self.0[i] as i64 - borrow - *o.0.get(i).unwrap_or(&0) as i64;
            if t < 0 {
                self.0[i] = (t + (1 << 32)) as u32;
                borrow = 1;
            } else {
                self.0[i] = t as u32;
                borrow = 0;
            }
        }
        *self = Big(std::mem::take(&mut self.0)).norm();
    }

    fn shl1_or(&mut self, bit: bool) {
        let mut carry = bit as u32;
        for l in self.0.iter_mut() {
            let n = (*l >> 31) & 1;
            *l = (*l << 1) | carry;
            carry = n;
        }
        if carry != 0 {
            self.0.push(carry);
        }
    }

    /// `(self / d, self % d)`, binary long division.
    fn divrem(&self, d: &Big) -> (Big, Big) {
        assert!(!d.is_zero(), "division by zero");
        let n = self.bits();
        let mut q = vec![0u32; self.0.len().max(1)];
        let mut r = Big(Vec::new());
        for i in (0..n).rev() {
            r.shl1_or(self.bit(i));
            if r.cmp(d) != std::cmp::Ordering::Less {
                r.sub_assign(d);
                q[i / 32] |= 1 << (i % 32);
            }
        }
        (Big(q).norm(), r)
    }

    fn to_dec(&self) -> String {
        if self.is_zero() {
            return "0".into();
        }
        let mut parts = Vec::new();
        let mut x = self.clone();
        let billion = Big::small(1_000_000_000);
        while !x.is_zero() {
            let (q, r) = x.divrem(&billion);
            parts.push(r.0.first().copied().unwrap_or(0));
            x = q;
        }
        let mut s = parts.last().unwrap().to_string();
        for p in parts.iter().rev().skip(1) {
            s.push_str(&format!("{p:09}"));
        }
        s
    }
}

/// `sign, |S| / 10^6, ".", |S| mod 10^6` for `S = trunc(±x * 10^6 / D)`.
fn render_scaled(negative: bool, x: &Big, d: &Big) -> String {
    let (s, _) = x.mul(&Big::pow10(6)).divrem(d);
    let (int, frac) = s.divrem(&Big::pow10(6));
    let sign = if negative && !s.is_zero() { "-" } else { "" };
    let frac = frac.to_dec();
    format!(
        "{sign}{}.{}{frac}",
        int.to_dec(),
        "0".repeat(6 - frac.len())
    )
}

/// Render a value given as sign and big-endian magnitude. Errors: a negative
/// `uint` or price, a zero `price_sqrtx96_inv` (as the attester).
fn render_magnitude(negative: bool, mag: &[u8], f: Format) -> Result<String> {
    let x = Big::from_be(mag);
    let negative = negative && !x.is_zero();
    if negative && (f == Format::Uint || f.is_price()) {
        bail!("format {f:?} cannot render a negative value");
    }
    Ok(match f {
        Format::Uint | Format::Int => {
            let sign = if negative { "-" } else { "" };
            format!("{sign}{}", x.to_dec())
        }
        Format::Units(d) => render_scaled(negative, &x, &Big::pow10(d)),
        Format::PriceSqrtX96(d0, d1) => render_scaled(
            false,
            &x.mul(&x).mul(&Big::pow10(d0)),
            &Big::pow2(192).mul(&Big::pow10(d1)),
        ),
        Format::PriceSqrtX96Inv(d0, d1) => {
            if x.is_zero() {
                bail!("format price_sqrtx96_inv cannot render a zero sqrtPriceX96");
            }
            render_scaled(
                false,
                &Big::pow2(192).mul(&Big::pow10(d1)),
                &x.mul(&x).mul(&Big::pow10(d0)),
            )
        }
        Format::Ascii(_) => bail!("format ascii(n) renders words, not a number"),
    })
}

/// `ascii(n)` (TRACE.md section 5): the bytes up to the first zero, as a JSON
/// string. Refuses anything but printable ASCII followed by zero padding, and
/// the prompt's own marker prefix.
pub fn render_ascii(words: &[u8]) -> Result<String> {
    let end = words.iter().position(|b| *b == 0).unwrap_or(words.len());
    let (text, pad) = words.split_at(end);
    if pad.iter().any(|b| *b != 0) {
        bail!("ascii: bytes after the zero padding began");
    }
    if text.iter().any(|b| !(0x20..=0x7e).contains(b)) {
        bail!("ascii: a byte outside 0x20..=0x7e");
    }
    let text = std::str::from_utf8(text).expect("ASCII");
    if text.contains("GUARD-") {
        bail!("ascii: the text contains the marker prefix GUARD-");
    }
    Ok(serde_json::to_string(text).expect("a string serialises"))
}

/// A `chain.read` word in its format: two's complement for `int`, unsigned otherwise.
pub fn render_word(word: &[u8; 32], f: Format) -> Result<String> {
    if f == Format::Int {
        let v = Int256(*word);
        render_magnitude(v.is_negative(), &v.magnitude(), f)
    } else {
        render_magnitude(false, word, f)
    }
}

/// An `int256` value (an oracle median, or a signed test value) in its format.
pub fn render_int(v: &Int256, f: Format) -> Result<String> {
    render_magnitude(v.is_negative(), &v.magnitude(), f)
}

/// The longest text that a value in format `f` can have, once it is escaped in a request.
fn longest(f: Format) -> String {
    let most = [0xff; 32];
    match f {
        // Each quote is escaped, and no other printable character takes more.
        Format::Ascii(n) => {
            serde_json::to_string(&"\"".repeat(n as usize * 32)).expect("a string serialises")
        }
        Format::Int => format!("-{}", Big::pow2(255).to_dec()),
        // A median is an int256, a word unsigned: room for the sign of either.
        Format::Units(_) => format!("-{}", render_word(&most, f).expect("unsigned")),
        Format::PriceSqrtX96Inv(..) => {
            let mut one = [0; 32];
            one[31] = 1;
            render_word(&one, f).expect("not zero")
        }
        Format::Uint | Format::PriceSqrtX96(..) => render_word(&most, f).expect("unsigned"),
    }
}

/// The block (no trailing newline):
/// ```text
/// GUARD-TRACE-BEGIN v1
/// memory: <JSON string>
/// step <i> <name> = <v>[,<v>...]
/// GUARD-TRACE-END
/// ```
pub fn render_block(memory: &str, steps: &[(u32, String, Vec<String>)]) -> String {
    let mut lines = vec![
        "GUARD-TRACE-BEGIN v1".to_string(),
        format!(
            "memory: {}",
            serde_json::to_string(memory).expect("a string serialises")
        ),
    ];
    for (i, name, vals) in steps {
        lines.push(format!("step {i} {name} = {}", vals.join(",")));
    }
    lines.push("GUARD-TRACE-END".into());
    lines.join("\n")
}

// ================================================================ AID section (section 4)

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AidTrace {
    pub version: String,
    pub memory: AidTraceMemory,
    pub steps: Vec<AidTraceStep>,
    /// Text of the host's own after the block (menu, instructions).
    #[serde(default)]
    pub host_text: HostText,
    /// Take the request's block and times from the chain.
    #[serde(default)]
    pub context: Option<AidTraceContext>,
}

/// `trace.context`: `blockNumber`, `notBefore` and (plus
/// `maxDecisionAgeSecs`) `deadline` of the request are words of the
/// `chain.read` step `step`, so the host has no value of its own to vary.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AidTraceContext {
    pub step: String,
    pub block_word: u8,
    pub time_word: u8,
}

/// `trace.hostText`: whether the user message may go on after the
/// `GUARD-TRACE` block. With `none` every byte the model reads is the pinned
/// system prompt, the context line or a checked step, so the host cannot
/// steer the model by its wording; the permitted actions are then listed in
/// the system prompt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostText {
    #[default]
    Allowed,
    None,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AidTraceMemory {
    pub max_bytes: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AidTraceStep {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub data: Option<String>,
    #[serde(default)]
    pub tolerance_bps: Option<u16>,
    #[serde(default)]
    pub words: Option<Vec<AidTraceWord>>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AidTraceWord {
    pub index: u8,
    pub format: String,
}

/// The `<account>` placeholder in `chain.read` data.
pub const ACCOUNT_PLACEHOLDER: &str = "<account>";

/// One resolved plan step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStep {
    /// 1-based
    pub index: u32,
    pub name: String,
    pub tool_id: [u8; 32],
    pub input_hash: [u8; 32],
    pub kind: StepKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepKind {
    ChainRead(ChainReadSpec),
    Oracle(OracleSpec),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReadSpec {
    pub target: Address,
    /// With `<account>` replaced.
    pub data: Vec<u8>,
    pub check_mask: [u8; 32],
    pub signed_mask: [u8; 32],
    pub tolerance_bps: u16,
    /// Rendered words, in AID order.
    pub words: Vec<(u8, Format)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleSpec {
    pub source: String,
    pub format: Format,
}

impl TracePlan {
    /// The block ([`render_block`]) with the longest note and values that the plan allows.
    pub fn longest(&self) -> String {
        let steps = self.steps.iter().map(|step| {
            let values = match &step.kind {
                StepKind::ChainRead(c) => c.words.iter().map(|(_, f)| longest(*f)).collect(),
                StepKind::Oracle(o) => vec![longest(o.format)],
            };
            (step.index, step.name.clone(), values)
        });
        // A control character takes the most bytes.
        let memory = "\u{1}".repeat(self.max_memory_bytes as usize);
        render_block(&memory, &steps.collect::<Vec<_>>())
    }
}

impl PlanStep {
    pub fn kind_code(&self) -> u8 {
        match self.kind {
            StepKind::ChainRead(_) => KIND_CHAIN_READ,
            StepKind::Oracle(_) => KIND_ORACLE,
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            StepKind::ChainRead(_) => "chain.read",
            StepKind::Oracle(_) => "oracle",
        }
    }
}

/// The AID's plan for one account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracePlan {
    pub steps: Vec<PlanStep>,
    /// `planHash` (what `TraceVerifier.configure` pins).
    pub hash: [u8; 32],
    pub max_memory_bytes: u32,
    pub context: Option<AidTraceContext>,
}

fn set_bit(mask: &mut [u8; 32], i: u8) {
    mask[31 - (i as usize / 8)] |= 1 << (i % 8);
}

/// Bit `i` of a big-endian word.
fn has_bit(mask: &[u8; 32], i: usize) -> bool {
    i < 256 && mask[31 - i / 8] & (1 << (i % 8)) != 0
}

/// Minimal `0x` hex of a 256-bit mask (`0x0`, `0x1`, `0x5`, ...).
pub fn mask_hex(mask: &[u8; 32]) -> String {
    let h = hex::encode(mask);
    let t = h.trim_start_matches('0');
    format!("0x{}", if t.is_empty() { "0" } else { t })
}

impl AidTrace {
    /// Check the section (any account).
    pub fn validate(&self) -> Result<()> {
        let mut any = self.clone();
        any.set_asker(&Address([0; 20]));
        any.plan(&Address([0; 20])).map(|_| ())
    }

    /// Whether a read is still of [`super::aid2::ASKER_PLACEHOLDER`].
    pub fn needs_asker(&self) -> bool {
        let mut targets = self.steps.iter().filter_map(|step| step.target.as_deref());
        targets.any(|target| target == super::aid2::ASKER_PLACEHOLDER)
    }

    /// Fills in the contract that the account answers to.
    pub fn set_asker(&mut self, asker: &Address) {
        let targets = self
            .steps
            .iter_mut()
            .filter_map(|step| step.target.as_mut());
        for target in targets.filter(|target| *target == super::aid2::ASKER_PLACEHOLDER) {
            *target = asker.to_hex();
        }
    }

    /// Resolve the plan for `account` (`<account>` substituted) and its hash.
    pub fn plan(&self, account: &Address) -> Result<TracePlan> {
        if self.version != TRACE_VERSION {
            bail!(
                "aid.trace.version '{}' is not {TRACE_VERSION}",
                self.version
            );
        }
        if self.memory.max_bytes > MAX_MEMORY_BYTES {
            bail!(
                "aid.trace.memory.maxBytes {} is above the TraceVerifier bound {MAX_MEMORY_BYTES}",
                self.memory.max_bytes
            );
        }
        if self.steps.len() > MAX_STEPS {
            bail!(
                "aid.trace has {} steps (at most {MAX_STEPS})",
                self.steps.len()
            );
        }
        let mut steps = Vec::new();
        let mut p = tag_plan();
        for (i, s) in self.steps.iter().enumerate() {
            let index = i as u32 + 1;
            let at = format!("aid.trace.steps[{i}] ({})", s.name);
            if s.name.is_empty()
                || s.name.len() > 128
                || !s
                    .name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
            {
                bail!("{at}: name must be 1..=128 characters of [A-Za-z0-9_.-] (it is rendered on a line)");
            }
            let kind = match s.kind.as_str() {
                "chain.read" => {
                    if s.source.is_some() || s.format.is_some() {
                        bail!("{at}: chain.read takes target, data, toleranceBps, words");
                    }
                    let target =
                        Address::parse(s.target.as_deref().context(format!("{at}: target"))?)
                            .with_context(|| format!("{at}: target"))?;
                    let data_text = s.data.as_deref().with_context(|| format!("{at}: data"))?;
                    let data = from_hex0x(
                        &data_text.replace(ACCOUNT_PLACEHOLDER, &hex::encode(account.word())),
                    )
                    .with_context(|| format!("{at}: data"))?;
                    let tolerance_bps = s
                        .tolerance_bps
                        .with_context(|| format!("{at}: toleranceBps"))?;
                    let words = s.words.as_ref().with_context(|| format!("{at}: words"))?;
                    if words.is_empty() {
                        bail!("{at}: words is empty (nothing would be rendered)");
                    }
                    let mut check_mask = [0u8; 32];
                    let mut signed_mask = [0u8; 32];
                    let mut out = Vec::new();
                    for wd in words {
                        let f: Format = wd.format.parse().with_context(|| at.clone())?;
                        for i in wd.index as usize..wd.index as usize + f.span() {
                            let bit = u8::try_from(i)
                                .ok()
                                .with_context(|| format!("{at}: word {i} is above 255"))?;
                            if has_bit(&check_mask, i) {
                                bail!("{at}: word {i} listed twice");
                            }
                            set_bit(&mut check_mask, bit);
                        }
                        if f == Format::Int {
                            set_bit(&mut signed_mask, wd.index);
                        }
                        out.push((wd.index, f));
                    }
                    StepKind::ChainRead(ChainReadSpec {
                        target,
                        data,
                        check_mask,
                        signed_mask,
                        tolerance_bps,
                        words: out,
                    })
                }
                "oracle" => {
                    if s.target.is_some()
                        || s.data.is_some()
                        || s.tolerance_bps.is_some()
                        || s.words.is_some()
                    {
                        bail!("{at}: oracle takes source and format");
                    }
                    let source = s.source.clone().with_context(|| format!("{at}: source"))?;
                    source
                        .parse::<ai_passport::session_label::observe::OracleSource>()
                        .with_context(|| at.clone())?;
                    let format: Format = s
                        .format
                        .as_deref()
                        .with_context(|| format!("{at}: format"))?
                        .parse()
                        .with_context(|| at.clone())?;
                    if format.is_price() || matches!(format, Format::Ascii(_)) {
                        bail!("{at}: price_sqrtx96 / price_sqrtx96_inv / ascii are for chain.read words (an oracle value is a signed number)");
                    }
                    StepKind::Oracle(OracleSpec { source, format })
                }
                k => bail!("{at}: unknown kind '{k}' (chain.read or oracle)"),
            };
            let input_hash = match &kind {
                StepKind::ChainRead(c) => chain_read_input(
                    &c.target,
                    &c.data,
                    &c.check_mask,
                    &c.signed_mask,
                    c.tolerance_bps,
                ),
                StepKind::Oracle(o) => keccak256(o.source.as_bytes()),
            };
            let step = PlanStep {
                index,
                name: s.name.clone(),
                tool_id: tool_id(&s.name),
                input_hash,
                kind,
            };
            p = plan_step(&p, step.kind_code(), &step.tool_id, &step.input_hash);
            steps.push(step);
        }
        if let Some(c) = &self.context {
            let spec = steps.iter().find_map(|s| match &s.kind {
                StepKind::ChainRead(r) if s.name == c.step && r.tolerance_bps == 0 => Some(r),
                _ => None,
            });
            let Some(spec) = spec else {
                bail!(
                    "trace.context: step {:?} must be a chain.read with toleranceBps 0",
                    c.step
                );
            };
            for w in [c.block_word, c.time_word] {
                if !has_bit(&spec.check_mask, w as usize) {
                    bail!("trace.context: word {w} is not among the step's checked words");
                }
            }
        }
        Ok(TracePlan {
            steps,
            hash: p,
            max_memory_bytes: self.memory.max_bytes,
            context: self.context.clone(),
        })
    }
}

impl TracePlan {
    /// With `trace.context`: the block number and time it names, read at the
    /// latest block. Fails if the block word is zero, i.e. there is nothing to
    /// decide, before any session is opened.
    pub async fn pinned_context(&self, url: &str) -> Result<Option<(u64, u64)>> {
        let Some(c) = &self.context else {
            return Ok(None);
        };
        let spec = self.steps.iter().find_map(|s| match &s.kind {
            StepKind::ChainRead(r) if s.name == c.step => Some(r),
            _ => None,
        });
        let spec = spec.context("trace.context: no such step")?;
        let latest = super::context::fetch_latest_block(url).await?.number;
        let seen = eth_call_at(url, &spec.target, &spec.data, latest).await?;
        let word = |i: u8| -> Result<u64> {
            let at = i as usize * 32;
            let w = seen
                .get(at..at + 32)
                .with_context(|| format!("trace.context: word {i} is past the returndata"))?;
            if w[..24].iter().any(|b| *b != 0) {
                bail!("trace.context: word {i} does not fit uint64");
            }
            Ok(u64::from_be_bytes(w[24..].try_into().expect("8 bytes")))
        };
        let (block, time) = (word(c.block_word)?, word(c.time_word)?);
        if block == 0 {
            bail!(
                "step {} is empty: nothing to decide in this slot, no session opened",
                c.step
            );
        }
        Ok(Some((block, time)))
    }

    /// What `--print-plan` prints (for the deploy script).
    pub fn describe(&self, account: &Address) -> Value {
        json!({
            "version": TRACE_VERSION,
            "account": account.to_hex(),
            "planHash": hex0x(&self.hash),
            "maxMemoryBytes": self.max_memory_bytes,
            "steps": self.steps.iter().map(|s| {
                let mut v = json!({
                    "index": s.index,
                    "name": s.name,
                    "kind": s.kind_name(),
                    "kindCode": s.kind_code(),
                    "toolId": hex0x(&s.tool_id),
                    "inputHash": hex0x(&s.input_hash),
                });
                match &s.kind {
                    StepKind::ChainRead(c) => {
                        v["target"] = json!(c.target.to_hex());
                        v["data"] = json!(hex0x(&c.data));
                        v["checkMask"] = json!(mask_hex(&c.check_mask));
                        v["signedMask"] = json!(mask_hex(&c.signed_mask));
                        v["toleranceBps"] = json!(c.tolerance_bps);
                    }
                    StepKind::Oracle(o) => v["source"] = json!(o.source),
                }
                v
            }).collect::<Vec<_>>(),
        })
    }
}

// ================================================================ step results, head, block

/// What a step produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepResult {
    /// Raw returndata at the pinned block.
    ChainRead { seen: Vec<u8> },
    /// Valid observations by ascending witness, and their lower median.
    Oracle {
        observations: Vec<Observation>,
        median: Int256,
    },
}

impl StepResult {
    pub fn output_hash(&self) -> [u8; 32] {
        match self {
            StepResult::ChainRead { seen } => keccak256(seen),
            StepResult::Oracle { median, .. } => oracle_output(median),
        }
    }
}

/// The rendered values of one step.
pub fn render_step(step: &PlanStep, res: &StepResult) -> Result<Vec<String>> {
    match (&step.kind, res) {
        (StepKind::ChainRead(c), StepResult::ChainRead { seen }) => {
            let words = seen.len() / 32;
            c.words
                .iter()
                .map(|(i, f)| {
                    let i = *i as usize;
                    if i + f.span() > words {
                        bail!(
                            "step {} {}: word {i} is not in the {}-byte return data",
                            step.index,
                            step.name,
                            seen.len()
                        );
                    }
                    if let Format::Ascii(_) = f {
                        return render_ascii(&seen[i * 32..(i + f.span()) * 32]).with_context(
                            || format!("step {} {}: word {i}", step.index, step.name),
                        );
                    }
                    let word: [u8; 32] = seen[i * 32..(i + 1) * 32].try_into().expect("32 bytes");
                    render_word(&word, *f)
                        .with_context(|| format!("step {} {}: word {i}", step.index, step.name))
                })
                .collect()
        }
        (StepKind::Oracle(o), StepResult::Oracle { median, .. }) => {
            Ok(vec![render_int(median, o.format).with_context(|| {
                format!("step {} {}", step.index, step.name)
            })?])
        }
        _ => bail!(
            "step {} {}: result of the wrong kind",
            step.index,
            step.name
        ),
    }
}

/// `traceHead` over the plan's steps and their results.
pub fn trace_head(
    chain_id: u64,
    account: &Address,
    slot: u64,
    aid_hash: &[u8; 32],
    mem_root_prev: &[u8; 32],
    plan: &TracePlan,
    results: &[StepResult],
) -> Result<[u8; 32]> {
    if results.len() != plan.steps.len() {
        bail!(
            "{} results for {} plan steps",
            results.len(),
            plan.steps.len()
        );
    }
    let mut h = header(chain_id, account, slot, aid_hash, mem_root_prev);
    for (s, r) in plan.steps.iter().zip(results) {
        h = step_hash(
            &h,
            s.index,
            s.kind_code(),
            &s.tool_id,
            &s.input_hash,
            &r.output_hash(),
        );
    }
    Ok(h)
}

/// The GUARD-TRACE block for the plan's results.
pub fn render_trace(memory: &str, plan: &TracePlan, results: &[StepResult]) -> Result<String> {
    let mut steps = Vec::new();
    for (s, r) in plan.steps.iter().zip(results) {
        steps.push((s.index, s.name.clone(), render_step(s, r)?));
    }
    Ok(render_block(memory, &steps))
}

// ================================================================ chain reads

fn block_tag(n: u64) -> String {
    format!("0x{n:x}")
}

/// `eth_call(to, data)` at block `block`.
pub async fn eth_call_at(url: &str, to: &Address, data: &[u8], block: u64) -> Result<Vec<u8>> {
    let out = rpc(
        url,
        "eth_call",
        json!([{"to": to.to_hex(), "data": hex0x(data)}, block_tag(block)]),
    )
    .await?;
    from_hex0x(out.as_str().context("eth_call: result is not a string")?)
}

fn call_data(signature: &str, words: &[[u8; 32]]) -> Vec<u8> {
    super::eth::encode_call(signature, words)
}

fn word_at(b: &[u8], i: usize) -> Result<[u8; 32]> {
    b.get(i * 32..(i + 1) * 32)
        .with_context(|| format!("return data too short for word {i}"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("word"))
}

fn small(w: &[u8; 32], bits: u32) -> Result<u64> {
    let v = u64::from_be_bytes(w[24..].try_into().expect("8 bytes"));
    if w[..24].iter().any(|&x| x != 0) || (bits < 64 && v >> bits != 0) {
        bail!("value exceeds uint{bits}");
    }
    Ok(v)
}

fn addr_of(w: &[u8; 32]) -> Result<Address> {
    if w[..12].iter().any(|&x| x != 0) {
        bail!("not an address word");
    }
    Ok(Address(w[12..].try_into().unwrap()))
}

/// `TraceVerifier.config(account)`, or the same fields of
/// `ZkSlotVerifier.config(account, aidHash)` (guard `docs/ZK-SLOT.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierConfig {
    /// TraceVerifier: the inner verifier; ZkSlotVerifier: the SP1 verifier.
    /// Zero: not configured.
    pub inner: Address,
    pub plan_hash: [u8; 32],
    pub max_observation_age: u64,
    pub max_memory_bytes: u32,
    pub oracle_threshold: u8,
    pub oracle_size: u8,
    pub oracle_set_id: u64,
    /// The verifier is a `ZkSlotVerifier`: no oracle set to read here.
    pub zk_slot: bool,
}

pub fn decode_config(b: &[u8]) -> Result<VerifierConfig> {
    Ok(VerifierConfig {
        inner: addr_of(&word_at(b, 0)?)?,
        plan_hash: word_at(b, 1)?,
        max_observation_age: small(&word_at(b, 2)?, 64)?,
        max_memory_bytes: small(&word_at(b, 3)?, 32)? as u32,
        oracle_threshold: small(&word_at(b, 4)?, 8)? as u8,
        oracle_size: small(&word_at(b, 5)?, 8)? as u8,
        oracle_set_id: small(&word_at(b, 6)?, 64)?,
        zk_slot: false,
    })
}

/// `ZkSlotVerifier.config(account, aidHash)` return data: `(sp1Verifier,
/// programVKey, policyHash, beacon, planHash, maxStalenessSecs,
/// maxDecisionAgeSecs, maxSessionAge, abortGraceSlack, maxObservationAge,
/// maxMemoryBytes, allowTestKeys)`.
pub fn decode_zk_slot_config(b: &[u8]) -> Result<VerifierConfig> {
    if b.len() != 12 * 32 {
        bail!("ZkSlotVerifier.config: {} bytes, expected 384", b.len());
    }
    Ok(VerifierConfig {
        inner: addr_of(&word_at(b, 0)?)?,
        plan_hash: word_at(b, 4)?,
        max_observation_age: small(&word_at(b, 9)?, 64)?,
        max_memory_bytes: small(&word_at(b, 10)?, 32)? as u32,
        oracle_threshold: 0,
        oracle_size: 0,
        oracle_set_id: 0,
        zk_slot: true,
    })
}

/// `oracleSet(account)` return data: `(address[] witnesses, uint8 threshold)`.
pub fn decode_oracle_set(b: &[u8]) -> Result<(Vec<Address>, u8)> {
    let off = small(&word_at(b, 0)?, 32)? as usize;
    let k = small(&word_at(b, 1)?, 8)? as u8;
    if !off.is_multiple_of(32) {
        bail!("oracleSet: bad offset");
    }
    let n = small(&word_at(b, off / 32)?, 32)? as usize;
    if n > MAX_ORACLE_WITNESSES {
        bail!("oracleSet: {n} witnesses");
    }
    let ws = (0..n)
        .map(|i| addr_of(&word_at(b, off / 32 + 1 + i)?))
        .collect::<Result<Vec<_>>>()?;
    Ok((ws, k))
}

/// The account's configuration of `verifier`: a `TraceVerifier`
/// (`config(account)`), else a `ZkSlotVerifier` (`config(account, aidHash)`,
/// which has no `config(address)`, so the first call reverts).
pub async fn read_config(
    url: &str,
    verifier: &Address,
    account: &Address,
    aid_hash: &[u8; 32],
    block: u64,
) -> Result<VerifierConfig> {
    let trace = eth_call_at(
        url,
        verifier,
        &call_data("config(address)", &[account.word()]),
        block,
    )
    .await;
    let err = match trace {
        Ok(b) => return decode_config(&b).context("TraceVerifier.config(account)"),
        Err(e) => e,
    };
    let b = eth_call_at(
        url,
        verifier,
        &call_data("config(address,bytes32)", &[account.word(), *aid_hash]),
        block,
    )
    .await
    .with_context(|| {
        format!(
            "neither TraceVerifier.config(account) ({err:#}) nor ZkSlotVerifier.config(account, aidHash)"
        )
    })?;
    decode_zk_slot_config(&b).context("ZkSlotVerifier.config(account, aidHash)")
}

/// Whether `account`'s evidence verifier (`GuardAccount.config().verifier`,
/// word 3) is a `ZkSlotVerifier`: it answers `config(account, aidHash)` with
/// the 12 words of its config. A verifier without that function reverts
/// (the node answers that the execution reverted): not one. Any other
/// failure, an RPC error that is not a revert (a rate limit, a node without
/// the state) included, is an error, so the caller fails closed (audit A1,
/// recheck 2; O-6, recheck 3).
pub async fn account_uses_zk_slot(
    url: &str,
    account: &Address,
    aid_hash: &[u8; 32],
    block: u64,
) -> Result<bool> {
    let cfg = eth_call_at(url, account, &call_data("config()", &[]), block)
        .await
        .context("GuardAccount.config()")?;
    let verifier = addr_of(&word_at(&cfg, 3)?).context("GuardAccount.config().verifier")?;
    let zk = eth_call_at(
        url,
        &verifier,
        &call_data("config(address,bytes32)", &[account.word(), *aid_hash]),
        block,
    )
    .await;
    match zk {
        Ok(b) => Ok(decode_zk_slot_config(&b).is_ok()),
        Err(e) if super::context::is_revert(&e) => Ok(false),
        Err(e) => Err(e.context(format!(
            "is {} a ZkSlotVerifier? config(account, aidHash)",
            verifier.to_hex()
        ))),
    }
}

pub async fn read_memory_root(
    url: &str,
    verifier: &Address,
    account: &Address,
    block: u64,
) -> Result<[u8; 32]> {
    let b = eth_call_at(
        url,
        verifier,
        &call_data("memoryRoot(address)", &[account.word()]),
        block,
    )
    .await
    .context("TraceVerifier.memoryRoot(account)")?;
    word_at(&b, 0).context("TraceVerifier.memoryRoot(account)")
}

pub async fn read_oracle_set(
    url: &str,
    verifier: &Address,
    account: &Address,
    block: u64,
) -> Result<(Vec<Address>, u8)> {
    let b = eth_call_at(
        url,
        verifier,
        &call_data("oracleSet(address)", &[account.word()]),
        block,
    )
    .await
    .context("TraceVerifier.oracleSet(account)")?;
    decode_oracle_set(&b).context("TraceVerifier.oracleSet(account)")
}

pub fn memory_written_topic() -> [u8; 32] {
    keccak256(b"MemoryWritten(address,uint64,bytes32,bytes)")
}

/// `(root, memoryBytes)` from a `MemoryWritten` log's data.
pub fn decode_memory_written(data: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
    let root = word_at(data, 0)?;
    let off = small(&word_at(data, 1)?, 32)? as usize;
    let len = small(
        &data
            .get(off..off + 32)
            .context("MemoryWritten: bad offset")?
            .try_into()
            .unwrap(),
        32,
    )? as usize;
    let bytes = data
        .get(off + 32..off + 32 + len)
        .context("MemoryWritten: data too short")?
        .to_vec();
    Ok((root, bytes))
}

/// The latest `MemoryWritten(account, ..)` up to `to_block`: `(root, bytes)`.
pub async fn latest_memory_log(
    url: &str,
    verifier: &Address,
    account: &Address,
    from_block: u64,
    to_block: u64,
) -> Result<Option<([u8; 32], Vec<u8>)>> {
    let logs = rpc(
        url,
        "eth_getLogs",
        json!([{
            "address": verifier.to_hex(),
            "topics": [hex0x(&memory_written_topic()), hex0x(&account.word())],
            "fromBlock": block_tag(from_block),
            "toBlock": block_tag(to_block),
        }]),
    )
    .await
    .context("eth_getLogs MemoryWritten")?;
    let hexnum = |v: &Value| -> u64 {
        v.as_str()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0)
    };
    let last = logs
        .as_array()
        .context("eth_getLogs: not an array")?
        .iter()
        .filter(|l| l["removed"] != Value::Bool(true))
        .max_by_key(|l| (hexnum(&l["blockNumber"]), hexnum(&l["logIndex"])));
    match last {
        None => Ok(None),
        Some(l) => {
            let data = from_hex0x(l["data"].as_str().context("log data")?)?;
            Ok(Some(decode_memory_written(&data)?))
        }
    }
}

// ================================================================ memory store

/// Content-addressed local memory: `<dir>/<account>/<root>.txt`. A text is
/// used only for the root the chain shows, so writing a slot's new memory
/// before its outcome lands is harmless.
#[derive(Debug, Clone)]
pub struct MemoryStore {
    pub dir: PathBuf,
}

impl MemoryStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn path(&self, account: &Address, root: &[u8; 32]) -> PathBuf {
        self.dir
            .join(account.to_hex())
            .join(format!("{}.txt", hex0x(root)))
    }

    /// The text for `root` if stored (and it hashes to `root`).
    pub fn load(&self, account: &Address, root: &[u8; 32]) -> Result<Option<String>> {
        if *root == [0; 32] {
            return Ok(Some(String::new()));
        }
        let p = self.path(account, root);
        match std::fs::read(&p) {
            Ok(b) => {
                if mem_root(&b) != *root {
                    warn!("{} does not hash to its root; ignoring it", p.display());
                    return Ok(None);
                }
                Ok(Some(String::from_utf8(b).with_context(|| {
                    format!("{} is not UTF-8", p.display())
                })?))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
        }
    }

    /// Store `text` under its root; returns the path (None for the empty memory).
    pub fn save(&self, account: &Address, text: &str) -> Result<Option<PathBuf>> {
        if text.is_empty() {
            return Ok(None);
        }
        let p = self.path(account, &mem_root(text.as_bytes()));
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
        }
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, text.as_bytes())
            .with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, &p).with_context(|| format!("writing {}", p.display()))?;
        Ok(Some(p))
    }
}

/// The memory text for `root`: the local store, else the latest
/// `MemoryWritten` log (saved to the store); fails clearly otherwise.
pub async fn resolve_memory(
    url: &str,
    verifier: &Address,
    account: &Address,
    root: &[u8; 32],
    block: u64,
    from_block: u64,
    store: &MemoryStore,
) -> Result<String> {
    if let Some(t) = store.load(account, root)? {
        return Ok(t);
    }
    info!(
        "  memory root {} not in the local store {}: rebuilding it from MemoryWritten logs",
        hex0x(root),
        store.dir.display()
    );
    match latest_memory_log(url, verifier, account, from_block, block).await? {
        Some((log_root, bytes)) if log_root == *root && mem_root(&bytes) == *root => {
            let text = String::from_utf8(bytes)
                .context("the memory in the latest MemoryWritten log is not UTF-8")?;
            store.save(account, &text)?;
            Ok(text)
        }
        Some((log_root, _)) => bail!(
            "memoryRoot(account) is {} but the latest MemoryWritten log (blocks {from_block}..={block}) has root {} \
             (every write, the root's setMemory reset included, is logged, so this should not happen: is the RPC's \
             log index complete?); put the memory text in {} or reset the memory with setMemory",
            hex0x(root),
            hex0x(&log_root),
            store.path(account, root).display()
        ),
        None => bail!(
            "memoryRoot(account) is {} but there is no MemoryWritten log for the account in blocks {from_block}..={block} \
             and no local copy ({}); set [guard] trace_logs_from_block or restore the memory text",
            hex0x(root),
            store.path(account, root).display()
        ),
    }
}

// ================================================================ oracle observations

/// Ask every witness URL (`POST <url>/observe`) and keep the valid
/// observations: signed by the claimed witness for this step, the witness in
/// `oracle_set`, `earliest <= observedAt <= deadline`, one per witness.
/// Returns them by ascending witness (at most 16) or fails below `k`.
pub async fn collect_observations(
    http: &reqwest::Client,
    urls: &[String],
    req: &ObserveRequest,
    oracle_set: &[Address],
    k: usize,
    earliest: u64,
    deadline: u64,
) -> Result<Vec<Observation>> {
    let mut good: Vec<Observation> = Vec::new();
    let mut notes = Vec::new();
    for url in urls {
        let endpoint = format!("{}/observe", url.trim_end_matches('/'));
        let res: Result<Observation> = async {
            let resp = http
                .post(&endpoint)
                .timeout(OBSERVE_TIMEOUT)
                .json(req)
                .send()
                .await?;
            let status = resp.status();
            let body = resp.text().await?;
            if !status.is_success() {
                bail!(
                    "HTTP {status}: {}",
                    body.chars().take(300).collect::<String>()
                );
            }
            let o: Observation = serde_json::from_str(&body).context("observation JSON")?;
            o.verify_for(req)?;
            Ok(o)
        }
        .await;
        match res {
            Ok(o) => {
                let wa = Address(o.witness);
                if !oracle_set.contains(&wa) {
                    notes.push(format!(
                        "{url}: witness {} is not in oracleSet(account)",
                        wa.to_hex()
                    ));
                } else if o.observed_at < earliest || o.observed_at > deadline {
                    notes.push(format!(
                        "{url}: observedAt {} outside [{earliest}, {deadline}]",
                        o.observed_at
                    ));
                } else if good.iter().any(|g| g.witness == o.witness) {
                    notes.push(format!("{url}: witness {} answered twice", wa.to_hex()));
                } else {
                    good.push(o);
                }
            }
            Err(e) => notes.push(format!("{endpoint}: {e:#}")),
        }
    }
    good.sort_by_key(|o| o.witness);
    good.truncate(MAX_ORACLE_WITNESSES);
    if k == 0 || good.len() < k {
        bail!(
            "step {} {}: {} valid observation(s), need {k} (oracleSet threshold){}{}",
            req.step,
            req.name,
            good.len(),
            if notes.is_empty() { "" } else { ": " },
            notes.join("; ")
        );
    }
    for n in notes {
        warn!("  {n}");
    }
    Ok(good)
}

// ================================================================ the traced slot

/// Everything [`prepare`] needs besides the plan.
#[derive(Clone)]
pub struct TraceInputs<'a> {
    pub rpc_url: &'a str,
    pub verifier: Address,
    pub chain_id: u64,
    pub account: Address,
    pub slot: u64,
    pub aid_hash: [u8; 32],
    /// The pinned block (the GUARD-CONTEXT blockNumber).
    pub block: u64,
    pub not_before: u64,
    pub deadline: u64,
    pub store: &'a MemoryStore,
    pub witnesses: &'a [String],
    pub logs_from_block: u64,
    pub http: reqwest::Client,
    /// The account's sessionHost key: signs each `/observe` request
    /// (`hostSignature`); required when the plan has an oracle step.
    pub host_key: Option<&'a SessionSigner>,
}

/// A trace ready for the model call.
#[derive(Debug, Clone)]
pub struct PreparedTrace {
    pub plan: TracePlan,
    pub block: u64,
    pub mem_root_prev: [u8; 32],
    pub memory: String,
    pub results: Vec<StepResult>,
    pub trace_head: [u8; 32],
    pub rendered: String,
    /// Effective memory limit: min(aid maxBytes, the verifier's maxMemoryBytes).
    pub max_memory_bytes: u32,
    /// Wall time of the chain side (verifier config, memory root and text, `chain.read` steps, oracle set), ms.
    pub chain_ms: u64,
    /// Wall time of the `oracle` steps' `/observe` rounds, ms.
    pub observe_ms: u64,
    /// The account's verifier is a `ZkSlotVerifier`: the slot needs a proof.
    pub zk_slot: bool,
}

/// Reads that the contract lets grow in an action (the account's own `balanceOf`, or bit 15 of `toleranceBps`): in a
/// "no action" a rise past 1% voids the outcome unless the account set a dust allowance for the target on its
/// verifier (audit recheck C5-1).
pub fn rising_read_targets(plan: &TracePlan, account: &Address) -> Vec<Address> {
    let mut own = vec![0x70, 0xa0, 0x82, 0x31];
    own.extend_from_slice(&account.word());
    let mut out: Vec<Address> = Vec::new();
    for step in &plan.steps {
        if let StepKind::ChainRead(r) = &step.kind {
            if (r.data == own || r.tolerance_bps & 0x8000 != 0) && !out.contains(&r.target) {
                out.push(r.target);
            }
        }
    }
    out
}

/// Audit recheck C5-1: with an abort penalty, one unit of dust sent by a stranger to a read the slot shows voids an
/// honest "no action" and pays the stranger the reward, unless the account set a dust allowance (worth more than the
/// reward) for that target. Refuse to open the slot while any allowance is 0. The agent cannot price tokens, so
/// "worth more than the reward" stays the owner's to check; the values are logged.
async fn check_dust_allowances(
    plan: &TracePlan,
    rpc_url: &str,
    account: &Address,
    verifier: &Address,
    block: u64,
    slot: u64,
) -> Result<()> {
    let targets = rising_read_targets(plan, account);
    if targets.is_empty() {
        return Ok(());
    }
    let policy = eth_call_at(rpc_url, account, &keccak256(b"sessionPolicy()")[..4], block).await;
    let policy = match policy {
        Ok(p) if p.len() >= 160 => p,
        Ok(_) => return Ok(()),
        Err(e) if super::context::is_revert(&e) => return Ok(()),
        Err(e) => return Err(e.context("sessionPolicy() of the account")),
    };
    let word = |i: usize| u128::from_be_bytes(policy[i * 32 + 16..i * 32 + 32].try_into().unwrap());
    let (penalty, reward) = (word(3), word(4));
    if penalty == 0 {
        return Ok(());
    }
    let sel = &keccak256(b"dustAllowance(address,address)")[..4];
    for t in targets {
        let mut data = sel.to_vec();
        data.extend_from_slice(&account.word());
        data.extend_from_slice(&t.word());
        let allowance = match eth_call_at(rpc_url, verifier, &data, block).await {
            Ok(b) if b.len() >= 32 => b[..32].to_vec(),
            Ok(_) => vec![0; 32],
            Err(e) if super::context::is_revert(&e) => vec![0; 32],
            Err(e) => return Err(e.context("dustAllowance(account, target) of the verifier")),
        };
        if allowance.iter().all(|b| *b == 0) {
            bail!(
                "slot {}: the account has an abort penalty ({penalty} wei, reward {reward}) and no dust allowance for \
                 {} on its verifier {}: one unit sent by a stranger would void an honest \"no action\" and slash the \
                 host. The account calls setDustAllowance({}, amount) on the verifier, with an amount worth more than \
                 the reward and well below the balance (no session opened)",
                slot,
                t.to_hex(),
                verifier.to_hex(),
                t.to_hex()
            );
        }
        info!(
            "  dust allowance for {}: {} (must be worth more than the reward {reward} wei)",
            t.to_hex(),
            hex0x(&allowance)
        );
    }
    Ok(())
}

/// Run the plan at the pinned block (see the module docs).
pub async fn prepare(plan: &TracePlan, x: &TraceInputs<'_>) -> Result<PreparedTrace> {
    let url = x.rpc_url;
    let t_start = std::time::Instant::now();
    let mut observe = std::time::Duration::ZERO;
    let config = read_config(url, &x.verifier, &x.account, &x.aid_hash, x.block).await?;
    if config.inner == Address([0; 20]) {
        bail!(
            "the account {} has not configured TraceVerifier {} (config(account).inner is zero)",
            x.account.to_hex(),
            x.verifier.to_hex()
        );
    }
    check_dust_allowances(plan, x.rpc_url, &x.account, &x.verifier, x.block, x.slot).await?;
    if config.plan_hash != plan.hash {
        bail!(
            "TraceVerifier pins planHash {} for the account, the AID's trace section gives {} \
             (configure the verifier with the plan from --print-plan)",
            hex0x(&config.plan_hash),
            hex0x(&plan.hash)
        );
    }
    if config.max_memory_bytes != plan.max_memory_bytes {
        warn!(
            "  aid.trace.memory.maxBytes {} differs from the verifier's maxMemoryBytes {}; using the smaller",
            plan.max_memory_bytes, config.max_memory_bytes
        );
    }
    let mem_root_prev = read_memory_root(url, &x.verifier, &x.account, x.block).await?;
    let memory = resolve_memory(
        url,
        &x.verifier,
        &x.account,
        &mem_root_prev,
        x.block,
        x.logs_from_block,
        x.store,
    )
    .await?;
    info!(
        "  trace: block {}, memory root {} ({} bytes)",
        x.block,
        hex0x(&mem_root_prev),
        memory.len()
    );
    let mut oracle_set: Option<(Vec<Address>, u8)> = None;
    let mut results = Vec::new();
    for s in &plan.steps {
        let r = match &s.kind {
            StepKind::ChainRead(c) => {
                let seen = eth_call_at(url, &c.target, &c.data, x.block)
                    .await
                    .with_context(|| format!("step {} {} (chain.read)", s.index, s.name))?;
                StepResult::ChainRead { seen }
            }
            StepKind::Oracle(_) if config.zk_slot => bail!(
                "step {} {}: the ZkSlotVerifier path does not take oracle steps from this agent (no oracleSet list to read)",
                s.index,
                s.name
            ),
            StepKind::Oracle(o) => {
                if oracle_set.is_none() {
                    oracle_set =
                        Some(read_oracle_set(url, &x.verifier, &x.account, x.block).await?);
                }
                let (set, k) = oracle_set.as_ref().expect("read above");
                if *k == 0 {
                    bail!(
                        "step {} {} is an oracle step but the account has no oracle set (setOracle)",
                        s.index,
                        s.name
                    );
                }
                if x.witnesses.is_empty() {
                    bail!("step {} {} is an oracle step: give the witnesses' URLs (--observe-witness)", s.index, s.name);
                }
                let host = x.host_key.with_context(|| {
                    format!(
                        "step {} {} is an oracle step: the witnesses only answer requests signed by the \
                         account's sessionHost (set its key)",
                        s.index, s.name
                    )
                })?;
                let mut req = ObserveRequest {
                    chain_id: x.chain_id,
                    account: x.account.0,
                    slot: x.slot,
                    step: s.index,
                    name: s.name.clone(),
                    source: o.source.clone(),
                    host_signature: String::new(),
                };
                req.sign_as_host(host).with_context(|| {
                    format!("step {} {}: signing the /observe request", s.index, s.name)
                })?;
                let earliest = x.not_before.saturating_sub(config.max_observation_age);
                let t_obs = std::time::Instant::now();
                let observations = collect_observations(
                    &x.http,
                    x.witnesses,
                    &req,
                    set,
                    // GuardTrace.oracleQuorum: max(k, 2(n - k) + 1) observations, so no subset choice
                    // lets one lying witness set the median (audit B4).
                    (*k as usize).max(2 * set.len().saturating_sub(*k as usize) + 1),
                    earliest,
                    x.deadline,
                )
                .await?;
                observe += t_obs.elapsed();
                let median =
                    lower_median(&observations.iter().map(|o| o.value).collect::<Vec<_>>())
                        .expect("k >= 1 observations");
                StepResult::Oracle {
                    observations,
                    median,
                }
            }
        };
        results.push(r);
    }
    let head = trace_head(
        x.chain_id,
        &x.account,
        x.slot,
        &x.aid_hash,
        &mem_root_prev,
        plan,
        &results,
    )?;
    let rendered = render_trace(&memory, plan, &results)?;
    Ok(PreparedTrace {
        zk_slot: config.zk_slot,
        plan: plan.clone(),
        block: x.block,
        mem_root_prev,
        memory,
        results,
        trace_head: head,
        rendered,
        max_memory_bytes: plan.max_memory_bytes.min(config.max_memory_bytes),
        chain_ms: t_start.elapsed().saturating_sub(observe).as_millis() as u64,
        observe_ms: observe.as_millis() as u64,
    })
}

impl PreparedTrace {
    /// `trace-bundle.json` (section 8).
    pub fn bundle(
        &self,
        chain_id: u64,
        account: &Address,
        slot: u64,
        aid_hash: &[u8; 32],
        verifier: &Address,
    ) -> Value {
        let steps: Vec<Value> = self
            .plan
            .steps
            .iter()
            .zip(&self.results)
            .map(|(s, r)| match (&s.kind, r) {
                (StepKind::ChainRead(c), StepResult::ChainRead { seen }) => json!({
                    "index": s.index, "name": s.name, "kind": "chain.read",
                    "target": c.target.to_hex(), "data": hex0x(&c.data),
                    "checkMask": mask_hex(&c.check_mask), "signedMask": mask_hex(&c.signed_mask),
                    "toleranceBps": c.tolerance_bps, "seen": hex0x(seen),
                }),
                (StepKind::Oracle(o), StepResult::Oracle { observations, .. }) => json!({
                    "index": s.index, "name": s.name, "kind": "oracle",
                    "source": o.source, "inputHash": hex0x(&s.input_hash),
                    "observations": observations,
                }),
                _ => Value::Null,
            })
            .collect();
        json!({
            "version": TRACE_VERSION,
            "chainId": chain_id,
            "account": account.to_hex(),
            "slot": slot,
            "aidHash": hex0x(aid_hash),
            "traceVerifier": verifier.to_hex(),
            "blockNumber": self.block,
            "memRootPrev": hex0x(&self.mem_root_prev),
            "memory": self.memory,
            "steps": steps,
            "traceHead": hex0x(&self.trace_head),
            "rendered": self.rendered,
        })
    }

    /// Write the bundle into `slot_dir`.
    pub fn write_bundle(&self, slot_dir: &Path, bundle: &Value) -> Result<PathBuf> {
        std::fs::create_dir_all(slot_dir)?;
        let p = slot_dir.join(BUNDLE_FILE);
        std::fs::write(&p, serde_json::to_string_pretty(bundle)?)
            .with_context(|| format!("writing {}", p.display()))?;
        Ok(p)
    }
}

/// What the reply did to memory, and the outcome's `inputCommitment`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceOutcome {
    pub memory_written: bool,
    pub new_memory: Option<String>,
    pub mem_root_new: [u8; 32],
    pub input_commitment: [u8; 32],
    pub problems: Vec<String>,
}

impl TraceOutcome {
    /// From the guard block's optional `memory`.
    pub fn from_reply(
        trace_head: &[u8; 32],
        mem_root_prev: &[u8; 32],
        memory: Option<&str>,
        max_bytes: u32,
    ) -> Self {
        let mut problems = Vec::new();
        if let Some(m) = memory {
            if m.len() > max_bytes as usize {
                problems.push(format!(
                    "the reply's memory is {} bytes, more than the {max_bytes} allowed",
                    m.len()
                ));
            }
            // Rendered next slot inside the block as a JSON string, which
            // does not escape the markers: the block would no longer occur
            // exactly once and every later slot would be refused.
            // The proof's check_new_memory list: GUARD-CONTEXT too (recheck 14).
            if ["GUARD-TRACE-BEGIN", "GUARD-TRACE-END", "GUARD-CONTEXT"]
                .iter()
                .any(|marker| m.contains(marker))
            {
                problems.push(
                    "the reply's memory contains a GUARD marker (it would break the next slots' block)"
                        .to_string(),
                );
            }
        }
        let mem_root_new = match memory {
            Some(m) => mem_root(m.as_bytes()),
            None => *mem_root_prev,
        };
        Self {
            memory_written: memory.is_some(),
            new_memory: memory.map(str::to_string),
            mem_root_new,
            input_commitment: commit(trace_head, &mem_root_new),
            problems,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!("../../../cli/fixtures/trace-v1.json");
    const RENDER: &str = include_str!("../../../cli/fixtures/trace-render-v1.json");

    fn v() -> Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    fn b32(x: &Value) -> [u8; 32] {
        super::super::eth::parse_b32(x.as_str().unwrap()).unwrap()
    }

    fn bytes(x: &Value) -> Vec<u8> {
        from_hex0x(x.as_str().unwrap()).unwrap()
    }

    // --- a tiny ABI reader for the vector's `stepsAbi` (Step[]) ---
    fn word(a: &[u8], off: usize) -> [u8; 32] {
        a[off..off + 32].try_into().unwrap()
    }
    fn num(a: &[u8], off: usize) -> usize {
        u64::from_be_bytes(word(a, off)[24..].try_into().unwrap()) as usize
    }
    fn dyn_bytes(a: &[u8], off: usize) -> Vec<u8> {
        let n = num(a, off);
        a[off + 32..off + 32 + n].to_vec()
    }

    struct VStep {
        kind: u8,
        tool_id: [u8; 32],
        payload: Vec<u8>,
    }

    fn decode_steps(a: &[u8]) -> Vec<VStep> {
        let arr = num(a, 0);
        let n = num(a, arr);
        let base = arr + 32;
        (0..n)
            .map(|j| {
                let so = base + num(a, base + 32 * j);
                VStep {
                    kind: word(a, so)[31],
                    tool_id: word(a, so + 32),
                    payload: dyn_bytes(a, so + num(a, so + 64)),
                }
            })
            .collect()
    }

    /// (target, data, checkMask, signedMask, tol, seen)
    fn decode_chain_read(p: &[u8]) -> (Address, Vec<u8>, [u8; 32], [u8; 32], u16, Vec<u8>) {
        let t = num(p, 0);
        (
            addr_of(&word(p, t)).unwrap(),
            dyn_bytes(p, t + num(p, t + 32)),
            word(p, t + 64),
            word(p, t + 96),
            num(p, t + 128) as u16,
            dyn_bytes(p, t + num(p, t + 160)),
        )
    }

    /// (inputHash, [(witness, value, observedAt, signature)])
    fn decode_oracle(p: &[u8]) -> ([u8; 32], Vec<Observation>) {
        let t = num(p, 0);
        let arr = t + num(p, t + 32);
        let n = num(p, arr);
        let base = arr + 32;
        let obs = (0..n)
            .map(|j| {
                let o = base + num(p, base + 32 * j);
                Observation {
                    witness: addr_of(&word(p, o)).unwrap().0,
                    value: Int256(word(p, o + 32)),
                    observed_at: num(p, o + 64) as u64,
                    signature: hex0x(&dyn_bytes(p, o + num(p, o + 96))),
                }
            })
            .collect();
        (word(p, t), obs)
    }

    /// The vector's plan written as an AID trace section.
    fn vector_aid(usdc: &Address) -> AidTrace {
        let v = v();
        serde_json::from_value(json!({
            "version": "guard.trace.v1",
            "memory": {"maxBytes": 1024},
            "steps": [
                {"name": "eth_price_onchain", "kind": "chain.read", "target": v["priceTarget"],
                 "data": v["priceData"], "toleranceBps": 50, "words": [{"index": 0, "format": "units(18)"}]},
                {"name": "usdc_balance", "kind": "chain.read", "target": usdc.to_hex(),
                 "data": "0x70a08231<account>", "toleranceBps": 0, "words": [{"index": 0, "format": "units(6)"}]},
                {"name": "eth_usd", "kind": "oracle",
                 "source": "GET https://api.example.org/price?ids=ethereum#/ethereum/usd*1e8", "format": "units(8)"}
            ]
        }))
        .unwrap()
    }

    /// guard `test/Trace.t.sol` `test_writeVectors`: header, plan hash (from
    /// an AID section), the chained trace head, memory root and commitment.
    #[test]
    fn trace_v1_vectors() {
        let v = v();
        let account = Address::parse(v["account"].as_str().unwrap()).unwrap();
        let chain_id = v["chainId"].as_u64().unwrap();
        let slot = v["slot"].as_u64().unwrap();
        let aid_hash = b32(&v["aidHash"]);
        let prev = b32(&v["memRootPrev"]);
        assert_eq!(
            hex0x(&header(chain_id, &account, slot, &aid_hash, &prev)),
            v["header"].as_str().unwrap()
        );
        let target = Address::parse(v["priceTarget"].as_str().unwrap()).unwrap();
        let one = {
            let mut m = [0u8; 32];
            m[31] = 1;
            m
        };
        assert_eq!(
            hex0x(&chain_read_input(
                &target,
                &bytes(&v["priceData"]),
                &one,
                &[0; 32],
                50
            )),
            v["priceInputHash"].as_str().unwrap()
        );

        let steps = decode_steps(&bytes(&v["stepsAbi"]));
        assert_eq!(steps.len(), 3);
        let (pt, pd, pm, ps, ptol, pseen) = decode_chain_read(&steps[0].payload);
        assert_eq!(
            (pt, pd.clone(), pm, ps, ptol),
            (target, bytes(&v["priceData"]), one, [0; 32], 50)
        );
        assert_eq!(pseen, bytes(&v["priceSeen"]));
        let (usdc, bd, _, _, _, bseen) = decode_chain_read(&steps[1].payload);
        let (oin, obs) = decode_oracle(&steps[2].payload);
        assert_eq!(oin, b32(&v["oracleInputHash"]));
        assert_eq!(steps[2].tool_id, b32(&v["toolIdOracle"]));
        assert_eq!(steps[2].kind, KIND_ORACLE);

        // The AID section gives the contract's plan (and the same step inputs).
        let plan = vector_aid(&usdc).plan(&account).unwrap();
        assert_eq!(hex0x(&plan.hash), v["planHash"].as_str().unwrap());
        assert_eq!(plan.steps[1].tool_id, steps[1].tool_id);
        match &plan.steps[1].kind {
            StepKind::ChainRead(c) => assert_eq!(c.data, bd),
            _ => panic!(),
        }

        // Observations: signed by the vector witnesses, lower median 2500e8.
        let req = ObserveRequest {
            chain_id,
            account: account.0,
            slot,
            step: 3,
            name: "eth_usd".into(),
            source: "GET https://api.example.org/price?ids=ethereum#/ethereum/usd*1e8".into(),
            host_signature: String::new(),
        };
        for o in &obs {
            o.verify_for(&req).unwrap();
        }
        let median = lower_median(&obs.iter().map(|o| o.value).collect::<Vec<_>>()).unwrap();
        assert_eq!(median, Int256::from_i128(2500_0000_0000));
        let results = vec![
            StepResult::ChainRead { seen: pseen },
            StepResult::ChainRead { seen: bseen },
            StepResult::Oracle {
                observations: obs,
                median,
            },
        ];
        let head = trace_head(chain_id, &account, slot, &aid_hash, &prev, &plan, &results).unwrap();
        assert_eq!(hex0x(&head), v["traceHead"].as_str().unwrap());
        let mem = bytes(&v["newMemory"]);
        assert_eq!(hex0x(&mem_root(&mem)), v["memRootNew"].as_str().unwrap());
        let out =
            TraceOutcome::from_reply(&head, &prev, Some(std::str::from_utf8(&mem).unwrap()), 1024);
        assert_eq!(
            hex0x(&out.input_commitment),
            v["inputCommitment"].as_str().unwrap()
        );
        assert!(out.memory_written && out.problems.is_empty());
        // Unchanged memory keeps the previous root; empty memory clears it.
        let keep = TraceOutcome::from_reply(&head, &[7; 32], None, 1024);
        assert_eq!(keep.mem_root_new, [7; 32]);
        assert!(!keep.memory_written);
        let clear = TraceOutcome::from_reply(&head, &[7; 32], Some(""), 1024);
        assert_eq!(clear.mem_root_new, [0; 32]);
        assert!(clear.memory_written);
        assert!(!TraceOutcome::from_reply(&head, &prev, Some("xx"), 1)
            .problems
            .is_empty());
        assert!(
            !TraceOutcome::from_reply(&head, &prev, Some("x GUARD-TRACE-END"), 1024)
                .problems
                .is_empty()
        );
        // Rendering of the vector steps.
        let r = render_trace("", &plan, &results).unwrap();
        assert_eq!(
            r,
            "GUARD-TRACE-BEGIN v1\nmemory: \"\"\nstep 1 eth_price_onchain = 2500.000000\nstep 2 usdc_balance = 2500.000000\nstep 3 eth_usd = 2500.000000\nGUARD-TRACE-END"
        );
    }

    fn padded(text: &str, words: usize) -> Vec<u8> {
        let mut b = text.as_bytes().to_vec();
        b.resize(words * 32, 0);
        b
    }

    #[test]
    fn ascii_words() {
        assert_eq!(render_ascii(&padded("", 2)).unwrap(), "\"\"");
        let long = "x".repeat(64);
        assert_eq!(
            render_ascii(&padded(&long, 2)).unwrap(),
            format!("\"{long}\"")
        );
        assert_eq!(render_ascii(&padded("a \"b\"", 1)).unwrap(), r#""a \"b\"""#);
        let mut gap = padded("ab", 1);
        gap[9] = b'c';
        for bad in [
            gap,
            padded("a\nb", 1),
            padded("\u{e9}", 1),
            padded("x GUARD-TRACE-END", 1),
        ] {
            assert!(render_ascii(&bad).is_err(), "{bad:?}");
        }
        assert!("ascii(0)".parse::<Format>().is_err());
        assert!("ascii(100)".parse::<Format>().is_err());
        assert!(render_word(&[0; 32], Format::Ascii(1)).is_err());
    }

    fn docket_aid(words: Value, extra: Value) -> Result<TracePlan> {
        let mut v = json!({"version": TRACE_VERSION, "memory": {"maxBytes": 0}, "steps": [
            {"name": "docket", "kind": "chain.read", "target": format!("0x{}", "11".repeat(20)),
             "data": "0x01020304", "toleranceBps": 0, "words": words}]});
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        serde_json::from_value::<AidTrace>(v)?.plan(&Address([0; 20]))
    }

    #[test]
    fn ascii_spans_in_a_plan() {
        let w = json!([{"index": 0, "format": "uint"}, {"index": 1, "format": "ascii(3)"}]);
        let plan = docket_aid(w, json!({})).unwrap();
        let StepKind::ChainRead(c) = &plan.steps[0].kind else {
            panic!()
        };
        assert_eq!(mask_hex(&c.check_mask), "0xf");
        let mut seen = vec![0; 31];
        seen.push(7);
        seen.extend(padded("ship it", 3));
        let r = StepResult::ChainRead { seen: seen.clone() };
        assert_eq!(
            render_step(&plan.steps[0], &r).unwrap(),
            ["7", "\"ship it\""]
        );
        seen.truncate(96);
        assert!(render_step(&plan.steps[0], &StepResult::ChainRead { seen }).is_err());
        for bad in [
            json!([{"index": 1, "format": "ascii(3)"}, {"index": 3, "format": "uint"}]),
            json!([{"index": 250, "format": "ascii(7)"}]),
        ] {
            assert!(docket_aid(bad, json!({})).is_err());
        }
        assert!(docket_aid(json!([{"index": 249, "format": "ascii(7)"}]), json!({})).is_ok());
    }

    #[test]
    fn host_text_values() {
        let w = json!([{"index": 0, "format": "uint"}]);
        for (x, ok) in [("none", true), ("allowed", true), ("some", false)] {
            assert_eq!(
                docket_aid(w.clone(), json!({"hostText": x})).is_ok(),
                ok,
                "{x}"
            );
        }
    }

    /// `attester/tests/vectors/trace-render-v1.json`, byte for byte.
    /// Nothing that a format renders is longer in a request than [`longest`].
    #[test]
    fn longest_is_an_upper_bound() {
        let escaped = |text: &str| serde_json::to_string(text).unwrap().len();
        let word = |bytes: &[u8]| {
            let mut w = [0; 32];
            w[32 - bytes.len()..].copy_from_slice(bytes);
            w
        };
        let mut min = [0; 32];
        min[0] = 0x80;
        for f in [
            "uint",
            "int",
            "units(0)",
            "units(18)",
            "units(77)",
            "price_sqrtx96(0,18)",
            "price_sqrtx96(77,0)",
            "price_sqrtx96_inv(18,6)",
            "price_sqrtx96_inv(0,77)",
        ] {
            let f: Format = f.parse().unwrap();
            for w in [word(&[1]), word(&[0xff; 20]), [0xff; 32], min] {
                let text = render_word(&w, f).unwrap();
                assert!(escaped(&text) <= escaped(&longest(f)), "{f:?}: {text}");
            }
            if !f.is_price() && f != Format::Uint {
                let text = render_int(&Int256(min), f).unwrap();
                assert!(escaped(&text) <= escaped(&longest(f)), "{f:?}: {text}");
            }
        }
        for text in [[b'"'; 64], [b'\\'; 64], [b'a'; 64]] {
            let text = render_ascii(&text).unwrap();
            assert!(escaped(&text) <= escaped(&longest(Format::Ascii(2))));
        }
    }

    #[test]
    fn render_vectors() {
        let r: Value = serde_json::from_str(RENDER).unwrap();
        for case in r["values"].as_array().unwrap() {
            let wtxt = case["word"].as_str().unwrap();
            let f: Format = case["format"].as_str().unwrap().parse().unwrap();
            let val = Int256::from_dec(wtxt).unwrap();
            // A negative word is a signed (oracle) render; the "note" key is ignored.
            let got = if f == Format::Int || val.is_negative() {
                render_int(&val, f)
            } else {
                render_word(&val.0, f)
            }
            .unwrap();
            assert_eq!(got, case["rendered"].as_str().unwrap(), "{wtxt} {f:?}");
        }
        let b = &r["block"];
        let steps: Vec<(u32, String, Vec<String>)> = b["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                (
                    s["index"].as_u64().unwrap() as u32,
                    s["name"].as_str().unwrap().to_string(),
                    s["values"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| {
                            let val = Int256::from_dec(x["word"].as_str().unwrap()).unwrap();
                            render_int(&val, x["format"].as_str().unwrap().parse().unwrap())
                                .unwrap()
                        })
                        .collect(),
                )
            })
            .collect();
        assert_eq!(
            render_block(b["memory"].as_str().unwrap(), &steps),
            b["rendered"].as_str().unwrap()
        );
    }

    #[test]
    fn signed_words_and_edges() {
        let minus = Int256::from_i128(-887272).0;
        assert_eq!(render_word(&minus, Format::Int).unwrap(), "-887272");
        // The same word read as uint is huge, not negative.
        assert!(!render_word(&minus, Format::Uint).unwrap().starts_with('-'));
        assert_eq!(
            render_int(&Int256::from_i128(-1), Format::Units(18)).unwrap(),
            "0.000000"
        );
        assert_eq!(
            render_word(&[0xff; 32], Format::Uint).unwrap(),
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        );
        assert_eq!(
            render_word(&u128_word(5), Format::Units(0)).unwrap(),
            "5.000000"
        );
        // Refused like the attester: negative uint / price, zero inverse price.
        assert!(render_int(&Int256::from_i128(-1), Format::Uint).is_err());
        assert!(render_int(&Int256::from_i128(-1), Format::PriceSqrtX96(18, 6)).is_err());
        assert!(render_word(&[0; 32], Format::PriceSqrtX96Inv(6, 18)).is_err());
        assert_eq!(
            "price_sqrtx96_inv(6,18)".parse::<Format>().unwrap(),
            Format::PriceSqrtX96Inv(6, 18)
        );
        assert!("price_sqrtx96_inv(6)".parse::<Format>().is_err());
        assert!("units(78)".parse::<Format>().is_err());
        assert!("units( 6)".parse::<Format>().is_err());
        assert!("price_sqrtx96(18)".parse::<Format>().is_err());
        assert_eq!(
            "price_sqrtx96(18,6)".parse::<Format>().unwrap(),
            Format::PriceSqrtX96(18, 6)
        );
        assert_eq!(lower_median(&[]), None);
        let m = |v: &[i128]| {
            lower_median(&v.iter().map(|&x| Int256::from_i128(x)).collect::<Vec<_>>()).unwrap()
        };
        assert_eq!(m(&[3, 1, 2, 4]), Int256::from_i128(2));
        assert_eq!(m(&[5]), Int256::from_i128(5));
        assert_eq!(m(&[-1, 100, -50]), Int256::from_i128(-1));
    }

    #[test]
    fn aid_section_checks() {
        let ok = |j: Value| serde_json::from_value::<AidTrace>(j).unwrap().validate();
        let base = || {
            json!({"version": "guard.trace.v1", "memory": {"maxBytes": 64}, "steps": [
                {"name": "bal", "kind": "chain.read", "target": "0x00000000000000000000000000000000000000c1",
                 "data": "0x70a08231<account>", "toleranceBps": 0,
                 "words": [{"index": 0, "format": "units(6)"}, {"index": 2, "format": "int"}]}]})
        };
        ok(base()).unwrap();
        let t: AidTrace = serde_json::from_value(base()).unwrap();
        let acct = Address::parse("0x00000000000000000000000000000000000000aa").unwrap();
        let plan = t.plan(&acct).unwrap();
        match &plan.steps[0].kind {
            StepKind::ChainRead(c) => {
                assert_eq!(
                    hex0x(&c.data),
                    format!("0x70a08231{}", hex::encode(acct.word()))
                );
                assert_eq!(mask_hex(&c.check_mask), "0x5");
                assert_eq!(mask_hex(&c.signed_mask), "0x4");
            }
            _ => panic!(),
        }
        // Another account, another plan.
        let other = t.plan(&Address([1; 20])).unwrap();
        assert_ne!(other.hash, plan.hash);
        let d = plan.describe(&acct);
        assert_eq!(d["steps"][0]["toolId"], hex0x(&keccak256(b"bal")));
        let mut b = base();
        b["version"] = json!("guard.trace.v2");
        assert!(ok(b).is_err());
        let mut b = base();
        b["memory"]["maxBytes"] = json!(9000);
        assert!(ok(b).is_err());
        let mut b = base();
        b["steps"][0]["words"][1]["index"] = json!(0);
        assert!(ok(b).is_err());
        let mut b = base();
        b["steps"][0]["name"] = json!("two words");
        assert!(ok(b).is_err());
        let mut b = base();
        b["steps"][0]["source"] = json!("GET https://x#/a*1");
        assert!(ok(b).is_err());
        let mut b = base();
        b["steps"][0]["extra"] = json!(1);
        assert!(serde_json::from_value::<AidTrace>(b).is_err());
        let oracle = |src: &str, f: &str| {
            ok(
                json!({"version": "guard.trace.v1", "memory": {"maxBytes": 0}, "steps": [
                {"name": "p", "kind": "oracle", "source": src, "format": f}]}),
            )
        };
        oracle(
            "GET http://127.0.0.1:7070/price#/ethereum/usd*1e8",
            "units(8)",
        )
        .unwrap();
        assert!(oracle(
            "GET http://127.0.0.1:7070/price#/ethereum/usd*3",
            "units(8)"
        )
        .is_err());
        assert!(oracle(
            "GET http://127.0.0.1:7070/price#/ethereum/usd*1e8",
            "price_sqrtx96(18,6)"
        )
        .is_err());
    }

    /// A verifier without `config(address)` is read as a `ZkSlotVerifier`.
    #[tokio::test]
    async fn read_config_of_a_zk_slot_verifier() {
        let (account, verifier, aid_hash) = (Address([0xaa; 20]), Address([0x2c; 20]), [0x1d; 32]);
        let calls: Calls = Arc::default();
        let mut cfg = vec![
            Address([0x51; 20]).word(),
            [1; 32],
            [2; 32],
            Address([3; 20]).word(),
            [9; 32],
        ];
        for x in [120u128, 900, 240, 86400, 0, 1024, 1] {
            cfg.push(u128_word(x));
        }
        calls.lock().unwrap().insert(
            (
                verifier.to_hex(),
                hex0x(&call_data(
                    "config(address,bytes32)",
                    &[account.word(), aid_hash],
                )),
            ),
            ret_words(&cfg),
        );
        let node = fake_node(calls, json!([]), Arc::default()).await;
        let c = read_config(&node, &verifier, &account, &aid_hash, 1)
            .await
            .unwrap();
        assert!(c.zk_slot);
        assert_eq!(
            (c.inner, c.plan_hash, c.max_memory_bytes),
            (Address([0x51; 20]), [9; 32], 1024)
        );
        let other = read_config(&node, &verifier, &account, &[0; 32], 1).await;
        assert!(format!("{:#}", other.unwrap_err()).contains("ZkSlotVerifier.config"));
    }

    /// Audit recheck C5-1: with an abort penalty, no dust allowance for a balance read means no slot.
    #[tokio::test]
    async fn dust_allowance_required_with_a_penalty() {
        let (account, verifier, usdc) = (
            Address([0xaa; 20]),
            Address([0x2c; 20]),
            Address([0x11; 20]),
        );
        let plan = vector_aid(&usdc).plan(&account).unwrap();
        let targets = rising_read_targets(&plan, &account);
        assert!(!targets.is_empty(), "the vector AID reads a balance");
        let calls: Calls = Arc::default();
        let node = fake_node(calls.clone(), json!([]), Arc::default()).await;
        // No sessionPolicy (reverts): no penalty, nothing to check.
        check_dust_allowances(&plan, &node, &account, &verifier, 1, 0)
            .await
            .unwrap();
        let mut policy = vec![
            Address([1; 20]).word(),
            Address([2; 20]).word(),
            u128_word(60),
        ];
        policy.push(u128_word(10u128.pow(16)));
        policy.push(u128_word(10u128.pow(15)));
        calls.lock().unwrap().insert(
            (account.to_hex(), hex0x(&call_data("sessionPolicy()", &[]))),
            ret_words(&policy),
        );
        let e = format!(
            "{:#}",
            check_dust_allowances(&plan, &node, &account, &verifier, 1, 0)
                .await
                .unwrap_err()
        );
        assert!(e.contains("no dust allowance"), "{e}");
        for t in &targets {
            calls.lock().unwrap().insert(
                (
                    verifier.to_hex(),
                    hex0x(&call_data(
                        "dustAllowance(address,address)",
                        &[account.word(), t.word()],
                    )),
                ),
                ret_words(&[u128_word(50_000_000)]),
            );
        }
        check_dust_allowances(&plan, &node, &account, &verifier, 1, 0)
            .await
            .unwrap();
    }

    #[test]
    fn rpc_32015_is_a_revert() {
        let e = anyhow::Error::new(super::super::context::RpcError {
            method: "eth_call".into(),
            error: json!({"code": -32015, "message": "VM execution error."}),
        });
        assert!(super::super::context::is_revert(&e));
    }

    /// Audit A1 (recheck 2): the agent reads the account's own verifier, traced
    /// or not, and asks it for a ZkSlotVerifier config.
    #[tokio::test]
    async fn account_uses_zk_slot_reads_the_accounts_verifier() {
        let (account, zk, other, aid_hash) = (
            Address([0xaa; 20]),
            Address([0x2c; 20]),
            Address([0x3d; 20]),
            [0x1d; 32],
        );
        let account_config = |verifier: Address| {
            let mut w = vec![
                Address([0x51; 20]).word(),
                [0; 32],
                aid_hash,
                verifier.word(),
            ];
            w.extend([[0u8; 32]; 5]);
            ret_words(&w)
        };
        let mut zk_cfg = vec![
            Address([0x51; 20]).word(),
            [1; 32],
            [2; 32],
            Address([3; 20]).word(),
            [9; 32],
        ];
        for x in [120u128, 900, 240, 86400, 0, 1024, 1] {
            zk_cfg.push(u128_word(x));
        }
        let zk_call = hex0x(&call_data(
            "config(address,bytes32)",
            &[account.word(), aid_hash],
        ));
        let calls: Calls = Arc::default();
        calls.lock().unwrap().insert(
            (account.to_hex(), hex0x(&call_data("config()", &[]))),
            account_config(zk),
        );
        calls
            .lock()
            .unwrap()
            .insert((zk.to_hex(), zk_call), ret_words(&zk_cfg));
        let node = fake_node(calls.clone(), json!([]), Arc::default()).await;
        assert!(account_uses_zk_slot(&node, &account, &aid_hash, 1)
            .await
            .unwrap());
        // A verifier without config(address, bytes32) reverts: not a ZkSlotVerifier.
        calls.lock().unwrap().insert(
            (account.to_hex(), hex0x(&call_data("config()", &[]))),
            account_config(other),
        );
        assert!(!account_uses_zk_slot(&node, &account, &aid_hash, 1)
            .await
            .unwrap());
        // No config() from the account: an error, so the slot does not run.
        let stranger = Address([0x77; 20]);
        assert!(account_uses_zk_slot(&node, &stranger, &aid_hash, 1)
            .await
            .is_err());
        // Audit recheck 3, O-6: a node that fails to answer the verifier's
        // config (a rate limit) is not a "no": the slot does not run.
        use axum::{routing::post, Json};
        let account_cfg = account_config(zk);
        let app = axum::Router::new().route(
            "/",
            post(move |Json(req): Json<Value>| {
                let account_cfg = account_cfg.clone();
                async move {
                    if req["params"][0]["data"].as_str() == Some(&hex0x(&call_data("config()", &[]))) {
                        return Json(json!({"jsonrpc": "2.0", "id": 1, "result": hex0x(&account_cfg)}));
                    }
                    Json(json!({"jsonrpc": "2.0", "id": 1,
                        "error": {"code": -32005, "message": "daily request count exceeded, request rate limited"}}))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let e = account_uses_zk_slot(&format!("http://{a}/"), &account, &aid_hash, 1)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("rate limited"), "{e:#}");
        // The revert forms nodes answer with.
        for (code, msg) in [
            (3, "execution reverted"),
            (-32000, "execution reverted"),
            (-32603, "VM Exception while processing transaction: revert"),
        ] {
            let e: anyhow::Error = super::super::context::RpcError {
                method: "eth_call".into(),
                error: json!({"code": code, "message": msg}),
            }
            .into();
            assert!(super::super::context::is_revert(&e.context("x")), "{msg}");
        }
        for (code, msg) in [
            (-32005, "limit exceeded"),
            (429, "Too Many Requests"),
            (-32000, "header not found"),
        ] {
            let e: anyhow::Error = super::super::context::RpcError {
                method: "eth_call".into(),
                error: json!({"code": code, "message": msg}),
            }
            .into();
            assert!(!super::super::context::is_revert(&e), "{msg}");
        }
    }

    #[test]
    fn abi_decoders() {
        let mut cfg = Vec::new();
        cfg.extend_from_slice(&Address([9; 20]).word());
        cfg.extend_from_slice(&[3; 32]);
        for x in [600u128, 1024, 2, 3, 1] {
            cfg.extend_from_slice(&u128_word(x));
        }
        let c = decode_config(&cfg).unwrap();
        assert_eq!(
            (
                c.inner,
                c.plan_hash,
                c.max_observation_age,
                c.max_memory_bytes,
                c.oracle_threshold,
                c.oracle_size,
                c.oracle_set_id
            ),
            (Address([9; 20]), [3; 32], 600, 1024, 2, 3, 1)
        );
        let mut zk = Vec::new();
        zk.extend_from_slice(&Address([7; 20]).word());
        for w in [[1u8; 32], [2; 32], Address([4; 20]).word(), [5; 32]] {
            zk.extend_from_slice(&w);
        }
        for x in [120u128, 900, 240, 86400, 300, 1024, 1] {
            zk.extend_from_slice(&u128_word(x));
        }
        let z = decode_zk_slot_config(&zk).unwrap();
        assert_eq!(
            (
                z.inner,
                z.plan_hash,
                z.max_observation_age,
                z.max_memory_bytes,
                z.zk_slot
            ),
            (Address([7; 20]), [5; 32], 300, 1024, true)
        );
        assert!(decode_zk_slot_config(&zk[..11 * 32]).is_err());
        let mut os = Vec::new();
        os.extend_from_slice(&u128_word(0x40));
        os.extend_from_slice(&u128_word(2));
        os.extend_from_slice(&u128_word(2));
        os.extend_from_slice(&Address([1; 20]).word());
        os.extend_from_slice(&Address([2; 20]).word());
        assert_eq!(
            decode_oracle_set(&os).unwrap(),
            (vec![Address([1; 20]), Address([2; 20])], 2)
        );
        let mut mw = Vec::new();
        mw.extend_from_slice(&[5; 32]);
        mw.extend_from_slice(&u128_word(0x40));
        mw.extend_from_slice(&u128_word(3));
        mw.extend_from_slice(b"abc");
        mw.resize(mw.len() + 29, 0);
        assert_eq!(
            decode_memory_written(&mw).unwrap(),
            ([5; 32], b"abc".to_vec())
        );
    }

    #[test]
    fn memory_store_is_content_addressed() {
        let dir = std::env::temp_dir().join(format!("guard-mem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = MemoryStore::new(&dir);
        let acct = Address([0xab; 20]);
        assert_eq!(store.load(&acct, &[0; 32]).unwrap().as_deref(), Some(""));
        let root = mem_root(b"hello");
        assert_eq!(store.load(&acct, &root).unwrap(), None);
        store.save(&acct, "hello").unwrap();
        assert_eq!(store.load(&acct, &root).unwrap().as_deref(), Some("hello"));
        // A tampered file is ignored.
        std::fs::write(store.path(&acct, &root), "hellO").unwrap();
        assert_eq!(store.load(&acct, &root).unwrap(), None);
        assert_eq!(store.save(&acct, "").unwrap(), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    // ------------------------------------------------------------ prepare, end to end

    use ai_passport::session_label::observe::{ObservationLog, Observer};
    use ai_passport::session_label::{ChainView, SessionPolicy, SlotState};
    use std::collections::HashMap;

    const HOST_KEY: [u8; 32] = [0x48; 32];

    /// The witnesses' chain view: every account's sessionHost is the
    /// [`HOST_KEY`] address; nextSlot is not checked.
    struct HostChain([u8; 20]);

    #[async_trait::async_trait]
    impl ChainView for HostChain {
        async fn chain_id(&self) -> Result<u64> {
            Ok(31337)
        }
        async fn block_number(&self) -> Result<u64> {
            Ok(123)
        }
        async fn session_policy(&self, _a: &[u8; 20], _b: u64) -> Result<Option<SessionPolicy>> {
            Ok(Some(SessionPolicy {
                session_host: self.0,
                ..Default::default()
            }))
        }
        async fn slot_state(&self, _a: &[u8; 20], _b: u64) -> Result<SlotState> {
            bail!("not read (no slot check)")
        }
    }
    use std::sync::{Arc, Mutex};

    type Calls = Arc<Mutex<HashMap<(String, String), Vec<u8>>>>;

    /// A JSON-RPC node answering eth_call from a table (any block) and
    /// eth_getLogs with `logs`; it records the block tags it was asked for.
    async fn fake_node(calls: Calls, logs: Value, blocks: Arc<Mutex<Vec<String>>>) -> String {
        use axum::{routing::post, Json};
        let app = axum::Router::new().route(
            "/",
            post(move |Json(req): Json<Value>| {
                let (calls, logs, blocks) = (calls.clone(), logs.clone(), blocks.clone());
                async move {
                    let p = &req["params"];
                    let result = match req["method"].as_str().unwrap() {
                        "eth_call" => {
                            blocks.lock().unwrap().push(p[1].as_str().unwrap().to_string());
                            let key = (
                                p[0]["to"].as_str().unwrap().to_ascii_lowercase(),
                                p[0]["data"].as_str().unwrap().to_ascii_lowercase(),
                            );
                            match calls.lock().unwrap().get(&key) {
                                Some(r) => json!(hex0x(r)),
                                None => {
                                    return Json(json!({"jsonrpc": "2.0", "id": 1,
                                        "error": {"code": 3, "message": format!("execution reverted {key:?}")}}))
                                }
                            }
                        }
                        "eth_getLogs" => logs,
                        m => panic!("unexpected {m}"),
                    };
                    Json(json!({"jsonrpc": "2.0", "id": 1, "result": result}))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{a}/")
    }

    async fn serve(app: axum::Router) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{a}")
    }

    /// A guard-witness `/observe` endpoint over a real [`Observer`].
    async fn witness(key: u8, allow: &str, dir: &Path) -> (String, Address) {
        use axum::{extract::State, routing::post, Json};
        let s = Arc::new(SessionSigner::new(&[key; 32]).unwrap());
        let log =
            Arc::new(ObservationLog::open(&dir.join(format!("obs-{key}.log")), s.address).unwrap());
        let o = Arc::new(
            Observer::new(log, s.clone(), 31337, vec![allow.to_string()])
                .unwrap()
                .with_chain(
                    Arc::new(HostChain(SessionSigner::new(&HOST_KEY).unwrap().address)),
                    false,
                )
                .with_http(reqwest::Client::builder().no_proxy().build().unwrap()),
        );
        let app = axum::Router::new()
            .route(
                "/observe",
                post(
                    |State(o): State<Arc<Observer>>, Json(r): Json<ObserveRequest>| async move {
                        match o.observe(&r).await {
                            Ok(x) => (
                                axum::http::StatusCode::OK,
                                Json(serde_json::to_value(x).unwrap()),
                            ),
                            Err(e) => (
                                axum::http::StatusCode::BAD_REQUEST,
                                Json(json!({"error": format!("{e:#}")})),
                            ),
                        }
                    },
                ),
            )
            .with_state(o);
        (serve(app).await, Address(s.address))
    }

    fn ret_words(ws: &[[u8; 32]]) -> Vec<u8> {
        ws.concat()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn prepare_reads_observes_and_renders() {
        let dir = std::env::temp_dir().join(format!("guard-trace-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Price source and three witnesses (one of them not in the oracle set).
        let price = serve(axum::Router::new().fallback(axum::routing::get(|| async {
            r#"{"ethereum":{"usd":2500.12}}"#
        })))
        .await;
        let (w1, a1) = witness(0x31, &price, &dir).await;
        let (w2, a2) = witness(0x32, &price, &dir).await;
        let (w3, _a3) = witness(0x33, &price, &dir).await;
        let mut set = [a1, a2];
        set.sort_by_key(|a| a.0);

        let account = Address([0xaa; 20]);
        let verifier = Address([0x7e; 20]);
        let oracle = Address([0x0f; 20]);
        let usdc = Address([0xc1; 20]);
        let aid: AidTrace = serde_json::from_value(json!({
            "version": "guard.trace.v1", "memory": {"maxBytes": 1024},
            "steps": [
                {"name": "weth_usd_onchain", "kind": "chain.read", "target": oracle.to_hex(),
                 "data": "0xb5184459000000000000000000000000000000000000000000000000000000000000eeee",
                 "toleranceBps": 50, "words": [{"index": 0, "format": "units(18)"}]},
                {"name": "usdc_balance", "kind": "chain.read", "target": usdc.to_hex(),
                 "data": "0x70a08231<account>", "toleranceBps": 0, "words": [{"index": 0, "format": "units(6)"}]},
                {"name": "eth_usd", "kind": "oracle",
                 "source": format!("GET {price}/simple/price?ids=ethereum#/ethereum/usd*1e8"), "format": "units(8)"}
            ]
        }))
        .unwrap();
        let plan = aid.plan(&account).unwrap();

        let memory = "slot 3: saw price 2400.000000, did a1";
        let root = mem_root(memory.as_bytes());
        let calls: Calls = Arc::default();
        {
            let mut c = calls.lock().unwrap();
            let key = |to: &Address, data: Vec<u8>| (to.to_hex(), hex0x(&data));
            let mut cfg = vec![Address([0x51; 20]).word(), plan.hash];
            for x in [600u128, 1024, 2, 2, 1] {
                cfg.push(u128_word(x));
            }
            c.insert(
                key(&verifier, call_data("config(address)", &[account.word()])),
                ret_words(&cfg),
            );
            c.insert(
                key(
                    &verifier,
                    call_data("memoryRoot(address)", &[account.word()]),
                ),
                root.to_vec(),
            );
            let mut os = vec![u128_word(0x40), u128_word(2), u128_word(2)];
            os.extend(set.iter().map(|a| a.word()));
            c.insert(
                key(
                    &verifier,
                    call_data("oracleSet(address)", &[account.word()]),
                ),
                ret_words(&os),
            );
            c.insert(
                key(&oracle, from_hex0x("0xb5184459000000000000000000000000000000000000000000000000000000000000eeee").unwrap()),
                u128_word(2500 * 10u128.pow(18)).to_vec(),
            );
            c.insert(
                key(&usdc, call_data("balanceOf(address)", &[account.word()])),
                u128_word(2_500_000_000).to_vec(),
            );
        }
        // The memory is only on chain (no local copy): rebuilt from the log.
        let mut data = root.to_vec();
        data.extend_from_slice(&u128_word(0x40));
        data.extend_from_slice(&u128_word(memory.len() as u128));
        data.extend_from_slice(memory.as_bytes());
        data.resize(64 + 32 + memory.len().div_ceil(32) * 32, 0);
        let logs = json!([
            {"blockNumber": "0x5", "logIndex": "0x0", "data": hex0x(b"\x00")},
            {"blockNumber": "0x9", "logIndex": "0x1", "data": hex0x(&data)}
        ]);
        let blocks = Arc::new(Mutex::new(Vec::new()));
        let node = fake_node(calls.clone(), logs, blocks.clone()).await;
        let store = MemoryStore::new(dir.join("memory"));
        let witnesses = vec![
            w3.clone(),
            w1.clone(),
            w2.clone(),
            "http://127.0.0.1:1".to_string(),
        ];
        let now = ai_passport::session_label::unix_now();
        let host = SessionSigner::new(&HOST_KEY).unwrap();
        let x = TraceInputs {
            rpc_url: &node,
            verifier,
            chain_id: 31337,
            account,
            slot: 4,
            aid_hash: [0x22; 32],
            block: 123,
            not_before: now - 5,
            deadline: now + 300,
            store: &store,
            witnesses: &witnesses,
            logs_from_block: 0,
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            host_key: Some(&host),
        };
        let p = prepare(&plan, &x).await.unwrap();
        assert_eq!(p.memory, memory);
        assert_eq!(p.mem_root_prev, root);
        assert!(
            blocks.lock().unwrap().iter().all(|b| b == "0x7b"),
            "every read at the pinned block"
        );
        assert_eq!(
            p.rendered,
            format!("GUARD-TRACE-BEGIN v1\nmemory: \"{memory}\"\nstep 1 weth_usd_onchain = 2500.000000\nstep 2 usdc_balance = 2500.000000\nstep 3 eth_usd = 2500.120000\nGUARD-TRACE-END")
        );
        match &p.results[2] {
            StepResult::Oracle {
                observations,
                median,
            } => {
                // Only the two set members; ascending witness order.
                assert_eq!(observations.len(), 2);
                assert!(observations[0].witness < observations[1].witness);
                assert_eq!(median.to_dec(), "250012000000");
            }
            _ => panic!(),
        }
        assert_eq!(
            p.trace_head,
            trace_head(31337, &account, 4, &[0x22; 32], &root, &plan, &p.results).unwrap()
        );
        // The memory is now in the local store.
        assert_eq!(
            store.load(&account, &root).unwrap().as_deref(),
            Some(memory)
        );
        let b = p.bundle(31337, &account, 4, &[0x22; 32], &verifier);
        assert_eq!(b["steps"][1]["seen"], hex0x(&u128_word(2_500_000_000)));
        assert_eq!(b["steps"][1]["checkMask"], "0x1");
        assert_eq!(b["steps"][2]["observations"][0]["value"], "250012000000");
        assert_eq!(b["blockNumber"], 123);
        assert_eq!(b["traceHead"], hex0x(&p.trace_head));

        // A repeat (same slot) gets the same observations: no value shopping.
        let p2 = prepare(&plan, &x).await.unwrap();
        assert_eq!(p2.results, p.results);

        // A verifier that pins another plan is refused before any read.
        let mut other = plan.clone();
        other.hash = [1; 32];
        let e = prepare(&other, &x).await.unwrap_err();
        assert!(format!("{e:#}").contains("planHash"), "{e:#}");
        // Requests signed by a key that is not the sessionHost get nothing.
        let stranger = SessionSigner::new(&[0x49; 32]).unwrap();
        let xs = TraceInputs {
            slot: 7,
            host_key: Some(&stranger),
            ..x.clone()
        };
        let e = prepare(&plan, &xs).await.unwrap_err();
        assert!(
            format!("{e:#}").contains("not the account's sessionHost"),
            "{e:#}"
        );
        let xn = TraceInputs {
            slot: 7,
            host_key: None,
            ..x.clone()
        };
        let e = prepare(&plan, &xn).await.unwrap_err();
        assert!(format!("{e:#}").contains("sessionHost"), "{e:#}");
        // Too few witnesses for k = 2.
        let one = vec![w1.clone()];
        let x1 = TraceInputs {
            witnesses: &one,
            slot: 5,
            ..x
        };
        let e = prepare(&plan, &x1).await.unwrap_err();
        assert!(format!("{e:#}").contains("need 2"), "{e:#}");
        // A root whose memory is nowhere: a clear error.
        std::fs::remove_dir_all(dir.join("memory")).unwrap();
        calls.lock().unwrap().insert(
            (
                verifier.to_hex(),
                hex0x(&call_data("memoryRoot(address)", &[account.word()])),
            ),
            [9u8; 32].to_vec(),
        );
        let x2 = TraceInputs {
            witnesses: &witnesses,
            slot: 6,
            ..x1
        };
        let e = prepare(&plan, &x2).await.unwrap_err();
        assert!(format!("{e:#}").contains("MemoryWritten"), "{e:#}");
        std::fs::remove_dir_all(&dir).ok();
    }
}
