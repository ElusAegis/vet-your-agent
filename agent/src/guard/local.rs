//! The local tools of an AID: `compute`, an `eth_call` that the slot's proof
//! runs again; `zk`, a proof of a circuit that the account's contract checks
//! (guard `docs/FETCH.md`); and `inside`, a function that the slot's proof
//! computes itself, so its arguments are in no contract call.
//!
//! Arguments are decimal strings at fixed point 1e8.

use super::eth::{hex0x, keccak256, selector, u128_word, Address};
use super::numbers::{int, int_word};
use super::rpc::eth_call_at;
use super::trace::hash::tool_id;
use anyhow::{bail, ensure, Context, Result};
use num_bigint::{BigInt, Sign};
use serde_json::{json, Value};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

const DECIMALS: usize = 8;
const MAX_ARGS: usize = 16;
/// The one supported zk circuit (guard `zk/sma`).
const SMA_V1: &str = "sma_v1";
const SMA_V1_INPUTS: usize = 16;
/// The one function that guard's program computes itself.
const PCT_CHANGE: &str = "pctChange(int256,int256)";
const ZK_PROVER_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalTool {
    pub name: String,
    /// In the order in which the tool takes them.
    pub args: Vec<String>,
    pub kind: ToolKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolKind {
    /// `eth_call(target, selector || args)` at the trace block; the
    /// contract re-runs it.
    Compute {
        target: Address,
        selector: [u8; 4],
        layout: ArgLayout,
    },
    /// A Noir proof made by the `--zk-prover` command, verified on chain.
    Zk { verifier: Address },
    /// [`PCT_CHANGE`], computed by guard's program.
    Inside,
}

/// How a compute tool's arguments are ABI-encoded after the selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgLayout {
    /// `f(int256,...,int256)`: one word per argument.
    Static(usize),
    /// `f(int256[])`.
    Array,
}

/// What a local tool gave, with the hashes and the members of its bundle entry.
#[derive(Debug)]
pub struct ToolRun {
    pub text: String,
    pub input_hash: [u8; 32],
    pub output_hash: [u8; 32],
    pub record: Value,
}

impl ToolKind {
    pub fn compute(target: Address, signature: &str) -> Result<Self> {
        Ok(Self::Compute {
            target,
            selector: selector(signature),
            layout: parse_signature(signature)?,
        })
    }

    pub fn inside(signature: &str) -> Result<Self> {
        ensure!(
            signature == PCT_CHANGE,
            "guard's program computes only {PCT_CHANGE}"
        );
        Ok(Self::Inside)
    }

    pub fn zk(verifier: Address, circuit: &str) -> Result<Self> {
        ensure!(
            circuit == SMA_V1,
            "unsupported circuit '{circuit}' ({SMA_V1})"
        );
        Ok(Self::Zk { verifier })
    }
}

impl LocalTool {
    /// The name becomes that of a trace step.
    pub fn check_name(&self) -> Result<()> {
        ensure!(
            super::trace::plan::valid_step_name(&self.name)
                && self.name != super::step::MODEL_STEP_NAME,
            "a tool name must be [A-Za-z0-9_.-]{{1,128}} and not '{}'",
            super::step::MODEL_STEP_NAME
        );
        Ok(())
    }

    /// Whether the tool takes these arguments.
    pub fn check_args(&self, args: &[String]) -> Result<()> {
        match &self.kind {
            ToolKind::Compute { layout, .. } => {
                let words = words(args)?;
                if let ArgLayout::Static(n) = layout {
                    let name = &self.name;
                    ensure!(*n == words.len(), "tool {name} takes {n} arguments");
                }
            }
            ToolKind::Zk { .. } => {
                sma_v1_inputs(args)?;
            }
            ToolKind::Inside => {
                let n = words(args)?.len();
                ensure!(n == 2, "tool {} takes 2 arguments", self.name);
            }
        }
        Ok(())
    }

    /// Runs the tool; `zk_prover` is the command of `--zk-prover`. An error
    /// ends the slot: the contract checks these steps, so an error result
    /// cannot be carried.
    pub async fn run(
        &self,
        args: &[String],
        rpc_url: &str,
        block: u64,
        zk_prover: Option<&str>,
    ) -> Result<ToolRun> {
        self.check_args(args)?;
        let name = &self.name;
        match &self.kind {
            ToolKind::Compute {
                target,
                selector,
                layout,
            } => {
                let data = compute_calldata(*selector, *layout, &words(args)?);
                let seen = eth_call_at(rpc_url, target, &data, block)
                    .await
                    .with_context(|| {
                        format!("compute tool {name} at block {block} (a revert ends the slot)")
                    })?;
                Ok(ToolRun {
                    text: render_words(&seen, |w| int(w).to_string()),
                    input_hash: compute_input_hash(target, &data),
                    output_hash: keccak256(&seen),
                    record: json!({
                        "target": target.to_hex(), "data": hex0x(&data), "seen": hex0x(&seen),
                    }),
                })
            }
            ToolKind::Zk { verifier } => {
                let command = zk_prover
                    .with_context(|| format!("the model called zk tool {name}: set --zk-prover"))?;
                let inputs = sma_v1_inputs(args)?;
                let z = run_zk_prover(command, name, SMA_V1, args).await?;
                ensure!(
                    z.public_inputs == inputs,
                    "zk tool {name}: the prover's publicInputs are not the call's arguments"
                );
                ensure!(
                    z.public_outputs.len() == 1,
                    "zk tool {name}: {SMA_V1} has one public output, the prover gave {}",
                    z.public_outputs.len()
                );
                ensure!(!z.proof.is_empty(), "zk tool {name}: empty proof");
                let hex_words = |words: &[[u8; 32]]| words.iter().map(|w| hex0x(w)).collect();
                let (inputs_hex, outputs_hex): (Vec<_>, Vec<_>) =
                    (hex_words(&inputs), hex_words(&z.public_outputs));
                Ok(ToolRun {
                    text: render_words(&z.public_outputs.concat(), render_fixed),
                    input_hash: zk_input_hash(verifier, &tool_id(name), &inputs),
                    output_hash: zk_output_hash(&z.public_outputs),
                    record: json!({
                        "verifier": verifier.to_hex(), "publicInputs": inputs_hex,
                        "publicOutputs": outputs_hex, "proof": hex0x(&z.proof),
                    }),
                })
            }
            ToolKind::Inside => {
                let words = words(args)?;
                let output = pct_change(&int(&words[0]), &int(&words[1]))
                    .with_context(|| format!("tool {name}: the change is out of range"))?;
                let layout = ArgLayout::Static(words.len());
                let data = compute_calldata(selector(PCT_CHANGE), layout, &words);
                Ok(ToolRun {
                    text: int(&output).to_string(),
                    input_hash: compute_input_hash(&Address::ZERO, &data),
                    output_hash: keccak256(&output),
                    // Another kind than `compute`: guard's importer takes no output for it.
                    record: json!({"kind": "inside"}),
                })
            }
        }
    }

    /// The step kind of the trace and its label.
    pub fn step_kind(&self) -> super::step::Kind {
        match self.kind {
            ToolKind::Compute { .. } | ToolKind::Inside => super::step::Kind::Compute,
            ToolKind::Zk { .. } => super::step::Kind::Zk,
        }
    }
}

/// `name(int256,...)` / `name(int256[])` -> its layout.
fn parse_signature(sig: &str) -> Result<ArgLayout> {
    let (name, rest) = sig.split_once('(').context("signature needs (..)")?;
    let params = rest.strip_suffix(')').context("signature needs (..)")?;
    ensure!(
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "bad function name in '{sig}'"
    );
    if params == "int256[]" {
        return Ok(ArgLayout::Array);
    }
    let n = params.split(',').count();
    ensure!(
        params.split(',').all(|t| t == "int256") && n <= MAX_ARGS,
        "signature '{sig}': only (int256,...) with 1..={MAX_ARGS} parameters or (int256[])"
    );
    Ok(ArgLayout::Static(n))
}

/// A decimal string as an `int256` word at fixed point 1e8 (extra decimals
/// truncated towards zero). Grammar: `-?digits(.digits)?`.
fn parse_fixed(s: &str) -> Result<[u8; 32]> {
    let magnitude = s.strip_prefix('-').unwrap_or(s);
    let (whole, fraction) = match magnitude.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (magnitude, None),
    };
    let digits = |t: &str| (1..=60).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit());
    ensure!(
        digits(whole) && fraction.is_none_or(digits),
        "tool argument {s:?} is not a decimal number"
    );
    let fraction: String = fraction
        .unwrap_or_default()
        .chars()
        .chain(std::iter::repeat('0'))
        .take(DECIMALS)
        .collect();
    let sign = if magnitude.len() < s.len() { "-" } else { "" };
    let n: BigInt = format!("{sign}{whole}{fraction}").parse()?;
    int_word(&n).with_context(|| format!("tool argument {s:?} out of range"))
}

/// The words of a call's arguments (1..=16).
fn words(args: &[String]) -> Result<Vec<[u8; 32]>> {
    ensure!(
        (1..=MAX_ARGS).contains(&args.len()),
        "a tool takes 1..={MAX_ARGS} arguments, got {}",
        args.len()
    );
    args.iter().map(|a| parse_fixed(a)).collect()
}

/// `selector || words` or `selector || abi.encode(int256[] words)`.
fn compute_calldata(selector: [u8; 4], layout: ArgLayout, words: &[[u8; 32]]) -> Vec<u8> {
    let mut d = selector.to_vec();
    if layout == ArgLayout::Array {
        d.extend_from_slice(&u128_word(32));
        d.extend_from_slice(&u128_word(words.len() as u128));
    }
    d.extend(words.iter().flatten());
    d
}

/// guard's `GuardMath.pctChange`: basis points, rounded towards zero, and 0 if
/// `from` is zero.
fn pct_change(from: &BigInt, to: &BigInt) -> Option<[u8; 32]> {
    if from.sign() == Sign::NoSign {
        return Some([0; 32]);
    }
    int_word(&((to - from) * 10_000 / BigInt::from(from.magnitude().clone())))
}

/// `sma_v1`'s public inputs: the prices (non-negative, below 2^64 at 1e8)
/// zero-padded to 16, then the count.
fn sma_v1_inputs(args: &[String]) -> Result<Vec<[u8; 32]>> {
    ensure!(
        (1..=SMA_V1_INPUTS).contains(&args.len()),
        "{SMA_V1} takes 1..={SMA_V1_INPUTS} prices, got {}",
        args.len()
    );
    let mut out = Vec::with_capacity(SMA_V1_INPUTS + 1);
    for a in args {
        let w = parse_fixed(a)?;
        ensure!(
            w[..24].iter().all(|b| *b == 0),
            "{SMA_V1}: price {a:?} must be non-negative and below 2^64 at 1e8"
        );
        out.push(w);
    }
    out.resize(SMA_V1_INPUTS, [0; 32]);
    out.push(u128_word(args.len() as u128));
    Ok(out)
}

/// A word as signed fixed point 1e8, trailing zeros (and a bare `.`) dropped.
fn render_fixed(w: &[u8; 32]) -> String {
    let n = int(w);
    let sign = if n.sign() == Sign::Minus { "-" } else { "" };
    let digits = format!("{:0>width$}", n.magnitude(), width = DECIMALS + 1);
    let (whole, fraction) = digits.split_at(digits.len() - DECIMALS);
    match fraction.trim_end_matches('0') {
        "" => format!("{sign}{whole}"),
        fraction => format!("{sign}{whole}.{fraction}"),
    }
}

/// Result words as text, comma-separated; not whole words: `0x` hex.
fn render_words(bytes: &[u8], render: impl Fn(&[u8; 32]) -> String) -> String {
    let words = bytes.chunks(32).map(<&[u8; 32]>::try_from);
    match words.collect::<Result<Vec<_>, _>>() {
        Ok(words) if !words.is_empty() => {
            words.into_iter().map(render).collect::<Vec<_>>().join(",")
        }
        _ => hex0x(bytes),
    }
}

/// `keccak256(abi.encode(target, data))` (kind 3 input).
fn compute_input_hash(target: &Address, data: &[u8]) -> [u8; 32] {
    let mut b = [target.word(), u128_word(64), u128_word(data.len() as u128)].concat();
    b.extend_from_slice(data);
    b.resize(b.len().next_multiple_of(32), 0);
    keccak256(&b)
}

/// `keccak256(abi.encode(verifier, toolId, bytes32[] publicInputs))` (kind 4 input).
fn zk_input_hash(verifier: &Address, tool: &[u8; 32], inputs: &[[u8; 32]]) -> [u8; 32] {
    let head = [
        verifier.word(),
        *tool,
        u128_word(96),
        u128_word(inputs.len() as u128),
    ];
    keccak256(&[&head[..], inputs].concat().concat())
}

/// `keccak256(abi.encode(bytes32[] publicOutputs))` (kind 4 output).
fn zk_output_hash(outputs: &[[u8; 32]]) -> [u8; 32] {
    let head = [u128_word(32), u128_word(outputs.len() as u128)];
    keccak256(&[&head[..], outputs].concat().concat())
}

/// What the `--zk-prover` command returns.
struct ZkProof {
    proof: Vec<u8>,
    public_inputs: Vec<[u8; 32]>,
    public_outputs: Vec<[u8; 32]>,
}

impl ZkProof {
    fn parse(v: &Value) -> Result<Self> {
        let words = |k: &str| -> Result<Vec<[u8; 32]>> {
            v[k].as_array()
                .with_context(|| format!("zk prover output: {k}"))?
                .iter()
                .map(parse_hex_word)
                .collect()
        };
        let proof = v["proof"].as_str().context("zk prover output: proof")?;
        Ok(Self {
            proof: hex::decode(proof.strip_prefix("0x").unwrap_or(proof)).context("proof hex")?,
            public_inputs: words("publicInputs")?,
            public_outputs: words("publicOutputs")?,
        })
    }
}

fn parse_hex_word(v: &Value) -> Result<[u8; 32]> {
    let s = v.as_str().context("a word is a 0x hex string")?;
    let b = hex::decode(s.strip_prefix("0x").context("a word is 0x hex")?)?;
    ensure!(b.len() <= 32, "word longer than 32 bytes");
    let mut w = [0u8; 32];
    w[32 - b.len()..].copy_from_slice(&b);
    Ok(w)
}

/// Run `command` (`sh -c`) with `{"tool","circuit","args"}` on stdin; it prints
/// `{"proof": "0x..", "publicInputs": ["0x..",..], "publicOutputs": ["0x..",..], ..}`
/// (guard `zk/sma/prove.sh`).
async fn run_zk_prover(
    command: &str,
    tool: &str,
    circuit: &str,
    args: &[String],
) -> Result<ZkProof> {
    let input = serde_json::to_vec(&json!({"tool": tool, "circuit": circuit, "args": args}))?;
    let mut child = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("starting the zk prover '{command}'"))?;
    let mut stdin = child.stdin.take().context("prover stdin")?;
    stdin.write_all(&input).await?;
    drop(stdin);
    let Ok(out) = tokio::time::timeout(ZK_PROVER_TIMEOUT, child.wait_with_output()).await else {
        bail!("the zk prover took more than {ZK_PROVER_TIMEOUT:?}");
    };
    let out = out?;
    ensure!(
        out.status.success(),
        "the zk prover failed ({})",
        out.status
    );
    ZkProof::parse(&serde_json::from_slice(&out.stdout).context("the zk prover's JSON")?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::eth::{from_hex0x, parse_b32};

    fn args(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.to_string()).collect()
    }

    fn tool(name: &str, kind: ToolKind) -> LocalTool {
        LocalTool {
            name: name.into(),
            args: Vec::new(),
            kind,
        }
    }

    #[test]
    fn signatures() {
        assert_eq!(
            parse_signature("pctChange(int256,int256)").unwrap(),
            ArgLayout::Static(2)
        );
        assert_eq!(parse_signature("sma(int256[])").unwrap(), ArgLayout::Array);
        for bad in ["f(uint256)", "f()", "f", "(int256)", "f(int256"] {
            assert!(parse_signature(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn decimals_are_fixed_point_words() {
        assert_eq!(parse_fixed("2490").unwrap(), u128_word(249_000_000_000));
        assert_eq!(parse_fixed("1.123456789").unwrap(), u128_word(112_345_678));
        assert_eq!(parse_fixed("-0.00000001").unwrap(), [0xff; 32]);
        assert_eq!(parse_fixed("-0").unwrap(), [0; 32]);
        for bad in ["", "-", "1.", ".5", "+1", "--1", "1e3", "0x10", " 1"] {
            assert!(parse_fixed(bad).is_err(), "{bad}");
        }
        assert_eq!(render_fixed(&u128_word(249_827_600_000)), "2498.276");
        assert_eq!(render_fixed(&u128_word(5)), "0.00000005");
        assert_eq!(render_fixed(&parse_fixed("-12").unwrap()), "-12");
        let two = [parse_fixed("-0.5").unwrap(), u128_word(40)].concat();
        let ints = |b: &[u8]| render_words(b, |w| int(w).to_string());
        assert_eq!(ints(&two), "-50000000,40");
        assert_eq!(ints(&[1, 2]), "0x0102");
        assert_eq!(ints(&[]), "0x");
    }

    #[test]
    fn call_data() {
        let w = words(&args(&["1", "2"])).unwrap();
        let sel = selector("pctChange(int256,int256)");
        assert_eq!(compute_calldata(sel, ArgLayout::Static(2), &w).len(), 68);
        let a = compute_calldata(sel, ArgLayout::Array, &w);
        assert_eq!((a.len(), a[35], a[67]), (4 + 32 * 4, 32, 2));
        let ins = sma_v1_inputs(&args(&["2500.12", "2490"])).unwrap();
        assert_eq!((ins.len(), ins[16]), (17, u128_word(2)));
        assert!(sma_v1_inputs(&args(&["-1"])).is_err());
    }

    #[test]
    fn arguments_are_checked_before_the_call() {
        let a = Address([1; 20]);
        let change = tool(
            "c",
            ToolKind::compute(a, "pctChange(int256,int256)").unwrap(),
        );
        change.check_args(&args(&["1", "2"])).unwrap();
        for bad in [&["1"][..], &["1", "x"], &[]] {
            assert!(change.check_args(&args(bad)).is_err());
        }
        let sma = tool("sma", ToolKind::zk(a, SMA_V1).unwrap());
        sma.check_args(&args(&["1"])).unwrap();
        assert!(sma.check_args(&args(&["-1"])).is_err());
        assert!(ToolKind::zk(a, "other").is_err());
        assert!(tool("model", sma.kind).check_name().is_err());
    }

    /// Hashes and call data against the guard attester's trace-v2 vectors.
    #[test]
    fn matches_the_attester_vectors() {
        let v: Value =
            serde_json::from_str(include_str!("../../../cli/fixtures/trace-v2.json")).unwrap();
        let h = |k: &str| parse_b32(v[k].as_str().unwrap()).unwrap();
        let target = Address::parse(v["computeTarget"].as_str().unwrap()).unwrap();
        let data = from_hex0x(v["computeData"].as_str().unwrap()).unwrap();
        let seen = from_hex0x(v["computeSeen"].as_str().unwrap()).unwrap();
        assert_eq!(compute_input_hash(&target, &data), h("computeInputHash"));
        assert_eq!(keccak256(&seen), h("computeOutputHash"));
        // The vector's compute call is pctChange(2490, 2500.12) at 1e8.
        let w = words(&args(&["2490", "2500.12"])).unwrap();
        assert_eq!(
            compute_calldata(data[..4].try_into().unwrap(), ArgLayout::Static(2), &w),
            data
        );
        assert_eq!(render_words(&seen, |w| int(w).to_string()), "40");
    }

    /// The values of guard's `zk/session/src/inside.rs`.
    #[tokio::test]
    async fn pct_change_is_guards() {
        let inside = tool("c", ToolKind::inside(PCT_CHANGE).unwrap());
        let largest = "9".repeat(60);
        for (from, to, want) in [
            ("2390.5", "2610", "918"),
            ("3", "2", "-3333"),
            ("-3", "-2", "3333"),
            ("-100", "100", "20000"),
            ("7", "7", "0"),
            ("0", "5", "0"),
            (&largest, &format!("-{largest}"), "-20000"),
        ] {
            let done = inside.run(&args(&[from, to]), "", 1, None).await.unwrap();
            assert_eq!(done.text, want, "{from} to {to}");
            assert_eq!(done.record, json!({"kind": "inside"}));
        }
        assert!(inside.check_args(&args(&["1"])).is_err());
        assert!(inside.run(&args(&["1"]), "", 1, None).await.is_err());
        assert!(ToolKind::inside("sma(int256[])").is_err());
    }

    #[tokio::test]
    async fn a_zk_prover_is_asked_on_stdin_and_checked() {
        let sma = tool("sma", ToolKind::zk(Address([2; 20]), SMA_V1).unwrap());
        let prices = args(&["2500", "2490"]);
        let mut inputs: Vec<_> = sma_v1_inputs(&prices).unwrap();
        let answer = |inputs: &[[u8; 32]]| {
            let inputs: Vec<_> = inputs.iter().map(|w| hex0x(w)).collect();
            let out =
                json!({"proof": "0x01", "publicInputs": inputs, "publicOutputs": ["0x3a0c3a5400"]});
            format!("grep -q '\"tool\":\"sma\"' && printf '%s' '{out}'")
        };
        let run = |command: String| {
            let (sma, prices) = (sma.clone(), prices.clone());
            async move { sma.run(&prices, "", 1, Some(&command)).await }
        };
        let r = run(answer(&inputs)).await.unwrap();
        assert_eq!(r.text, "2493.13252352");
        assert_eq!(
            r.record["publicOutputs"][0],
            hex0x(&u128_word(0x3a0c3a5400))
        );
        inputs[0] = [0; 32];
        let e = run(answer(&inputs)).await.unwrap_err();
        assert!(e.to_string().contains("not the call's arguments"), "{e}");
        assert!(run("exit 1".into()).await.is_err());
        assert!(sma.run(&prices, "", 1, None).await.is_err());
    }
}
