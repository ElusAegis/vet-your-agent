//! The hash chain of guard `docs/PROOF.md`, section 4.

use crate::guard::eth::{keccak256, u128_word, Address};

fn tag_header() -> [u8; 32] {
    keccak256(b"GUARD-TRACE-v1")
}

fn tag_step() -> [u8; 32] {
    keccak256(b"GUARD-TRACE-STEP-v1")
}

/// The start of a plan's hash chain.
pub fn tag_plan() -> [u8; 32] {
    keccak256(b"GUARD-TRACE-PLAN-v1")
}

fn tag_commit() -> [u8; 32] {
    keccak256(b"GUARD-TRACE-COMMIT-v1")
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
        u128_word(chain_id as u128),
        account.word(),
        u128_word(slot as u128),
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
        u128_word(i as u128),
        u128_word(kind as u128),
        *tool_id,
        *input_hash,
        *output_hash,
    ])
}

/// `p_i = keccak256(abi.encode(p_{i-1}, uint8 kind, toolId, inputHash))`.
pub fn plan_step(prev: &[u8; 32], kind: u8, tool_id: &[u8; 32], input_hash: &[u8; 32]) -> [u8; 32] {
    keccak_words(&[*prev, u128_word(kind as u128), *tool_id, *input_hash])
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
    enc.extend_from_slice(&u128_word(0xa0));
    enc.extend_from_slice(check_mask);
    enc.extend_from_slice(signed_mask);
    enc.extend_from_slice(&u128_word(tolerance_bps as u128));
    enc.extend_from_slice(&u128_word(data.len() as u128));
    enc.extend_from_slice(data);
    enc.resize(enc.len().next_multiple_of(32), 0);
    keccak256(&enc)
}

/// `toolId = keccak256(bytes(name))`.
pub fn tool_id(name: &str) -> [u8; 32] {
    keccak256(name.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::eth::{from_hex0x, hex0x, parse_b32};
    use serde_json::Value;

    /// The vectors that guard's `test/GuardTrace.t.sol` checks: header, the input of a
    /// read, the chained trace head, memory root and commitment.
    #[test]
    fn trace_v1_vectors() {
        let v: Value =
            serde_json::from_str(include_str!("../../../../cli/fixtures/trace-v1.json")).unwrap();
        let text = |k: &str| v[k].as_str().unwrap();
        let b32 = |k: &str| parse_b32(text(k)).unwrap();
        let bytes = |k: &str| from_hex0x(text(k)).unwrap();
        let account = Address::parse(text("account")).unwrap();
        let h0 = header(
            v["chainId"].as_u64().unwrap(),
            &account,
            v["slot"].as_u64().unwrap(),
            &b32("aidHash"),
            &b32("memRootPrev"),
        );
        assert_eq!(hex0x(&h0), text("header"));
        let target = Address::parse(text("priceTarget")).unwrap();
        let price_input =
            chain_read_input(&target, &bytes("priceData"), &u128_word(1), &[0; 32], 50);
        assert_eq!(hex0x(&price_input), text("priceInputHash"));

        // The steps as the vector's plan and reads give them: price, balance, oracle median.
        let steps = steps(&bytes("stepsAbi"));
        let reads: Vec<_> = steps[..2]
            .iter()
            .map(|(_, tool, payload)| {
                let t = num(payload, 0);
                let at = |i: usize| t + num(payload, t + 32 * i);
                let input = chain_read_input(
                    &Address(word(payload, t)[12..].try_into().unwrap()),
                    dynamic(payload, at(1)),
                    &word(payload, t + 64),
                    &word(payload, t + 96),
                    num(payload, t + 128) as u16,
                );
                (1, *tool, input, keccak256(dynamic(payload, at(5))))
            })
            .collect();
        assert_eq!(reads[0].2, price_input);
        let median = keccak256(&u128_word(2500_0000_0000));
        let oracle = (2, b32("toolIdOracle"), b32("oracleInputHash"), median);
        let all = [reads, vec![oracle]].concat();
        let plan = all.iter().fold(tag_plan(), |p, (kind, tool, input, _)| {
            plan_step(&p, *kind, tool, input)
        });
        assert_eq!(hex0x(&plan), text("planHash"));
        let head = (1..)
            .zip(&all)
            .fold(h0, |h, (i, (kind, tool, input, output))| {
                step_hash(&h, i, *kind, tool, input, output)
            });
        assert_eq!(hex0x(&head), text("traceHead"));
        let root = mem_root(&bytes("newMemory"));
        assert_eq!(hex0x(&root), text("memRootNew"));
        assert_eq!(hex0x(&commit(&head, &root)), text("inputCommitment"));
        assert_eq!(mem_root(b""), [0; 32]);
    }

    // A tiny ABI reader for the vector's `stepsAbi` (Step[]).
    fn word(a: &[u8], off: usize) -> [u8; 32] {
        a[off..off + 32].try_into().unwrap()
    }
    fn num(a: &[u8], off: usize) -> usize {
        u64::from_be_bytes(word(a, off)[24..].try_into().unwrap()) as usize
    }
    fn dynamic(a: &[u8], off: usize) -> &[u8] {
        &a[off + 32..off + 32 + num(a, off)]
    }

    /// `(kind, toolId, payload)` of each step.
    fn steps(a: &[u8]) -> Vec<(u8, [u8; 32], Vec<u8>)> {
        let base = num(a, 0) + 32;
        (0..num(a, base - 32))
            .map(|j| {
                let step = base + num(a, base + 32 * j);
                let payload = dynamic(a, step + num(a, step + 64));
                (word(a, step)[31], word(a, step + 32), payload.to_vec())
            })
            .collect()
    }
}
