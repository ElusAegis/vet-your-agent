//! EIP-1559 transactions.

use super::SessionSigner;
use crate::encoding::keccak256;
use anyhow::Result;

/// Nonce, fees (wei) and gas limit of an EIP-1559 transaction.
#[derive(Clone, Copy, Debug)]
pub struct TxFees {
    pub nonce: u64,
    pub priority_fee: u64,
    pub max_fee: u64,
    pub gas: u64,
}

/// A signed EIP-1559 transaction calling `to` with `data`, without value or
/// access list.
pub fn signed_eip1559_tx(
    signer: &SessionSigner,
    chain_id: u64,
    fees: &TxFees,
    to: &[u8; 20],
    data: &[u8],
) -> Result<Vec<u8>> {
    let mut fields = Vec::new();
    for n in [
        chain_id,
        fees.nonce,
        fees.priority_fee,
        fees.max_fee,
        fees.gas,
    ] {
        rlp_uint(&n.to_be_bytes(), &mut fields);
    }
    rlp_bytes(to, &mut fields);
    rlp_uint(&[], &mut fields);
    rlp_bytes(data, &mut fields);
    fields.extend(rlp_list(&[]));
    let typed = |fields: &[u8]| [&[2], &rlp_list(fields)[..]].concat();
    let sig = signer.sign_digest(&keccak256(&typed(&fields)))?;
    rlp_uint(&[sig[64] - 27], &mut fields);
    rlp_uint(&sig[..32], &mut fields);
    rlp_uint(&sig[32..64], &mut fields);
    Ok(typed(&fields))
}

/// Minimal RLP (byte strings and lists) for a transaction.
fn rlp_bytes(b: &[u8], out: &mut Vec<u8>) {
    if b.len() == 1 && b[0] < 0x80 {
        out.push(b[0]);
    } else {
        rlp_len(b.len(), 0x80, out);
        out.extend_from_slice(b);
    }
}

fn rlp_len(n: usize, base: u8, out: &mut Vec<u8>) {
    if n < 56 {
        out.push(base + n as u8);
    } else {
        let be = n.to_be_bytes();
        let be = &be[be.iter().position(|&x| x != 0).unwrap_or(be.len() - 1)..];
        out.push(base + 55 + be.len() as u8);
        out.extend_from_slice(be);
    }
}

/// A big-endian integer without leading zeros (zero is the empty string).
fn rlp_uint(be: &[u8], out: &mut Vec<u8>) {
    let i = be.iter().position(|&x| x != 0).unwrap_or(be.len());
    rlp_bytes(&be[i..], out);
}

fn rlp_list(items: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(items.len() + 9);
    rlp_len(items.len(), 0xc0, &mut out);
    out.extend_from_slice(items);
    out
}

#[cfg(test)]
mod tests {
    use super::super::rpc::selector;
    use super::*;
    use crate::encoding::hex0x;

    /// Against `cast mktx` with the same key and fields.
    #[test]
    fn eip1559_transaction_is_the_one_cast_signs() {
        let k = SessionSigner::new(&[0x46; 32]).unwrap();
        let mut args = [[0u8; 32], [0; 32], [0x11; 32], [0; 32]];
        args[0][12..].fill(0xa1);
        args[1][31] = 2;
        args[3][24..].copy_from_slice(&1_766_000_012u64.to_be_bytes());
        let signature = "commit(address,uint32,bytes32,uint64)";
        let data = [&selector(signature)[..], &args.concat()].concat();
        let fees = TxFees {
            nonce: 9,
            priority_fee: 2_000_000_000,
            max_fee: 40_000_000_000,
            gas: 300_000,
        };
        assert_eq!(
            hex0x(&signed_eip1559_tx(&k, 31337, &fees, &[0x35; 20], &data).unwrap()),
            "0x02f8f3827a690984773594008509502f9000830493e094353535353535353535353535353535353535353580b8844c0ca2af000000000000000000000000a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a100000000000000000000000000000000000000000000000000000000000000021111111111111111111111111111111111111111111111111111111111111111000000000000000000000000000000000000000000000000000000006943058cc080a0e28c995ec14418af3e1cf7a6be097f888c4108419a37ea88ecec04cc792d0aa0a00fb395ef2a0782f3dd747fdda52b4c9700e5e18c5d215d83bd2bb1cfd679be6a"
        );
    }

    #[test]
    fn long_byte_strings_carry_their_length() {
        let mut long = Vec::new();
        rlp_bytes(&[7u8; 60], &mut long);
        assert_eq!(&long[..2], &[0xb8, 60]);
    }
}
