//! BLS12-381 points as the EVM's precompiles take them (EIP-2537).

use anyhow::{Context, Result};

/// Compressed (48-byte) BLS12-381 G1 point to EIP-2537 encoding (x, y as 64-byte words with 16 zero bytes in front).
pub fn g1_eip2537(compressed: &[u8]) -> Result<Vec<u8>> {
    let c: [u8; 48] = compressed
        .try_into()
        .context("G1 point: expected 48 bytes")?;
    let p = Option::<bls12_381::G1Affine>::from(bls12_381::G1Affine::from_compressed(&c))
        .context("not a G1 point")?;
    let u = p.to_uncompressed();
    let mut out = vec![0u8; 128];
    out[16..64].copy_from_slice(&u[..48]);
    out[80..128].copy_from_slice(&u[48..]);
    Ok(out)
}

/// Compressed (96-byte) BLS12-381 G2 point to EIP-2537 encoding (x.c0, x.c1, y.c0, y.c1, each 64 bytes), for the
/// `DrandBeacon` constructor.
pub fn g2_eip2537(compressed: &[u8]) -> Result<Vec<u8>> {
    let c: [u8; 96] = compressed
        .try_into()
        .context("G2 point: expected 96 bytes")?;
    let p = Option::<bls12_381::G2Affine>::from(bls12_381::G2Affine::from_compressed(&c))
        .context("not a G2 point")?;
    let u = p.to_uncompressed(); // x.c1 || x.c0 || y.c1 || y.c0 (48 bytes each)
    let mut out = vec![0u8; 256];
    for (i, src) in [48usize, 0, 144, 96].into_iter().enumerate() {
        out[64 * i + 16..64 * (i + 1)].copy_from_slice(&u[src..src + 48]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn g2_reorders_coordinates_for_eip2537() {
        let g = bls12_381::G2Affine::generator();
        let out = g2_eip2537(&g.to_compressed()).unwrap();
        let u = g.to_uncompressed();
        assert_eq!(&out[16..64], &u[48..96]); // x.c0
        assert_eq!(&out[80..128], &u[0..48]); // x.c1
        assert!(out[..16].iter().all(|b| *b == 0));
    }
}
