//! BLS12-381 encodings: the EIP-2537 byte layout used for proofs and on-chain verifiers, and
//! the snarkjs JSON point codec.
//!
//! EIP-2537 (as implemented by the Prague precompiles `0x0b..0x11`):
//!   - an `Fp` element is **64 bytes big-endian**; the top 16 bytes are always zero (p < 2^381)
//!     and the value must be `< p`;
//!   - an `Fp2` element `c0 + c1·u` is `encode(c0) || encode(c1)` (128 bytes) — **no swap**,
//!     unlike the BN254 EIP-197 `(c1, c0)` word order;
//!   - a G1 point is `x || y` (128 bytes), a G2 point is `x || y` with Fp2 coordinates
//!     (256 bytes); the point at infinity is all zero bytes.
//!
//! A Groth16 proof is `A (G1) || B (G2) || C (G1)` = 128 + 256 + 128 = **512 bytes**.

use std::str::FromStr;

use ark_bls12_381::{Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField, Zero};
use num_bigint::BigUint;

use crate::error::{Error, Result};

/// Bytes per encoded `Fp` element (EIP-2537).
pub const FP_BYTES: usize = 64;
/// Bytes per encoded G1 point (EIP-2537).
pub const G1_BYTES: usize = 2 * FP_BYTES;
/// Bytes per encoded G2 point (EIP-2537).
pub const G2_BYTES: usize = 4 * FP_BYTES;
/// Bytes per encoded Groth16 proof: `A || B || C`.
pub const PROOF_BYTES: usize = G1_BYTES + G2_BYTES + G1_BYTES;

/// BLS12-381 scalar field modulus `r` (public inputs must be `< r`).
pub const SCALAR_FIELD_DEC: &str =
    "52435875175126190479447740508185965837690552500527637822603658699938581184513";

/// BLS12-381 base field modulus `p` (coordinates must be `< p`).
pub const BASE_FIELD_DEC: &str = "4002409555221667393417789825735904156556882819939007885332058136124031650490837864442687629129015664037894272559787";

fn modulus_p() -> BigUint {
    BigUint::from_str(BASE_FIELD_DEC).expect("valid p")
}

/// `Fq` -> 64-byte big-endian (16 zero bytes + 48-byte value).
pub fn fq_to_bytes(x: &Fq) -> [u8; FP_BYTES] {
    let be = x.into_bigint().to_bytes_be(); // 48 bytes
    let mut out = [0u8; FP_BYTES];
    out[FP_BYTES - be.len()..].copy_from_slice(&be);
    out
}

/// 64-byte big-endian -> `Fq`, rejecting non-zero top bytes and values `>= p` (as the
/// precompiles do).
pub fn fq_from_bytes(b: &[u8]) -> Result<Fq> {
    if b.len() != FP_BYTES {
        return Err(Error::Encoding(format!("Fp element must be {FP_BYTES} bytes")));
    }
    if b[..16].iter().any(|&x| x != 0) {
        return Err(Error::Encoding(
            "Fp element: top 16 bytes must be zero (EIP-2537)".into(),
        ));
    }
    let n = BigUint::from_bytes_be(b);
    if n >= modulus_p() {
        return Err(Error::Encoding(format!("coordinate {n} >= BLS12-381 base field p")));
    }
    Ok(Fq::from(n))
}

fn fq_from_dec_str(s: &str) -> Result<Fq> {
    let n = BigUint::from_str(s.trim())
        .map_err(|_| Error::Encoding(format!("not a decimal base-field element: {s:?}")))?;
    if n >= modulus_p() {
        return Err(Error::Encoding(format!("coordinate {s} >= BLS12-381 base field p")));
    }
    Ok(Fq::from(n))
}

fn fq_to_dec_str(x: &Fq) -> String {
    Into::<BigUint>::into(x.into_bigint()).to_string()
}

fn g1_checked(x: Fq, y: Fq) -> Result<G1Affine> {
    if x.is_zero() && y.is_zero() {
        return Ok(G1Affine::identity());
    }
    let p = G1Affine::new_unchecked(x, y);
    if !p.is_on_curve() {
        return Err(Error::Encoding("G1 point not on curve".into()));
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(Error::Encoding("G1 point not in correct subgroup".into()));
    }
    Ok(p)
}

fn g2_checked(x: Fq2, y: Fq2) -> Result<G2Affine> {
    if x.is_zero() && y.is_zero() {
        return Ok(G2Affine::identity());
    }
    let p = G2Affine::new_unchecked(x, y);
    if !p.is_on_curve() {
        return Err(Error::Encoding("G2 point not on curve".into()));
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(Error::Encoding("G2 point not in correct subgroup".into()));
    }
    Ok(p)
}

/// G1 -> 128 bytes `x || y` (infinity = all zeros).
pub fn g1_to_bytes(p: &G1Affine) -> [u8; G1_BYTES] {
    let mut out = [0u8; G1_BYTES];
    if let Some((x, y)) = p.xy() {
        out[..FP_BYTES].copy_from_slice(&fq_to_bytes(&x));
        out[FP_BYTES..].copy_from_slice(&fq_to_bytes(&y));
    }
    out
}

/// 128 bytes -> checked G1 point (on curve + in the prime-order subgroup).
pub fn g1_from_bytes(b: &[u8]) -> Result<G1Affine> {
    if b.len() != G1_BYTES {
        return Err(Error::Encoding(format!("G1 point must be {G1_BYTES} bytes")));
    }
    g1_checked(fq_from_bytes(&b[..FP_BYTES])?, fq_from_bytes(&b[FP_BYTES..])?)
}

/// G2 -> 256 bytes `x.c0 || x.c1 || y.c0 || y.c1` (infinity = all zeros).
pub fn g2_to_bytes(p: &G2Affine) -> [u8; G2_BYTES] {
    let mut out = [0u8; G2_BYTES];
    if let Some((x, y)) = p.xy() {
        for (i, f) in [x.c0, x.c1, y.c0, y.c1].iter().enumerate() {
            out[i * FP_BYTES..(i + 1) * FP_BYTES].copy_from_slice(&fq_to_bytes(f));
        }
    }
    out
}

/// 256 bytes -> checked G2 point (on curve + in the prime-order subgroup).
pub fn g2_from_bytes(b: &[u8]) -> Result<G2Affine> {
    if b.len() != G2_BYTES {
        return Err(Error::Encoding(format!("G2 point must be {G2_BYTES} bytes")));
    }
    let f = |i: usize| fq_from_bytes(&b[i * FP_BYTES..(i + 1) * FP_BYTES]);
    g2_checked(Fq2::new(f(0)?, f(1)?), Fq2::new(f(2)?, f(3)?))
}

/// Encode `(A, B, C)` as the 512-byte proof `A || B || C` (EIP-2537 point encodings).
pub fn proof_to_bytes(a: &G1Affine, b: &G2Affine, c: &G1Affine) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROOF_BYTES);
    out.extend_from_slice(&g1_to_bytes(a));
    out.extend_from_slice(&g2_to_bytes(b));
    out.extend_from_slice(&g1_to_bytes(c));
    out
}

/// Decode a 512-byte proof, with on-curve + subgroup checks on every point.
pub fn proof_from_bytes(bytes: &[u8]) -> Result<(G1Affine, G2Affine, G1Affine)> {
    if bytes.len() != PROOF_BYTES {
        return Err(Error::Encoding(format!(
            "BLS12-381 proof must be {PROOF_BYTES} bytes (A || B || C, EIP-2537), got {}",
            bytes.len()
        )));
    }
    let a = g1_from_bytes(&bytes[..G1_BYTES])?;
    let b = g2_from_bytes(&bytes[G1_BYTES..G1_BYTES + G2_BYTES])?;
    let c = g1_from_bytes(&bytes[G1_BYTES + G2_BYTES..])?;
    Ok((a, b, c))
}

/// snarkjs `[x, y, z]` -> checked G1. `z = "0"` (snarkjs's `[0, 1, 0]`) is the identity.
pub fn g1_from_snarkjs(coords: &[String]) -> Result<G1Affine> {
    if coords.len() < 2 {
        return Err(Error::Encoding("G1 needs at least [x, y]".into()));
    }
    if coords.len() >= 3 {
        match coords[2].trim() {
            "1" => {}
            "0" => return Ok(G1Affine::identity()),
            z => return Err(Error::Encoding(format!("unexpected G1 z-coordinate {z:?}"))),
        }
    }
    g1_checked(fq_from_dec_str(&coords[0])?, fq_from_dec_str(&coords[1])?)
}

/// snarkjs `[[x_c0, x_c1], [y_c0, y_c1], [z_c0, z_c1]]` -> checked G2.
pub fn g2_from_snarkjs(coords: &[Vec<String>]) -> Result<G2Affine> {
    if coords.len() < 2 || coords[0].len() < 2 || coords[1].len() < 2 {
        return Err(Error::Encoding("G2 needs [[x_c0,x_c1],[y_c0,y_c1]]".into()));
    }
    if coords.len() >= 3 && coords[2].len() >= 2 {
        let z = (coords[2][0].trim(), coords[2][1].trim());
        match z {
            ("1", "0") => {}
            ("0", "0") => return Ok(G2Affine::identity()),
            _ => return Err(Error::Encoding(format!("unexpected G2 z-coordinate {z:?}"))),
        }
    }
    let x = Fq2::new(fq_from_dec_str(&coords[0][0])?, fq_from_dec_str(&coords[0][1])?);
    let y = Fq2::new(fq_from_dec_str(&coords[1][0])?, fq_from_dec_str(&coords[1][1])?);
    g2_checked(x, y)
}

/// G1 -> snarkjs `[x, y, "1"]` (identity: `["0", "1", "0"]`).
pub fn g1_to_snarkjs(p: &G1Affine) -> Vec<String> {
    match p.xy() {
        Some((x, y)) => vec![fq_to_dec_str(&x), fq_to_dec_str(&y), "1".into()],
        None => vec!["0".into(), "1".into(), "0".into()],
    }
}

/// G2 -> snarkjs `[[x_c0, x_c1], [y_c0, y_c1], ["1", "0"]]`.
pub fn g2_to_snarkjs(p: &G2Affine) -> Vec<Vec<String>> {
    match p.xy() {
        Some((x, y)) => vec![
            vec![fq_to_dec_str(&x.c0), fq_to_dec_str(&x.c1)],
            vec![fq_to_dec_str(&y.c0), fq_to_dec_str(&y.c1)],
            vec!["1".into(), "0".into()],
        ],
        None => vec![
            vec!["0".into(), "0".into()],
            vec!["1".into(), "0".into()],
            vec!["0".into(), "0".into()],
        ],
    }
}

/// Scalar `r` as a `BigUint` (convenience for callers / tests).
pub fn scalar_modulus() -> BigUint {
    <Fr as PrimeField>::MODULUS.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ec::{CurveGroup, PrimeGroup};
    use rand::SeedableRng;

    #[test]
    fn constants_match_arkworks() {
        assert_eq!(scalar_modulus().to_string(), SCALAR_FIELD_DEC);
        let p: BigUint = <Fq as PrimeField>::MODULUS.into();
        assert_eq!(p.to_string(), BASE_FIELD_DEC);
    }

    #[test]
    fn points_round_trip() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        let s = Fr::from(rand::Rng::gen::<u64>(&mut rng));
        let g1 = (ark_bls12_381::G1Projective::generator() * s).into_affine();
        let g2 = (ark_bls12_381::G2Projective::generator() * s).into_affine();
        let bytes = proof_to_bytes(&g1, &g2, &g1);
        assert_eq!(bytes.len(), PROOF_BYTES);
        // Each Fp's top 16 bytes are zero.
        for i in 0..PROOF_BYTES / FP_BYTES {
            assert!(bytes[i * FP_BYTES..i * FP_BYTES + 16].iter().all(|&b| b == 0));
        }
        let (a, b, c) = proof_from_bytes(&bytes).unwrap();
        assert_eq!((a, b, c), (g1, g2, g1));
        assert_eq!(g1_from_snarkjs(&g1_to_snarkjs(&g1)).unwrap(), g1);
        assert_eq!(g2_from_snarkjs(&g2_to_snarkjs(&g2)).unwrap(), g2);
        // Identity round-trips as all-zero bytes.
        let id = G1Affine::identity();
        assert_eq!(g1_to_bytes(&id), [0u8; G1_BYTES]);
        assert_eq!(g1_from_bytes(&[0u8; G1_BYTES]).unwrap(), id);
    }

    #[test]
    fn g2_layout_is_c0_then_c1() {
        let g2 = ark_bls12_381::G2Affine::generator();
        let b = g2_to_bytes(&g2);
        assert_eq!(&b[..FP_BYTES], &fq_to_bytes(&g2.x.c0));
        assert_eq!(&b[FP_BYTES..2 * FP_BYTES], &fq_to_bytes(&g2.x.c1));
        assert_eq!(&b[2 * FP_BYTES..3 * FP_BYTES], &fq_to_bytes(&g2.y.c0));
        assert_eq!(&b[3 * FP_BYTES..], &fq_to_bytes(&g2.y.c1));
    }

    #[test]
    fn rejects_malformed() {
        let g1 = ark_bls12_381::G1Affine::generator();
        let mut b = g1_to_bytes(&g1);
        b[0] = 1; // non-zero top padding
        assert!(g1_from_bytes(&b).is_err());
        let mut b = g1_to_bytes(&g1);
        b[127] ^= 1; // off curve
        assert!(g1_from_bytes(&b).is_err());
        assert!(proof_from_bytes(&[0u8; 511]).is_err());

        // On the curve but outside the prime-order subgroup (G1 has a large cofactor).
        let mut x = Fq::from(1u64);
        let off = loop {
            if let Some(p) = G1Affine::get_point_from_x_unchecked(x, false) {
                if !p.is_in_correct_subgroup_assuming_on_curve() {
                    break p;
                }
            }
            x += Fq::from(1u64);
        };
        let err = g1_from_bytes(&g1_to_bytes(&off)).unwrap_err().to_string();
        assert!(err.contains("subgroup"), "{err}");
    }
}
