//! snarkjs / Ethereum <-> arkworks encoding conversions (§6).
//!
//! **This is the silent-failure zone.** Three representations must round-trip exactly
//! (§11.1); the Fp2 component order differs between them:
//!
//!   (a) snarkjs JSON  — decimal strings; G2 Fp2 in `(c0, c1)` order.
//!   (b) Ethereum bytes — big-endian 32-byte words; G2 Fp2 in `(c1, c0)` order
//!                        (the swap `scripts/prove.js` / `proof.py` rely on).
//!   (c) arkworks       — `Fq2::new(c0, c1)`, i.e. `(c0, c1)` — matches snarkjs JSON.
//!
//! This module is the **sole source of truth** for the BN254 conversions (BLS12-381's EIP-2537
//! encoding lives in [`crate::bls12_381`]); the scalar-field helpers
//! ([`scalar_from_biguint`], [`scalar_from_dec_str`]) are generic over the curve. (The spec's §6 named
//! `ark-circom`'s `ethereum` helpers as a shortcut, but that crate is dropped for the
//! pure-Rust / no-wasmer requirement, so we own the conversions outright — validated by the
//! §11.1 round-trip tests.)

use std::str::FromStr;

use ark_bn254::{Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::{BigInteger, PrimeField};
use num_bigint::BigUint;

use crate::error::{Error, Result};

/// BN254 scalar field modulus `r` (§6). Public inputs must be strictly less than this,
/// mirroring the on-chain `require(input[i] < SNARK_SCALAR_FIELD)`.
pub const SNARK_SCALAR_FIELD_DEC: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

/// BN254 base field modulus `q` (§6). G1/G2 coordinates must be strictly less than this,
/// mirroring the on-chain `require(p[i] < PRIME_Q)`.
pub const PRIME_Q_DEC: &str =
    "21888242871839275222246405745257275088696311157297823662689037894645226208583";

fn modulus_q() -> BigUint {
    BigUint::from_str(PRIME_Q_DEC).expect("valid q")
}

/// Parse a snarkjs decimal-string field element into BN254 `Fr`, rejecting `>= r` (§6 field
/// bound).
pub fn fr_from_dec_str(s: &str) -> Result<Fr> {
    scalar_from_dec_str::<Fr>(s)
}

/// Convert a `BigUint` (e.g. a Python int public input) into BN254 `Fr`, rejecting `>= r`
/// (§6 field bound).
pub fn fr_from_biguint(n: BigUint) -> Result<Fr> {
    scalar_from_biguint::<Fr>(n)
}

/// Parse a decimal-string scalar of any curve's scalar field `F`, rejecting `>= r` (§6).
pub fn scalar_from_dec_str<F: PrimeField>(s: &str) -> Result<F> {
    let n = BigUint::from_str(s.trim())
        .map_err(|_| Error::Encoding(format!("not a decimal field element: {s:?}")))?;
    scalar_from_biguint(n)
}

/// Convert a `BigUint` into the scalar field `F`, rejecting `>= r` (§6 field bound) — never
/// reducing silently, mirroring the on-chain `input[i] < SNARK_SCALAR_FIELD` check.
pub fn scalar_from_biguint<F: PrimeField>(n: BigUint) -> Result<F> {
    let r: BigUint = F::MODULUS.into();
    if n >= r {
        return Err(Error::Encoding(format!(
            "public input {n} >= SNARK_SCALAR_FIELD (field bound, §6)"
        )));
    }
    Ok(F::from(n))
}

/// Parse a snarkjs decimal-string base-field element into `Fq`, rejecting `>= q`.
pub fn fq_from_dec_str(s: &str) -> Result<Fq> {
    let n = BigUint::from_str(s.trim())
        .map_err(|_| Error::Encoding(format!("not a decimal base-field element: {s:?}")))?;
    if n >= modulus_q() {
        return Err(Error::Encoding(format!(
            "coordinate {s} >= PRIME_Q (§6)"
        )));
    }
    Ok(Fq::from(n))
}

/// `Fq` -> big-endian 32-byte word.
fn fq_to_word(x: &Fq) -> [u8; 32] {
    let bytes = x.into_bigint().to_bytes_be(); // <= 32 bytes, big-endian
    let mut word = [0u8; 32];
    word[32 - bytes.len()..].copy_from_slice(&bytes);
    word
}

/// Big-endian 32-byte word -> `Fq`, rejecting `>= q`.
fn fq_from_word(word: &[u8; 32]) -> Result<Fq> {
    let n = BigUint::from_bytes_be(word);
    if n >= modulus_q() {
        return Err(Error::Encoding(format!(
            "coordinate {n} >= PRIME_Q (§6)"
        )));
    }
    Ok(Fq::from(n))
}

/// `Fq` -> its decimal string (for the snarkjs JSON / Solidity emitter, §7).
pub fn fq_to_dec_str(x: &Fq) -> String {
    Into::<BigUint>::into(x.into_bigint()).to_string()
}

/// Build a checked `G1Affine` from `(x, y)`, running on-curve + subgroup checks (§6).
fn g1_checked(x: Fq, y: Fq) -> Result<G1Affine> {
    let p = G1Affine::new_unchecked(x, y);
    if !p.is_on_curve() {
        return Err(Error::Encoding("G1 point not on curve (§6)".into()));
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(Error::Encoding("G1 point not in correct subgroup (§6)".into()));
    }
    Ok(p)
}

/// Build a checked `G2Affine` from `(x, y)`, running on-curve + subgroup checks (§6).
fn g2_checked(x: Fq2, y: Fq2) -> Result<G2Affine> {
    let p = G2Affine::new_unchecked(x, y);
    if !p.is_on_curve() {
        return Err(Error::Encoding("G2 point not on curve (§6)".into()));
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(Error::Encoding("G2 point not in correct subgroup (§6)".into()));
    }
    Ok(p)
}

/// snarkjs G1 `[x, y, "1"]` (decimal strings) -> arkworks `G1Affine` (§6a).
pub fn g1_from_snarkjs(coords: &[String]) -> Result<G1Affine> {
    if coords.len() < 2 {
        return Err(Error::Encoding("G1 needs at least [x, y]".into()));
    }
    // z ("1") is the affine normalizer; snarkjs VK/proof points are always given with z=1.
    if coords.len() >= 3 && coords[2].trim() != "1" {
        return Err(Error::Encoding(format!(
            "unexpected G1 z-coordinate {:?} (expected \"1\")",
            coords[2]
        )));
    }
    g1_checked(fq_from_dec_str(&coords[0])?, fq_from_dec_str(&coords[1])?)
}

/// snarkjs G2 `[[x_c0, x_c1], [y_c0, y_c1], ["1","0"]]` -> arkworks `G2Affine` (§6a).
///
/// snarkjs JSON is `(c0, c1)`, matching `Fq2::new(c0, c1)`.
pub fn g2_from_snarkjs(coords: &[Vec<String>]) -> Result<G2Affine> {
    if coords.len() < 2 || coords[0].len() < 2 || coords[1].len() < 2 {
        return Err(Error::Encoding("G2 needs [[x_c0,x_c1],[y_c0,y_c1]]".into()));
    }
    let x = Fq2::new(fq_from_dec_str(&coords[0][0])?, fq_from_dec_str(&coords[0][1])?);
    let y = Fq2::new(fq_from_dec_str(&coords[1][0])?, fq_from_dec_str(&coords[1][1])?);
    g2_checked(x, y)
}

/// arkworks `G1Affine` -> snarkjs `[x, y, "1"]` decimal strings (§6a).
pub fn g1_to_snarkjs(p: &G1Affine) -> Vec<String> {
    vec![
        fq_to_dec_str(&p.x),
        fq_to_dec_str(&p.y),
        "1".to_string(),
    ]
}

/// arkworks `G2Affine` -> snarkjs `[[x_c0,x_c1],[y_c0,y_c1],["1","0"]]` (§6a).
pub fn g2_to_snarkjs(p: &G2Affine) -> Vec<Vec<String>> {
    vec![
        vec![fq_to_dec_str(&p.x.c0), fq_to_dec_str(&p.x.c1)],
        vec![fq_to_dec_str(&p.y.c0), fq_to_dec_str(&p.y.c1)],
        vec!["1".to_string(), "0".to_string()],
    ]
}

/// arkworks `G1Affine` -> two big-endian 32-byte Ethereum words `[x, y]` (§6b).
pub fn g1_to_eth_words(p: &G1Affine) -> [[u8; 32]; 2] {
    [fq_to_word(&p.x), fq_to_word(&p.y)]
}

/// arkworks `G2Affine` -> four big-endian 32-byte Ethereum words `[x_c1, x_c0, y_c1, y_c0]`.
///
/// Note the `(c1, c0)` swap relative to snarkjs JSON — this is the exact swap in
/// `scripts/prove.js` (websnark `toSolidityInput`) (§6b).
pub fn g2_to_eth_words(p: &G2Affine) -> [[u8; 32]; 4] {
    [
        fq_to_word(&p.x.c1),
        fq_to_word(&p.x.c0),
        fq_to_word(&p.y.c1),
        fq_to_word(&p.y.c0),
    ]
}

/// Two Ethereum words `[x, y]` -> `G1Affine`, checked (§6b).
pub fn g1_from_eth_words(x: &[u8; 32], y: &[u8; 32]) -> Result<G1Affine> {
    g1_checked(fq_from_word(x)?, fq_from_word(y)?)
}

/// Four Ethereum words `[x_c1, x_c0, y_c1, y_c0]` -> `G2Affine`, undoing the `(c1,c0)` swap
/// back to `Fq2::new(c0, c1)`, checked (§6b).
pub fn g2_from_eth_words(
    x_c1: &[u8; 32],
    x_c0: &[u8; 32],
    y_c1: &[u8; 32],
    y_c0: &[u8; 32],
) -> Result<G2Affine> {
    let x = Fq2::new(fq_from_word(x_c0)?, fq_from_word(x_c1)?);
    let y = Fq2::new(fq_from_word(y_c0)?, fq_from_word(y_c1)?);
    g2_checked(x, y)
}

/// Encode `(A, B, C)` as the Ethereum `bytes` proof blob (§6b): the 8 words
/// `[A.x, A.y, B.x_c1, B.x_c0, B.y_c1, B.y_c0, C.x, C.y]`, so `tornadopy`'s `proof.py`
/// submits it unchanged (§9).
pub fn proof_to_eth_bytes(a: &G1Affine, b: &G2Affine, c: &G1Affine) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 * 32);
    let [ax, ay] = g1_to_eth_words(a);
    let [bx1, bx0, by1, by0] = g2_to_eth_words(b);
    let [cx, cy] = g1_to_eth_words(c);
    for w in [&ax, &ay, &bx1, &bx0, &by1, &by0, &cx, &cy] {
        out.extend_from_slice(w);
    }
    out
}

/// Decode an Ethereum `bytes` proof — `abi.decode(proof, (uint256[8]))` — into the three
/// arkworks group elements `(A: G1, B: G2, C: G1)`, undoing the §6b word layout/swap.
pub fn proof_from_eth_bytes(bytes: &[u8]) -> Result<(G1Affine, G2Affine, G1Affine)> {
    if bytes.len() != 8 * 32 {
        return Err(Error::Encoding(format!(
            "proof must be {} bytes (uint256[8]), got {}",
            8 * 32,
            bytes.len()
        )));
    }
    let word = |i: usize| -> [u8; 32] {
        let mut w = [0u8; 32];
        w.copy_from_slice(&bytes[i * 32..(i + 1) * 32]);
        w
    };
    let a = g1_from_eth_words(&word(0), &word(1))?;
    let b = g2_from_eth_words(&word(2), &word(3), &word(4), &word(5))?;
    let c = g1_from_eth_words(&word(6), &word(7))?;
    Ok((a, b, c))
}
