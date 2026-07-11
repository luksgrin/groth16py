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
//! This module is the **sole source of truth** for these conversions. (The spec's §6 named
//! `ark-circom`'s `ethereum` helpers as a shortcut, but that crate is dropped for the
//! pure-Rust / no-wasmer requirement, so we own the conversions outright — validated by the
//! §11.1 round-trip tests.)

use ark_bn254::{Fq, Fq2, Fr, G1Affine, G2Affine};

use crate::error::{Error, Result};

/// BN254 scalar field modulus `r` (§6). Public inputs must be strictly less than this,
/// mirroring the on-chain `require(input[i] < SNARK_SCALAR_FIELD)`.
pub const SNARK_SCALAR_FIELD_DEC: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

/// Parse a snarkjs decimal-string field element into `Fr`, rejecting `>= r` (§6 field bound).
pub fn fr_from_dec_str(_s: &str) -> Result<Fr> {
    todo!("parse decimal string -> Fr; reject >= SNARK_SCALAR_FIELD (§6)")
}

/// snarkjs G1 `[x, y, "1"]` (decimal strings) -> arkworks `G1Affine`.
///
/// Runs on-curve + correct-subgroup checks and rejects otherwise (§6 subgroup checks).
pub fn g1_from_snarkjs(_coords: &[String]) -> Result<G1Affine> {
    todo!("snarkjs G1 -> G1Affine with on-curve + subgroup checks (§6)")
}

/// snarkjs G2 `[[x_c0, x_c1], [y_c0, y_c1], ["1","0"]]` -> arkworks `G2Affine`.
///
/// snarkjs JSON is `(c0, c1)`, matching `Fq2::new(c0, c1)`.
pub fn g2_from_snarkjs(_coords: &[Vec<String>]) -> Result<G2Affine> {
    todo!("snarkjs G2 (c0,c1) -> G2Affine with on-curve + subgroup checks (§6)")
}

/// arkworks `G1Affine` -> two big-endian 32-byte Ethereum words `[x, y]` (§6b).
pub fn g1_to_eth_words(_p: &G1Affine) -> [[u8; 32]; 2] {
    todo!("G1 -> eth words (§6b)")
}

/// arkworks `G2Affine` -> four big-endian 32-byte Ethereum words `[x_c1, x_c0, y_c1, y_c0]`.
///
/// Note the `(c1, c0)` swap relative to snarkjs JSON — this is the exact swap in
/// `scripts/prove.js` (websnark `toSolidityInput`) (§6b).
pub fn g2_to_eth_words(_p: &G2Affine) -> [[u8; 32]; 4] {
    todo!("G2 -> eth words with (c1,c0) swap (§6b)")
}

/// Decode an Ethereum `bytes` proof — `abi.decode(proof, (uint256[8]))` — into the three
/// arkworks group elements `(A: G1, B: G2, C: G1)`.
///
/// Word layout (§6b): `[A.x, A.y, B.x_c1, B.x_c0, B.y_c1, B.y_c0, C.x, C.y]`.
pub fn proof_from_eth_bytes(_bytes: &[u8]) -> Result<(G1Affine, G2Affine, G1Affine)> {
    todo!("eth bytes -> (A, B, C) undoing the (c1,c0) swap (§6b)")
}

/// Encode `(A, B, C)` as the Ethereum `bytes` proof blob (§6b), so `tornadopy`'s
/// `proof.py` submits it unchanged (§9).
pub fn proof_to_eth_bytes(_a: &G1Affine, _b: &G2Affine, _c: &G1Affine) -> Vec<u8> {
    todo!("(A, B, C) -> eth bytes with (c1,c0) swap (§6b)")
}

/// Render an `Fq` as its decimal string (for the Solidity emitter, §7).
pub fn fq_to_dec_str(_x: &Fq) -> String {
    todo!("Fq -> decimal string")
}

/// Build an `Fq2` from `(c0, c1)` — arkworks in-memory order (§6c).
pub fn fq2(_c0: Fq, _c1: Fq) -> Fq2 {
    todo!("Fq2::new(c0, c1) (§6c)")
}

#[allow(dead_code)]
fn _unused(e: Error) -> Error {
    e
}
