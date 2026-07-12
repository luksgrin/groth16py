//! Legacy snarkjs 0.1.x `"groth"` proving-key import (§8, `native` feature).
//!
//! Parses the Tornado-era `withdraw_proving_key.json` (+ its companion
//! `verification_key.json`) into an `ark_groth16::ProvingKey<Bn254>` + constraint matrices, so
//! proofs can be generated for the **already-deployed** legacy verifier without a redeploy.
//!
//! Unlike the modern `.zkey` (Montgomery-form binary, see [`crate::zkey`]), this format is
//! JSON with **decimal strings in standard form**, points in *projective* coordinates — G1 as
//! `[x, y, z]`, G2 as `[[x0,x1],[y0,y1],[z0,z1]]` (`z==0` ⇒ infinity). Proving goes through the
//! manual g=7/g=5 prover ([`crate::websnark`]), which auto-detects the CRS's FFT domain.

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::Zero;
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_relations::r1cs::ConstraintMatrices;
use num_bigint::BigUint;
use serde_json::Value;
use std::str::FromStr;

use crate::encoding::{fr_from_dec_str, PRIME_Q_DEC};
use crate::error::{Error, Result};

fn field_q() -> BigUint {
    BigUint::from_str(PRIME_Q_DEC).expect("q")
}

/// Decimal string -> `Fq`, rejecting `>= q`.
fn fq(s: &str) -> Result<Fq> {
    let n = BigUint::from_str(s.trim())
        .map_err(|_| Error::Setup(format!("legacy pk: bad coordinate {s:?}")))?;
    if n >= field_q() {
        return Err(Error::Setup(format!("legacy pk: coordinate >= q")));
    }
    Ok(Fq::from(n))
}

fn as_str<'a>(v: &'a Value, ctx: &str) -> Result<&'a str> {
    v.as_str()
        .ok_or_else(|| Error::Setup(format!("legacy pk: expected string at {ctx}")))
}

fn as_arr<'a>(v: &'a Value, ctx: &str) -> Result<&'a Vec<Value>> {
    v.as_array()
        .ok_or_else(|| Error::Setup(format!("legacy pk: expected array at {ctx}")))
}

/// snarkjs G1 `[x, y, z]` (z=="1", or z=="0" for infinity) — points are trusted (from a PK),
/// so build unchecked.
fn g1(v: &Value) -> Result<G1Affine> {
    let a = as_arr(v, "G1")?;
    if a.len() < 2 {
        return Err(Error::Setup("legacy pk: G1 needs [x,y,z]".into()));
    }
    let x = fq(as_str(&a[0], "G1.x")?)?;
    let y = fq(as_str(&a[1], "G1.y")?)?;
    if a.len() >= 3 && as_str(&a[2], "G1.z")? == "0" {
        return Ok(G1Affine::identity());
    }
    Ok(G1Affine::new_unchecked(x, y))
}

/// snarkjs G2 `[[x0,x1],[y0,y1],[z0,z1]]` — `(c0,c1)` order (matches `Fq2::new`). The points
/// are projective: infinity is `z==0` (encoded as `x=[0,0], y=[1,0], z=[0,0]`), real points
/// have `z=[1,0]`. Key on `z` (as `g1` does) — infinity's `y=[1,0]` is *not* zero, so an
/// `x&&y == 0` test would wrongly build an off-curve point for it.
fn g2(v: &Value) -> Result<G2Affine> {
    let a = as_arr(v, "G2")?;
    if a.len() < 2 {
        return Err(Error::Setup("legacy pk: G2 needs [[x0,x1],[y0,y1],..]".into()));
    }
    if a.len() >= 3 {
        let zs = as_arr(&a[2], "G2.z")?;
        let z_zero = zs
            .iter()
            .all(|z| z.as_str().map(|s| s.trim() == "0").unwrap_or(false));
        if z_zero {
            return Ok(G2Affine::identity());
        }
    }
    let xs = as_arr(&a[0], "G2.x")?;
    let ys = as_arr(&a[1], "G2.y")?;
    let x = Fq2::new(fq(as_str(&xs[0], "G2.x0")?)?, fq(as_str(&xs[1], "G2.x1")?)?);
    let y = Fq2::new(fq(as_str(&ys[0], "G2.y0")?)?, fq(as_str(&ys[1], "G2.y1")?)?);
    // Fallback for VK-JSON G2s written in affine form (no z): treat (0,0) as infinity.
    if x.is_zero() && y.is_zero() {
        return Ok(G2Affine::identity());
    }
    Ok(G2Affine::new_unchecked(x, y))
}

fn g1_vec(v: &Value, ctx: &str) -> Result<Vec<G1Affine>> {
    as_arr(v, ctx)?.iter().map(g1).collect()
}

fn g2_vec(v: &Value, ctx: &str) -> Result<Vec<G2Affine>> {
    as_arr(v, ctx)?.iter().map(g2).collect()
}

/// Import the legacy `"groth"` proving key (`pk_json`) + verifying key (`vk_json`) into an
/// arkworks `ProvingKey` + constraint matrices.
pub fn import_legacy_pk(
    pk_json: &str,
    vk_json: &str,
) -> Result<(ProvingKey<Bn254>, ConstraintMatrices<Fr>)> {
    let pk: Value = serde_json::from_str(pk_json)
        .map_err(|e| Error::Setup(format!("legacy pk JSON: {e}")))?;
    let vk: Value = serde_json::from_str(vk_json)
        .map_err(|e| Error::Setup(format!("legacy vk JSON: {e}")))?;

    let usize_of = |v: &Value, k: &str| -> Result<usize> {
        v[k].as_u64()
            .map(|n| n as usize)
            .ok_or_else(|| Error::Setup(format!("legacy pk: missing {k}")))
    };
    let n_vars = usize_of(&pk, "nVars")?;
    let n_public = usize_of(&pk, "nPublic")?;
    let domain_size = usize_of(&pk, "domainSize")?;

    // Query points.
    let a_query = g1_vec(&pk["A"], "A")?;
    let b_g1_query = g1_vec(&pk["B1"], "B1")?;
    let b_g2_query = g2_vec(&pk["B2"], "B2")?;
    // L (C) query: skip the leading nulls (the constant + public inputs).
    let l_query = as_arr(&pk["C"], "C")?
        .iter()
        .filter(|x| !x.is_null())
        .map(g1)
        .collect::<Result<Vec<_>>>()?;
    // H query: hExps has domainSize+1 entries; the prover MSMs domainSize coefficients.
    let hexps = as_arr(&pk["hExps"], "hExps")?;
    if hexps.len() < domain_size {
        return Err(Error::Setup("legacy pk: hExps shorter than domainSize".into()));
    }
    let h_query = hexps[..domain_size].iter().map(g1).collect::<Result<Vec<_>>>()?;

    let vkey = VerifyingKey::<Bn254> {
        alpha_g1: g1(&pk["vk_alfa_1"])?,
        beta_g2: g2(&pk["vk_beta_2"])?,
        gamma_g2: g2(&vk["vk_gamma_2"])?, // gamma_2 + IC live in the verification key
        delta_g2: g2(&pk["vk_delta_2"])?,
        gamma_abc_g1: g1_vec(&vk["IC"], "IC")?,
    };
    let pkey = ProvingKey {
        vk: vkey,
        beta_g1: g1(&pk["vk_beta_1"])?,
        delta_g1: g1(&pk["vk_delta_1"])?,
        a_query,
        b_g1_query,
        b_g2_query,
        h_query,
        l_query,
    };

    let matrices = build_matrices(&pk["polsA"], &pk["polsB"], n_vars, n_public)?;
    Ok((pkey, matrices))
}

// --- websnark binary proving key (`withdraw_proving_key.bin`) — the DEPLOYED setup ---
//
// The committed `.json` PK is a *different* trusted setup (its VK components don't match the
// deployed verifier); the `.bin` is the deployed one (field elements in Montgomery form). The
// constraint matrices are setup-independent, so they come from the circuit's `constraints`.
//
// Header (u32 LE): [nSignals, nPublic, domainSize, pPolsA, pPolsB, pPointsA, pPointsB1,
// pPointsB2, pPointsC, pHExps]; then at byte 40: alfa1(G1,64) beta1(G1,64) delta1(G1,64)
// beta2(G2,128) delta2(G2,128). Points: G1 = x||y (32+32 LE Montgomery); G2 = x_c0||x_c1||
// y_c0||y_c1.

fn u32_at(b: &[u8], i: usize) -> Result<usize> {
    b.get(i..i + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
        .ok_or_else(|| Error::Setup("websnark .bin: truncated header".into()))
}

/// 32 little-endian Montgomery bytes -> `Fq` (set the internal repr directly, no `* R`).
fn fq_mont(le: &[u8]) -> Result<Fq> {
    if le.len() < 32 {
        return Err(Error::Setup("websnark .bin: short field element".into()));
    }
    let mut limbs = [0u64; 4];
    for (i, limb) in limbs.iter_mut().enumerate() {
        *limb = u64::from_le_bytes(le[i * 8..i * 8 + 8].try_into().unwrap());
    }
    Ok(Fq::new_unchecked(ark_ff::BigInt(limbs)))
}

fn bin_g1(b: &[u8]) -> Result<G1Affine> {
    let x = fq_mont(&b[0..32])?;
    // websnark encodes the point at infinity as (0, 1); x == 0 is never a real curve point.
    if x.is_zero() {
        return Ok(G1Affine::identity());
    }
    Ok(G1Affine::new_unchecked(x, fq_mont(&b[32..64])?))
}

fn bin_g2(b: &[u8]) -> Result<G2Affine> {
    let x = Fq2::new(fq_mont(&b[0..32])?, fq_mont(&b[32..64])?);
    if x.is_zero() {
        return Ok(G2Affine::identity());
    }
    let y = Fq2::new(fq_mont(&b[64..96])?, fq_mont(&b[96..128])?);
    Ok(G2Affine::new_unchecked(x, y))
}

fn bin_g1_vec(bin: &[u8], off: usize, n: usize) -> Result<Vec<G1Affine>> {
    (0..n)
        .map(|i| {
            bin.get(off + i * 64..off + i * 64 + 64)
                .ok_or_else(|| Error::Setup("websnark .bin: G1 vec out of range".into()))
                .and_then(bin_g1)
        })
        .collect()
}

fn bin_g2_vec(bin: &[u8], off: usize, n: usize) -> Result<Vec<G2Affine>> {
    (0..n)
        .map(|i| {
            bin.get(off + i * 128..off + i * 128 + 128)
                .ok_or_else(|| Error::Setup("websnark .bin: G2 vec out of range".into()))
                .and_then(bin_g2)
        })
        .collect()
}

/// Import the deployed websnark `.bin` proving key + the (deployed) verification key JSON +
/// the circuit JSON (`withdraw.json`, for the setup-independent constraint matrices).
pub fn import_websnark_bin(
    bin: &[u8],
    vk_json: &str,
    circuit_json: &str,
) -> Result<(ProvingKey<Bn254>, ConstraintMatrices<Fr>)> {
    let n_signals = u32_at(bin, 0)?;
    let n_public = u32_at(bin, 4)?;
    let domain_size = u32_at(bin, 8)?;
    let p_points_a = u32_at(bin, 20)?;
    let p_points_b1 = u32_at(bin, 24)?;
    let p_points_b2 = u32_at(bin, 28)?;
    let p_points_c = u32_at(bin, 32)?;
    let p_hexps = u32_at(bin, 36)?;

    // beta_g1 / delta_g1 from the .bin (Montgomery); the full VK comes from the VK JSON.
    let beta_g1 = bin_g1(&bin[104..168])?;
    let delta_g1 = bin_g1(&bin[168..232])?;

    let a_query = bin_g1_vec(bin, p_points_a, n_signals)?;
    let b_g1_query = bin_g1_vec(bin, p_points_b1, n_signals)?;
    let b_g2_query = bin_g2_vec(bin, p_points_b2, n_signals)?;
    let l_query = bin_g1_vec(bin, p_points_c, n_signals - n_public - 1)?;
    // websnark's H query has domainSize-1 points; the reduction's witness map yields
    // domainSize coefficients, so pad with the identity (the extra coefficient contributes 0).
    let mut h_query = bin_g1_vec(bin, p_hexps, domain_size - 1)?;
    h_query.push(G1Affine::identity());

    // Verifying key from the deployed VK JSON (standard-form decimals).
    let vk: Value = serde_json::from_str(vk_json)
        .map_err(|e| Error::Setup(format!("legacy vk JSON: {e}")))?;
    let vkey = VerifyingKey::<Bn254> {
        alpha_g1: g1(&vk["vk_alfa_1"])?,
        beta_g2: g2(&vk["vk_beta_2"])?,
        gamma_g2: g2(&vk["vk_gamma_2"])?,
        delta_g2: g2(&vk["vk_delta_2"])?,
        gamma_abc_g1: g1_vec(&vk["IC"], "IC")?,
    };
    let pkey = ProvingKey {
        vk: vkey,
        beta_g1,
        delta_g1,
        a_query,
        b_g1_query,
        b_g2_query,
        h_query,
        l_query,
    };

    let matrices = matrices_from_constraints(circuit_json, n_signals, n_public)?;
    Ok((pkey, matrices))
}

/// Build `ConstraintMatrices` from the circuit JSON's setup-independent `constraints`
/// (each constraint = `[A_lc, B_lc, C_lc]`, `lc = {signal: coeff}`).
fn matrices_from_constraints(
    circuit_json: &str,
    n_vars: usize,
    n_public: usize,
) -> Result<ConstraintMatrices<Fr>> {
    let circuit: Value = serde_json::from_str(circuit_json)
        .map_err(|e| Error::Setup(format!("circuit JSON: {e}")))?;
    let cons = as_arr(&circuit["constraints"], "constraints")?;
    let mut a: Vec<Vec<(Fr, usize)>> = Vec::with_capacity(cons.len());
    let mut b: Vec<Vec<(Fr, usize)>> = Vec::with_capacity(cons.len());
    let mut c: Vec<Vec<(Fr, usize)>> = Vec::with_capacity(cons.len());
    let lc = |m: &Value| -> Result<Vec<(Fr, usize)>> {
        m.as_object()
            .ok_or_else(|| Error::Setup("constraint lc not a map".into()))?
            .iter()
            .map(|(s, c)| Ok((fr_from_dec_str(as_str(c, "coeff")?)?, s.parse::<usize>().unwrap_or(0))))
            .collect()
    };
    for con in cons {
        let parts = as_arr(con, "constraint")?;
        a.push(lc(&parts[0])?);
        b.push(lc(&parts[1])?);
        c.push(lc(&parts[2])?);
    }
    let num_constraints = a.len();
    Ok(ConstraintMatrices {
        num_instance_variables: n_public + 1,
        num_witness_variables: n_vars - n_public - 1,
        num_constraints,
        a_num_non_zero: a.iter().map(|r| r.len()).sum(),
        b_num_non_zero: b.iter().map(|r| r.len()).sum(),
        c_num_non_zero: c.iter().map(|r| r.len()).sum(),
        a,
        b,
        c,
    })
}

/// `polsA`/`polsB` are indexed by *variable*: `pols[signal] = {constraint: coeff}`. Transpose
/// to arkworks' constraint-indexed matrices `a[constraint] = [(coeff, signal), ...]`.
fn build_matrices(
    pols_a: &Value,
    pols_b: &Value,
    n_vars: usize,
    n_public: usize,
) -> Result<ConstraintMatrices<Fr>> {
    let transpose = |pols: &Value, ctx: &str| -> Result<(Vec<Vec<(Fr, usize)>>, usize)> {
        let signals = as_arr(pols, ctx)?;
        let mut rows: Vec<Vec<(Fr, usize)>> = Vec::new();
        for (signal, m) in signals.iter().enumerate() {
            let obj = m
                .as_object()
                .ok_or_else(|| Error::Setup(format!("legacy pk: {ctx}[{signal}] not a map")))?;
            for (c_str, coeff) in obj {
                let c: usize = c_str
                    .parse()
                    .map_err(|_| Error::Setup(format!("legacy pk: bad constraint index {c_str}")))?;
                if c >= rows.len() {
                    rows.resize(c + 1, Vec::new());
                }
                rows[c].push((fr_from_dec_str(as_str(coeff, "coeff")?)?, signal));
            }
        }
        let n = rows.len();
        Ok((rows, n))
    };

    let (a, na) = transpose(pols_a, "polsA")?;
    let (b, nb) = transpose(pols_b, "polsB")?;
    // snarkjs `setup_groth` appends `nPublic+1` input-consistency rows to `polsA` at
    // `[nConstraints, nConstraints+nPublic]` (setup_groth.js §"add ... input_i*0=0"). Drop them:
    // arkworks' `ConstraintMatrices` holds only the real R1CS constraints, and `compute_h`
    // re-appends the instance rows itself (matching the `.bin`/circuit-constraints path).
    let total = na.max(nb);
    let num_constraints = total.saturating_sub(n_public + 1).max(nb);
    let mut a = a;
    let mut b = b;
    a.resize(num_constraints, Vec::new());
    b.resize(num_constraints, Vec::new());

    Ok(ConstraintMatrices {
        num_instance_variables: n_public + 1,
        num_witness_variables: n_vars - n_public - 1,
        num_constraints,
        a_num_non_zero: a.iter().map(|r| r.len()).sum(),
        b_num_non_zero: b.iter().map(|r| r.len()).sum(),
        c_num_non_zero: 0,
        a,
        b,
        c: vec![],
    })
}
