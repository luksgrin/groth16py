//! snarkjs proof JSON <-> Ethereum calldata.
//!
//! snarkjs, rapidsnark and groth16-zorch write a proof as `proof.json`
//! (`{"pi_a": G1, "pi_b": G2, "pi_c": G1, "protocol": "groth16", "curve": ...}`) plus
//! `public.json` (a JSON array of decimal strings). The verifiers groth16py emits take the proof
//! as Ethereum `bytes` (256 bytes on BN254 — EIP-197 words `A.x A.y B.x.c1 B.x.c0 B.y.c1 B.y.c0
//! C.x C.y`; 512 bytes on BLS12-381 — EIP-2537 `A || B || C`) and the public inputs as
//! `uint256[N]`. These functions convert between the two, validating every point (on curve, in
//! the subgroup) and every public input (`< r`) on the way, so a proof produced by an external
//! prover can be checked with `Verifier.verify` and submitted on-chain.

use num_bigint::BigUint;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde::{Deserialize, Serialize};

use crate::curve::{Curve, CurveSpec};
use crate::encoding::{scalar_from_biguint, scalar_from_dec_str};
use crate::error::{Error, Result};
use crate::with_curve;

#[derive(Deserialize)]
struct ProofIn {
    pi_a: Vec<String>,
    pi_b: Vec<Vec<String>>,
    pi_c: Vec<String>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    curve: Option<String>,
}

#[derive(Serialize)]
struct ProofOut {
    pi_a: Vec<String>,
    pi_b: Vec<Vec<String>>,
    pi_c: Vec<String>,
    protocol: &'static str,
    curve: &'static str,
}

/// The curve of a snarkjs proof: the explicit `curve` argument and/or the JSON's `"curve"`
/// field (they must agree); BN254 if neither is given.
fn resolve_curve(arg: Option<&str>, json: Option<&str>) -> Result<Curve> {
    let from_json = match json {
        Some(name) => Some(Curve::from_snarkjs_name(name).ok_or_else(|| {
            Error::Curve(format!("unsupported curve {name:?} in snarkjs proof JSON"))
        })?),
        None => None,
    };
    let from_arg = arg.map(Curve::parse).transpose()?;
    match (from_arg, from_json) {
        (Some(a), Some(j)) if a != j => Err(Error::Curve(format!(
            "curve={:?} but the proof JSON says {:?}",
            a.id(),
            json.unwrap_or_default()
        ))),
        (Some(c), _) | (None, Some(c)) => Ok(c),
        (None, None) => Ok(Curve::Bn254),
    }
}

/// Parse snarkjs `proof.json` + `public.json` into the Ethereum proof bytes for `E` and the
/// public inputs (each checked `< r`).
pub fn snarkjs_to_calldata_as<E: CurveSpec>(
    proof: &ProofJson,
    public_json: &str,
) -> Result<(Vec<u8>, Vec<BigUint>)> {
    let p = ark_groth16::Proof::<E> {
        a: E::g1_from_snarkjs(&proof.0.pi_a)?,
        b: E::g2_from_snarkjs(&proof.0.pi_b)?,
        c: E::g1_from_snarkjs(&proof.0.pi_c)?,
    };
    let decs: Vec<String> = serde_json::from_str(public_json)
        .map_err(|e| Error::Encoding(format!("invalid public signals JSON (expected an array of decimal strings): {e}")))?;
    let public = decs
        .iter()
        .map(|s| scalar_from_dec_str::<E::ScalarField>(s).map(Into::into))
        .collect::<Result<Vec<BigUint>>>()?;
    Ok((E::proof_to_bytes(&p), public))
}

/// A parsed (not yet curve-checked) snarkjs proof JSON.
pub struct ProofJson(ProofIn);

impl ProofJson {
    pub fn parse(proof_json: &str) -> Result<Self> {
        let p: ProofIn = serde_json::from_str(proof_json)
            .map_err(|e| Error::Encoding(format!("invalid snarkjs proof JSON: {e}")))?;
        if let Some(proto) = &p.protocol {
            if proto != "groth16" {
                return Err(Error::Encoding(format!(
                    "not a Groth16 proof (protocol {proto:?})"
                )));
            }
        }
        Ok(ProofJson(p))
    }
}

/// Encode Ethereum proof bytes + public inputs for `E` as snarkjs `proof.json` + `public.json`.
pub fn calldata_to_snarkjs_as<E: CurveSpec>(proof: &[u8], public: Vec<BigUint>) -> Result<(String, String)> {
    let p = E::proof_from_bytes(proof)?;
    let out = ProofOut {
        pi_a: E::g1_to_snarkjs(&p.a),
        pi_b: E::g2_to_snarkjs(&p.b),
        pi_c: E::g1_to_snarkjs(&p.c),
        protocol: "groth16",
        curve: E::CURVE.snarkjs_name(),
    };
    let public = public
        .into_iter()
        .map(|n| scalar_from_biguint::<E::ScalarField>(n.clone()).map(|_| n.to_string()))
        .collect::<Result<Vec<String>>>()?;
    let proof_json = serde_json::to_string(&out).map_err(|e| Error::Encoding(e.to_string()))?;
    let public_json = serde_json::to_string(&public).map_err(|e| Error::Encoding(e.to_string()))?;
    Ok((proof_json, public_json))
}

/// Convert a snarkjs-format proof (`proof.json` text) and its public signals (`public.json`
/// text) — as written by snarkjs, rapidsnark or groth16-zorch — into the Ethereum calldata
/// groth16py's verifiers take: `(proof_bytes, public_inputs)`, with `proof_bytes` 256 bytes on
/// BN254 and 512 bytes on BLS12-381, ready for `Verifier.verify(proof_bytes, public_inputs)`
/// or a `style="bytes"` verifier's `verifyProof(proof_bytes, public_inputs)`.
///
/// `curve` defaults to the proof JSON's `"curve"` field (`"bn128"` -> BN254, `"bls12381"` ->
/// BLS12-381), else BN254; if both are given they must agree. Points are checked (on curve, in
/// the subgroup) and public inputs must be `< r`, else `EncodingError`.
#[pyfunction]
#[pyo3(signature = (proof_json, public_json, curve = None))]
pub fn snarkjs_to_calldata<'py>(
    py: Python<'py>,
    proof_json: &str,
    public_json: &str,
    curve: Option<&str>,
) -> PyResult<(Bound<'py, PyBytes>, Vec<BigUint>)> {
    let proof = ProofJson::parse(proof_json)?;
    let curve = resolve_curve(curve, proof.0.curve.as_deref())?;
    let (bytes, public) = with_curve!(curve, E => snarkjs_to_calldata_as::<E>(&proof, public_json))?;
    Ok((PyBytes::new_bound(py, &bytes), public))
}

/// The reverse of [`snarkjs_to_calldata`]: Ethereum proof bytes (as returned by `prove`) and
/// integer public inputs -> `(proof_json, public_json)` strings in snarkjs format, accepted by
/// `snarkjs groth16 verify`, `groth16-zorch circom verify` and `Verifier.verify_snarkjs`.
#[pyfunction]
#[pyo3(signature = (proof, public_inputs, curve = "bn254"))]
pub fn calldata_to_snarkjs(proof: &[u8], public_inputs: Vec<BigUint>, curve: &str) -> PyResult<(String, String)> {
    let curve = Curve::parse(curve)?;
    Ok(with_curve!(curve, E => calldata_to_snarkjs_as::<E>(proof, public_inputs))?)
}
