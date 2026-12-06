//! Proof verification — WASM-free (§9.1, §10).
//!
//! The entire verification path involves no witness generation, hence no WASM.

use ark_bn254::Bn254;
use ark_ec::pairing::Pairing;
use ark_groth16::{prepare_verifying_key, Groth16, PreparedVerifyingKey, Proof};
use num_bigint::BigUint;
use pyo3::prelude::*;
use serde::Deserialize;

use crate::curve::{Curve, CurveSpec};
use crate::encoding::{scalar_from_biguint, scalar_from_dec_str};
use crate::error::{Error, Result};
use crate::vk::{AnyVk, VerifyingKey};
use crate::{curve_enum, dispatch};

/// snarkjs `proof.json` shape (§5): `pi_a: G1`, `pi_b: G2`, `pi_c: G1`.
#[derive(Deserialize)]
struct SnarkjsProof {
    pi_a: Vec<String>,
    pi_b: Vec<Vec<String>>,
    pi_c: Vec<String>,
}

curve_enum!(
    /// A prepared verifying key on one of the supported curves.
    pub enum AnyPvk wraps PreparedVerifyingKey
);

/// Prepare a **BN254** [`VerifyingKey`] for repeated verification (the 0.2.x API).
///
/// # Panics
/// If the key is on another curve; use [`prepare_as`] instead.
pub fn prepare(vk: &VerifyingKey) -> PreparedVerifyingKey<Bn254> {
    prepare_as::<Bn254>(vk).expect("verify::prepare is BN254-only; use prepare_as::<E>()")
}

/// Prepare a [`VerifyingKey`] on curve `E`, or a curve-mismatch error.
pub fn prepare_as<E: CurveSpec>(vk: &VerifyingKey) -> Result<PreparedVerifyingKey<E>> {
    Ok(prepare_verifying_key(&vk.to_ark_as::<E>()?))
}

/// The pairing check (§7): pure Rust, no Python. Reused by the pyclass and by tests.
pub fn verify_core<E: Pairing>(
    pvk: &PreparedVerifyingKey<E>,
    proof: &Proof<E>,
    inputs: &[E::ScalarField],
) -> Result<bool> {
    Groth16::<E>::verify_proof(pvk, proof, inputs)
        .map_err(|e| Error::Verification(format!("verification failed: {e}")))
}

fn check_len(expected: usize, got: usize) -> Result<()> {
    if got != expected {
        return Err(Error::Verification(format!(
            "expected {expected} public inputs, got {got}"
        )));
    }
    Ok(())
}

/// Verify an Ethereum-`bytes` proof (§6b) against decimal-string public inputs — a
/// self-contained pure-Rust path for tests / embedding. Works on any curve (the proof layout
/// is the key's curve's: 256 bytes on BN254, 512 on BLS12-381).
pub fn verify_eth_bytes_dec(vk: &VerifyingKey, proof: &[u8], public_dec: &[String]) -> Result<bool> {
    dispatch!(&vk.inner, AnyVk, ark, E => {
        let pvk = prepare_verifying_key(ark);
        let proof = E::proof_from_bytes(proof)?;
        check_len(vk.n_public(), public_dec.len())?;
        let inputs = public_dec
            .iter()
            .map(|s| scalar_from_dec_str::<<E as Pairing>::ScalarField>(s))
            .collect::<Result<Vec<_>>>()?;
        verify_core(&pvk, &proof, &inputs)
    })
}

fn decode_bytes_with<E: CurveSpec>(
    proof: &[u8],
    inputs: Vec<BigUint>,
    n_public: usize,
) -> Result<(Proof<E>, Vec<E::ScalarField>)> {
    let proof = E::proof_from_bytes(proof)?;
    check_len(n_public, inputs.len())?;
    let inputs = inputs
        .into_iter()
        .map(scalar_from_biguint::<E::ScalarField>)
        .collect::<Result<Vec<_>>>()?;
    Ok((proof, inputs))
}

fn parse_snarkjs_with<E: CurveSpec>(
    proof_json: &str,
    public_json: &str,
    n_public: usize,
) -> Result<(Proof<E>, Vec<E::ScalarField>)> {
    let raw: SnarkjsProof = serde_json::from_str(proof_json)
        .map_err(|e| Error::Encoding(format!("invalid snarkjs proof JSON: {e}")))?;
    let proof = Proof::<E> {
        a: E::g1_from_snarkjs(&raw.pi_a)?,
        b: E::g2_from_snarkjs(&raw.pi_b)?,
        c: E::g1_from_snarkjs(&raw.pi_c)?,
    };
    let decs: Vec<String> = serde_json::from_str(public_json)
        .map_err(|e| Error::Encoding(format!("invalid public inputs JSON: {e}")))?;
    check_len(n_public, decs.len())?;
    let inputs = decs
        .iter()
        .map(|s| scalar_from_dec_str::<E::ScalarField>(s))
        .collect::<Result<Vec<_>>>()?;
    Ok((proof, inputs))
}

/// A prepared verifier over a [`VerifyingKey`] (holds a `PreparedVerifyingKey`, §10).
#[pyclass(module = "groth16py._groth16py")]
pub struct Verifier {
    pub(crate) pvk: AnyPvk,
    pub(crate) n_public: usize,
}

#[pymethods]
impl Verifier {
    /// Construct from a [`VerifyingKey`] — prepares the VK once for repeated verifies (§10).
    /// The verifier is on the key's curve.
    #[new]
    pub fn new(vk: &VerifyingKey) -> PyResult<Self> {
        let pvk = dispatch!(&vk.inner, AnyVk, ark, E => E::wrap_pvk(prepare_verifying_key(ark)));
        Ok(Verifier {
            pvk,
            n_public: vk.n_public(),
        })
    }

    /// The curve id of the underlying key: `"bn254"` or `"bls12-381"`.
    #[getter(curve)]
    pub fn curve_id(&self) -> &'static str {
        self.curve().id()
    }

    /// Verify a proof in the Ethereum `bytes` layout against integer public inputs (§6b, §10).
    ///
    /// The layout is the key's curve's: 256 bytes (BN254, EIP-197 words) or 512 bytes
    /// (BLS12-381, `A || B || C` in EIP-2537 encoding). Malformed proofs (wrong length,
    /// coordinates out of range, points off-curve or outside the subgroup) raise
    /// `EncodingError`. Rejects any public input `>= r` (§6 field bound) and a wrong number of
    /// inputs. Releases the GIL around the pairing (§10).
    pub fn verify(&self, py: Python<'_>, proof: &[u8], public_inputs: Vec<BigUint>) -> PyResult<bool> {
        let n = self.n_public;
        let ok = dispatch!(&self.pvk, AnyPvk, pvk, E => {
            let (proof, inputs) = decode_bytes_with::<E>(proof, public_inputs, n)?;
            py.allow_threads(|| verify_core(pvk, &proof, &inputs))?
        });
        Ok(ok)
    }

    /// Verify a proof + public inputs given as snarkjs JSON strings (§10).
    ///
    /// `public_json` is a JSON array of decimal strings (snarkjs `public.json`).
    pub fn verify_snarkjs(&self, py: Python<'_>, proof_json: &str, public_json: &str) -> PyResult<bool> {
        let n = self.n_public;
        let ok = dispatch!(&self.pvk, AnyPvk, pvk, E => {
            let (proof, inputs) = parse_snarkjs_with::<E>(proof_json, public_json, n)?;
            py.allow_threads(|| verify_core(pvk, &proof, &inputs))?
        });
        Ok(ok)
    }

    fn __repr__(&self) -> String {
        format!("Verifier(curve={:?}, n_public={})", self.curve().id(), self.n_public)
    }
}

impl Verifier {
    /// The curve of the underlying key.
    pub fn curve(&self) -> Curve {
        self.pvk.curve()
    }
}
