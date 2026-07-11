//! Proof verification — WASM-free (§9.1, §10).
//!
//! The entire verification path involves no witness generation, hence no WASM.

use ark_bn254::{Bn254, Fr};
use ark_groth16::{prepare_verifying_key, Groth16, PreparedVerifyingKey, Proof};
use num_bigint::BigUint;
use pyo3::prelude::*;
use serde::Deserialize;

use crate::encoding::{fr_from_biguint, fr_from_dec_str, g1_from_snarkjs, g2_from_snarkjs, proof_from_eth_bytes};
use crate::error::{Error, Result};
use crate::vk::VerifyingKey;

/// snarkjs `proof.json` shape (§5): `pi_a: G1`, `pi_b: G2`, `pi_c: G1`.
#[derive(Deserialize)]
struct SnarkjsProof {
    pi_a: Vec<String>,
    pi_b: Vec<Vec<String>>,
    pi_c: Vec<String>,
}

/// Prepare a [`VerifyingKey`] for repeated verification (§10).
pub fn prepare(vk: &VerifyingKey) -> PreparedVerifyingKey<Bn254> {
    prepare_verifying_key(&vk.to_ark())
}

/// The pairing check (§7): pure Rust, no Python. Reused by the pyclass and by tests.
pub fn verify_core(pvk: &PreparedVerifyingKey<Bn254>, proof: &Proof<Bn254>, inputs: &[Fr]) -> Result<bool> {
    Groth16::<Bn254>::verify_proof(pvk, proof, inputs)
        .map_err(|e| Error::Verification(format!("verification failed: {e}")))
}

/// Verify an Ethereum-`bytes` proof (§6b) against decimal-string public inputs — a
/// self-contained pure-Rust path for tests / embedding.
pub fn verify_eth_bytes_dec(vk: &VerifyingKey, proof: &[u8], public_dec: &[String]) -> Result<bool> {
    let pvk = prepare(vk);
    let (a, b, c) = proof_from_eth_bytes(proof)?;
    if public_dec.len() != vk.n_public() {
        return Err(Error::Verification(format!(
            "expected {} public inputs, got {}",
            vk.n_public(),
            public_dec.len()
        )));
    }
    let inputs = public_dec
        .iter()
        .map(|s| fr_from_dec_str(s))
        .collect::<Result<Vec<_>>>()?;
    verify_core(&pvk, &Proof::<Bn254> { a, b, c }, &inputs)
}

/// A prepared verifier over a [`VerifyingKey`] (holds a `PreparedVerifyingKey`, §10).
#[pyclass(module = "groth16py._groth16py")]
pub struct Verifier {
    pub(crate) pvk: PreparedVerifyingKey<Bn254>,
    pub(crate) n_public: usize,
}

#[pymethods]
impl Verifier {
    /// Construct from a [`VerifyingKey`] — prepares the VK once for repeated verifies (§10).
    #[new]
    pub fn new(vk: &VerifyingKey) -> PyResult<Self> {
        Ok(Verifier {
            pvk: prepare(vk),
            n_public: vk.n_public(),
        })
    }

    /// Verify a proof in the Ethereum `bytes` layout against integer public inputs (§6b, §10).
    ///
    /// Rejects any public input `>= r` (§6 field bound) and a wrong number of inputs.
    /// Releases the GIL around the pairing (§10).
    pub fn verify(&self, py: Python<'_>, proof: &[u8], public_inputs: Vec<BigUint>) -> PyResult<bool> {
        let (a, b, c) = proof_from_eth_bytes(proof)?;
        self.check_len(public_inputs.len())?;
        let inputs = public_inputs
            .into_iter()
            .map(fr_from_biguint)
            .collect::<Result<Vec<_>>>()?;
        let proof = Proof::<Bn254> { a, b, c };
        let ok = py.allow_threads(|| verify_core(&self.pvk, &proof, &inputs))?;
        Ok(ok)
    }

    /// Verify a proof + public inputs given as snarkjs JSON strings (§10).
    ///
    /// `public_json` is a JSON array of decimal strings (snarkjs `public.json`).
    pub fn verify_snarkjs(&self, py: Python<'_>, proof_json: &str, public_json: &str) -> PyResult<bool> {
        let raw: SnarkjsProof = serde_json::from_str(proof_json)
            .map_err(|e| Error::Encoding(format!("invalid snarkjs proof JSON: {e}")))?;
        let proof = Proof::<Bn254> {
            a: g1_from_snarkjs(&raw.pi_a)?,
            b: g2_from_snarkjs(&raw.pi_b)?,
            c: g1_from_snarkjs(&raw.pi_c)?,
        };

        let decs: Vec<String> = serde_json::from_str(public_json)
            .map_err(|e| Error::Encoding(format!("invalid public inputs JSON: {e}")))?;
        self.check_len(decs.len())?;
        let inputs = decs
            .iter()
            .map(|s| fr_from_dec_str(s))
            .collect::<Result<Vec<_>>>()?;
        let ok = py.allow_threads(|| verify_core(&self.pvk, &proof, &inputs))?;
        Ok(ok)
    }
}

impl Verifier {
    fn check_len(&self, got: usize) -> Result<()> {
        if got != self.n_public {
            return Err(Error::Verification(format!(
                "expected {} public inputs, got {}",
                self.n_public, got
            )));
        }
        Ok(())
    }
}
