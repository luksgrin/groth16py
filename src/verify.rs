//! Proof verification — WASM-free (§9.1, §10).
//!
//! The entire verification path involves no witness generation, hence no WASM.

use ark_groth16::PreparedVerifyingKey;
use pyo3::prelude::*;

use crate::vk::VerifyingKey;

/// A prepared verifier over a [`VerifyingKey`] (holds a `PreparedVerifyingKey`, §10).
#[pyclass(module = "groth16py._groth16py")]
pub struct Verifier {
    #[allow(dead_code)]
    pub(crate) pvk: PreparedVerifyingKey<ark_bn254::Bn254>,
    pub(crate) n_public: usize,
}

#[pymethods]
impl Verifier {
    /// Construct from a [`VerifyingKey`] — prepares the VK once for repeated verifies (§10).
    #[new]
    pub fn new(_vk: &VerifyingKey) -> PyResult<Self> {
        todo!("prepare_verifying_key(vk.to_ark()) -> Verifier (§10)")
    }

    /// Verify a proof in the Ethereum `bytes` layout against integer public inputs (§6b, §10).
    ///
    /// Rejects any public input `>= r` (§6 field bound). Releases the GIL around the
    /// pairing (§10).
    pub fn verify(&self, _py: Python<'_>, _proof: &[u8], _public_inputs: Vec<PyObject>) -> PyResult<bool> {
        let _ = self.n_public;
        todo!("decode eth proof + inputs -> verify_proof, GIL released (§6, §10)")
    }

    /// Verify a proof + public inputs given as snarkjs JSON strings (§10).
    pub fn verify_snarkjs(&self, _py: Python<'_>, _proof_json: &str, _public_json: &str) -> PyResult<bool> {
        todo!("parse snarkjs proof/public JSON -> verify_proof (§6, §10)")
    }
}
