//! Proving via `ark-groth16` (§9, §10).

use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::setup::ProvingKey;

/// Generate a witness (§9) and a Groth16 proof, returning the Ethereum `bytes` blob (§6b).
///
/// Native mode only: the proof verifies against the *matching* VK from the same setup —
/// **not** against an unrelated deployed verifier (§9.2). Releases the GIL around
/// witness + MSM/pairing (§10). Seeds the proving RNG securely (§14).
///
/// ```python
/// proof: bytes = groth16py.prove(pk, wasm_path, r1cs_path, inputs)
/// ```
#[pyfunction]
pub fn prove(
    _py: Python<'_>,
    _pk: &ProvingKey,
    _wasm_path: &str,
    _r1cs_path: &str,
    _inputs: &Bound<'_, PyDict>,
) -> PyResult<Vec<u8>> {
    todo!("witness::generate + ark_groth16::create_random_proof -> eth bytes (§6b, §9)")
}
