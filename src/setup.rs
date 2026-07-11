//! Setup: local single-party parameter generation + ceremony import (§8, §10).

use pyo3::prelude::*;

use crate::vk::VerifyingKey;

/// A Groth16 proving key, opaque across the FFI (§4, §10).
///
/// Holds the `ark_groth16::ProvingKey<Bn254>` **and** the R1CS constraint matrices
/// ([`crate::r1cs::R1cs`]) needed to synthesize the constraint system around a witness at
/// prove time — so proving needs only this key plus a witness, never the `.r1cs` again.
#[pyclass(module = "groth16py._groth16py")]
pub struct ProvingKey {
    #[allow(dead_code)]
    pub(crate) inner: (), // placeholder for (ark_groth16::ProvingKey<Bn254>, r1cs::R1cs)
}

/// Native single-party Groth16 setup over a modern circom `.r1cs` (§8).
///
/// **UNSAFE FOR PRODUCTION FUNDS** — single-party setup leaks toxic waste (§8, §14).
/// Import ceremony output for real deployments. Requires a modern `.r1cs` (read purely in
/// Rust via [`crate::r1cs`], no wasmer); legacy `withdraw.json` is unsupported (§8).
///
/// Returns `(ProvingKey, VerifyingKey)`. Seeds the RNG from a secure source (§14).
#[pyfunction]
pub fn setup(_py: Python<'_>, _r1cs_path: &str) -> PyResult<(ProvingKey, VerifyingKey)> {
    todo!("r1cs::read_r1cs -> ark_groth16 param generation (§8)")
}
