//! Proving via `ark-groth16` (§9, §10).

use ark_bn254::{Bn254, Fr};
use ark_groth16::Groth16;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::encoding::proof_to_eth_bytes;
use crate::error::{Error, Result};
use crate::r1cs::R1csCircuit;
use crate::setup::ProvingKey;

/// Create a Groth16 proof from a full witness assignment (index 0 == `1`) and return the
/// Ethereum `bytes` blob (§6b). Pure Rust — no witness calculator here (§9).
///
/// Native mode only: the proof verifies against the *matching* VK from the same setup —
/// **not** against an unrelated deployed verifier (§9.2). Seeds the proving RNG securely (§14).
pub fn prove_with_witness(pk: &ProvingKey, witness: Vec<Fr>) -> Result<Vec<u8>> {
    if witness.len() != pk.r1cs.num_wires {
        return Err(Error::Setup(format!(
            "witness has {} wires, R1CS expects {}",
            witness.len(),
            pk.r1cs.num_wires
        )));
    }
    let circuit = R1csCircuit {
        r1cs: pk.r1cs.clone(),
        witness: Some(witness),
    };
    let mut rng = rand::thread_rng();
    let proof = Groth16::<Bn254>::create_random_proof_with_reduction(circuit, &pk.pk, &mut rng)
        .map_err(|e| Error::Setup(format!("proving failed: {e}")))?;
    Ok(proof_to_eth_bytes(&proof.a, &proof.b, &proof.c))
}

/// Prove from a precomputed witness file (`.wtns`, snarkjs/circom format), returning the
/// Ethereum `bytes` proof (§6b). Pure Rust, no WASM — the witness may be produced by any
/// tool. Releases the GIL around the proof (§10).
#[pyfunction]
pub fn prove_wtns<'py>(py: Python<'py>, pk: &ProvingKey, wtns_path: &str) -> PyResult<Bound<'py, PyBytes>> {
    let witness = crate::witness::read_wtns(wtns_path)?;
    let bytes = py.allow_threads(|| prove_with_witness(pk, witness))?;
    Ok(PyBytes::new_bound(py, &bytes))
}

/// Generate a witness in-process (pure-Rust circom-witnesscalc graph, §9.1) and prove,
/// returning the Ethereum `bytes` blob (§6b). Requires the `native` feature.
///
/// ```python
/// proof: bytes = groth16py.prove(pk, graph_path, inputs)
/// ```
#[cfg(feature = "native")]
#[pyfunction]
pub fn prove<'py>(
    py: Python<'py>,
    pk: &ProvingKey,
    graph_path: &str,
    inputs: &Bound<'_, pyo3::types::PyDict>,
) -> PyResult<Bound<'py, PyBytes>> {
    let inputs_json = crate::witness::pydict_to_inputs_json(inputs)?;
    let witness = crate::witness::witness_from_graph(graph_path, &inputs_json)?;
    let bytes = py.allow_threads(|| prove_with_witness(pk, witness))?;
    Ok(PyBytes::new_bound(py, &bytes))
}
