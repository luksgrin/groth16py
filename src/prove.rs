//! Proving via `ark-groth16` (§9, §10).

use pyo3::prelude::*;

use crate::setup::ProvingKey;

/// Generate a witness (pure Rust, §9.1) and a Groth16 proof, returning the Ethereum `bytes`
/// blob (§6b).
///
/// Witness generation uses the circuit **graph** (circom-witnesscalc), not a `.wasm` — no
/// wasmer anywhere. The R1CS matrices are already carried inside `pk` (§8), so proving needs
/// only the graph + inputs. `inputs` is a general circom signal map (JSON at the boundary).
///
/// Native mode only: the proof verifies against the *matching* VK from the same setup —
/// **not** against an unrelated deployed verifier (§9.2). Releases the GIL around witness +
/// MSM/pairing (§10). Seeds the proving RNG securely (§14).
///
/// ```python
/// proof: bytes = groth16py.prove(pk, graph_path, inputs)
/// ```
#[pyfunction]
pub fn prove(
    _py: Python<'_>,
    _pk: &ProvingKey,
    _graph_path: &str,
    _inputs: &Bound<'_, pyo3::types::PyDict>,
) -> PyResult<Vec<u8>> {
    todo!("witness::generate(graph, inputs) + ark_groth16 prove over pk's matrices -> eth bytes (§6b, §9)")
}
