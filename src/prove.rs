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
    let proof = match &pk.source {
        crate::setup::ProvingSource::Native(r1cs) => {
            if witness.len() != r1cs.num_wires {
                return Err(Error::Setup(format!(
                    "witness has {} wires, R1CS expects {}",
                    witness.len(),
                    r1cs.num_wires
                )));
            }
            let circuit = R1csCircuit {
                r1cs: r1cs.clone(),
                witness: Some(witness),
            };
            let mut rng = rand::thread_rng();
            Groth16::<Bn254>::create_random_proof_with_reduction(circuit, &pk.pk, &mut rng)
                .map_err(|e| Error::Setup(format!("proving failed: {e}")))?
        }
        // Imported ceremony CRS: prove with snarkjs's QAP reduction (§8).
        #[cfg(feature = "native")]
        crate::setup::ProvingSource::Ceremony(matrices) => {
            crate::circom_reduction::prove_ceremony(&pk.pk, matrices, &witness)?
        }
        // Imported legacy websnark/snarkjs-0.1.x CRS. `WebsnarkReduction` (the top-N-of-A·B H
        // construction, no input rows) is implemented, but the resulting proof does not yet
        // verify against the deployed verifier — a subtler QAP convention (the exact `hExps`
        // Z(τ) factor / coset) remains. Fail honestly rather than return an invalid proof; the
        // import itself is validated for verification and VK/Solidity export (WIP).
        #[cfg(feature = "native")]
        crate::setup::ProvingSource::Legacy(_matrices) => {
            // crate::circom_reduction::prove_legacy(&pk.pk, _matrices, &witness) is implemented
            // but does not yet verify; keep it for the ongoing reduction work.
            return Err(Error::Setup(
                "legacy websnark proving is not yet verifying: the websnark QAP reduction is \
                 implemented but a QAP-convention detail (hExps Z(τ) factor / coset) still \
                 differs. The imported key is validated for verification and VK/Solidity export."
                    .into(),
            ));
        }
    };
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

/// Generate the witness in-process by running the circuit's `.wasm` under wasmi (§9.1), then
/// prove — returning the Ethereum `bytes` blob (§6b). Requires the `native` feature and a
/// `ProvingKey` from `setup_circom` (which carries the `.wasm`).
///
/// `inputs` maps each circom input signal to an int or a (possibly nested) list of ints.
///
/// ```python
/// pk, vk = groth16py.setup_circom("circuit.circom")
/// proof: bytes = groth16py.prove(pk, {"a": 3, "b": 4})
/// ```
#[cfg(feature = "native")]
#[pyfunction]
pub fn prove<'py>(
    py: Python<'py>,
    pk: &ProvingKey,
    inputs: &Bound<'_, pyo3::types::PyDict>,
) -> PyResult<Bound<'py, PyBytes>> {
    let wasm = pk.wasm.as_ref().ok_or_else(|| {
        crate::error::Error::Witness(
            "this ProvingKey has no witness calculator; use setup_circom(...) to enable prove(pk, inputs), or prove_wtns(pk, wtns_path)".into(),
        )
    })?;
    let flat = pydict_to_inputs(inputs)?;
    let bytes = py.allow_threads(|| -> crate::error::Result<Vec<u8>> {
        let witness = crate::wasm_witness::generate(wasm, &flat)?;
        prove_with_witness(pk, witness)
    })?;
    Ok(PyBytes::new_bound(py, &bytes))
}

/// Flatten a Python input dict `{signal: int | [int, ...] | [[...], ...]}` into
/// `[(name, [values...])]` in row-major order — the shape the witness calculator wants.
#[cfg(feature = "native")]
fn pydict_to_inputs(inputs: &Bound<'_, pyo3::types::PyDict>) -> PyResult<crate::wasm_witness::Inputs> {
    use pyo3::types::{PyAnyMethods, PyDictMethods, PyListMethods};

    fn flatten(v: &Bound<'_, pyo3::PyAny>, out: &mut Vec<num_bigint::BigUint>) -> PyResult<()> {
        if let Ok(list) = v.downcast::<pyo3::types::PyList>() {
            for item in list.iter() {
                flatten(&item, out)?;
            }
            Ok(())
        } else {
            out.push(v.extract::<num_bigint::BigUint>().map_err(|_| {
                crate::error::Error::Witness(format!("input values must be non-negative ints, got {v:?}"))
            })?);
            Ok(())
        }
    }

    let mut flat = Vec::with_capacity(inputs.len());
    for (k, val) in inputs.iter() {
        let name: String = k
            .extract()
            .map_err(|_| crate::error::Error::Witness("input keys must be strings".into()))?;
        let mut values = Vec::new();
        flatten(&val, &mut values)?;
        flat.push((name, values));
    }
    Ok(flat)
}
