//! Proving via `ark-groth16` (§9, §10).

use ark_ec::pairing::Pairing;
use ark_groth16::r1cs_to_qap::{LibsnarkReduction, R1CSToQAP};
use ark_groth16::Groth16;
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystem};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::circom_reduction::CircomReduction;
use crate::curve::{CurveScalar, CurveSpec};
use crate::error::{Error, Result};
use crate::r1cs::R1csCircuit;
use crate::setup::{AnyPk, PkData, ProvingKey, ProvingSource};
use crate::dispatch;

/// Create a Groth16 proof from a full witness assignment (index 0 == `1`) and return the
/// Ethereum `bytes` blob (§6b; 256 bytes on BN254, 512 bytes on BLS12-381). Pure Rust — no
/// witness calculator here (§9). The witness's field type selects the curve; it must match
/// the key's curve.
///
/// Native mode only: the proof verifies against the *matching* VK from the same setup —
/// **not** against an unrelated deployed verifier (§9.2). Seeds the proving RNG securely (§14).
pub fn prove_with_witness<F: CurveScalar>(pk: &ProvingKey, witness: Vec<F>) -> Result<Vec<u8>> {
    let data = F::Engine::pk_of(&pk.inner)
        .ok_or_else(|| crate::curve::mismatch("witness", F::Engine::CURVE, pk.curve()))?;
    prove_data::<F::Engine>(data, witness)
}

/// Prove with curve-specific key data (the generic core of every `prove*` entry point).
pub(crate) fn prove_data<E: CurveSpec>(pk: &PkData<E>, witness: Vec<E::ScalarField>) -> Result<Vec<u8>> {
    let proof = match &pk.source {
        // Keys from groth16py < 0.4: arkworks' libsnark reduction.
        ProvingSource::Native(r1cs) => prove_r1cs::<E, LibsnarkReduction>(&pk.pk, r1cs, witness)?,
        // Native keys since 0.4: the snarkjs/circom reduction they were generated with.
        ProvingSource::NativeCircom(r1cs) => prove_r1cs::<E, CircomReduction>(&pk.pk, r1cs, witness)?,
        // Imported ceremony CRS: prove with snarkjs's QAP reduction (§8).
        #[cfg(feature = "native")]
        ProvingSource::Ceremony { matrices, .. } => {
            crate::circom_reduction::prove_ceremony(&pk.pk, matrices, &witness)?
        }
        // Imported legacy websnark/snarkjs-0.1.x CRS (BN254): the g=7 websnark prover (§8).
        #[cfg(feature = "native")]
        ProvingSource::Legacy(matrices) => E::prove_legacy_crs(&pk.pk, matrices, &witness)?,
    };
    Ok(E::proof_to_bytes(&proof))
}

/// Prove a native key (R1CS synthesizer) with the QAP reduction `Q` its parameters were made for.
fn prove_r1cs<E: CurveSpec, Q: R1CSToQAP>(
    pk: &ark_groth16::ProvingKey<E>,
    r1cs: &crate::r1cs::R1cs<E::ScalarField>,
    witness: Vec<E::ScalarField>,
) -> Result<ark_groth16::Proof<E>> {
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
    // ark-groth16 only `debug_assert`s satisfiability, so a release build would turn a
    // bad witness (wrong secret, stale Merkle root, ...) into a proof that silently
    // fails to verify. Check it here and report it as a witness error instead.
    let cs = ConstraintSystem::<E::ScalarField>::new_ref();
    circuit
        .clone()
        .generate_constraints(cs.clone())
        .map_err(|e| Error::Witness(format!("constraint synthesis failed: {e}")))?;
    if let Some(unsatisfied) = cs
        .which_is_unsatisfied()
        .map_err(|e| Error::Witness(format!("constraint check failed: {e}")))?
    {
        return Err(Error::Witness(format!(
            "the inputs do not satisfy the circuit (first unsatisfied constraint: {unsatisfied})"
        )));
    }
    let mut rng = rand::thread_rng();
    Groth16::<E, Q>::create_random_proof_with_reduction(circuit, pk, &mut rng)
        .map_err(|e| Error::Setup(format!("proving failed: {e}")))
}

/// Prove from a precomputed witness file (`.wtns`, snarkjs/circom format), returning the
/// Ethereum `bytes` proof (§6b). Pure Rust, no WASM — the witness may be produced by any
/// tool. The `.wtns` prime must match the key's curve. Releases the GIL around the proof (§10).
#[pyfunction]
pub fn prove_wtns<'py>(py: Python<'py>, pk: &ProvingKey, wtns_path: &str) -> PyResult<Bound<'py, PyBytes>> {
    let bytes = std::fs::read(wtns_path)
        .map_err(|e| Error::Witness(format!("cannot read {wtns_path}: {e}")))?;
    let proof = py.allow_threads(|| {
        dispatch!(&pk.inner, AnyPk, data, E => {
            let witness = crate::witness::parse_wtns_as::<<E as Pairing>::ScalarField>(&bytes)?;
            prove_data::<E>(data, witness)
        })
    })?;
    Ok(PyBytes::new_bound(py, &proof))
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
    let flat = pydict_to_inputs(inputs)?;
    let bytes = py.allow_threads(|| -> crate::error::Result<Vec<u8>> {
        dispatch!(&pk.inner, AnyPk, data, E => {
            let wasm = data.wasm.as_ref().ok_or_else(|| {
                crate::error::Error::Witness(
                    "this ProvingKey has no witness calculator; use setup_circom(...) to enable prove(pk, inputs), or prove_wtns(pk, wtns_path)".into(),
                )
            })?;
            let witness = crate::wasm_witness::generate_as::<<E as Pairing>::ScalarField>(wasm, &flat)?;
            prove_data::<E>(data, witness)
        })
    })?;
    Ok(PyBytes::new_bound(py, &bytes))
}

/// Compute the witness in-process (the same `.wasm` + wasmi path as `prove(pk, inputs)`) and
/// write it to `wtns_path` as a snarkjs/circom `.wtns` (version 2, the key's scalar-field prime
/// in the header). Returns the public signals (outputs, then public inputs), i.e. what
/// snarkjs/groth16-zorch write to `public.json`.
///
/// With [`crate::zkey_export::export_zkey`], this is the input pair snarkjs, rapidsnark and
/// groth16-zorch prove from (`<prover> circuit.zkey witness.wtns proof.json public.json`).
/// Requires a key carrying the circuit's `.wasm` (`setup_circom`, or `import_zkey` with
/// `circom_path`). The inputs are checked against the circuit's constraints.
#[cfg(feature = "native")]
#[pyfunction]
pub fn generate_witness(
    py: Python<'_>,
    pk: &ProvingKey,
    inputs: &Bound<'_, pyo3::types::PyDict>,
    wtns_path: &str,
) -> PyResult<Vec<num_bigint::BigUint>> {
    let flat = pydict_to_inputs(inputs)?;
    let (bytes, public) = py.allow_threads(|| -> Result<(Vec<u8>, Vec<num_bigint::BigUint>)> {
        dispatch!(&pk.inner, AnyPk, data, E => {
            let wasm = data.wasm.as_ref().ok_or_else(|| {
                Error::Witness(
                    "this ProvingKey has no witness calculator; use setup_circom(...) or import_zkey(..., circom_path) to enable generate_witness".into(),
                )
            })?;
            let witness = crate::wasm_witness::generate_as::<<E as Pairing>::ScalarField>(wasm, &flat)?;
            check_witness::<E>(data, &witness)?;
            let n_public = data.pk.vk.gamma_abc_g1.len() - 1;
            let public = witness[1..=n_public].iter().map(|x| (*x).into()).collect();
            Ok((crate::witness::wtns_bytes(&witness), public))
        })
    })?;
    std::fs::write(wtns_path, bytes).map_err(|e| Error::Witness(format!("cannot write {wtns_path}: {e}")))?;
    Ok(public)
}

/// Reject a witness that does not satisfy the key's constraints (so a bad input surfaces here,
/// not as an invalid proof from an external prover).
#[cfg(feature = "native")]
fn check_witness<E: CurveSpec>(data: &PkData<E>, witness: &[E::ScalarField]) -> Result<()> {
    match &data.source {
        ProvingSource::Native(r1cs) | ProvingSource::NativeCircom(r1cs) => {
            if witness.len() != r1cs.num_wires {
                return Err(Error::Witness(format!(
                    "witness has {} wires, R1CS expects {}",
                    witness.len(),
                    r1cs.num_wires
                )));
            }
            let eval = |lc: &[(usize, E::ScalarField)]| -> E::ScalarField {
                lc.iter().map(|&(w, c)| witness[w] * c).sum()
            };
            for (i, con) in r1cs.constraints.iter().enumerate() {
                if eval(&con.a) * eval(&con.b) != eval(&con.c) {
                    return Err(Error::Witness(format!(
                        "the inputs do not satisfy the circuit (constraint {i} fails)"
                    )));
                }
            }
        }
        ProvingSource::Ceremony { .. } | ProvingSource::Legacy(_) => {
            // Imported keys carry only A and B; check the wire count against the CRS.
            if witness.len() != data.pk.a_query.len() {
                return Err(Error::Witness(format!(
                    "witness has {} wires, the key expects {}",
                    witness.len(),
                    data.pk.a_query.len()
                )));
            }
        }
    }
    Ok(())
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

/// Convert a Python input dict `{signal: int|str | nested lists}` into the JSON object the
/// circom-1 witness calculator expects — scalars as decimal strings, nesting preserved.
#[cfg(feature = "native")]
fn pydict_to_json_inputs(inputs: &Bound<'_, pyo3::types::PyDict>) -> PyResult<String> {
    use pyo3::types::{PyAnyMethods, PyDictMethods, PyListMethods};

    fn conv(v: &Bound<'_, pyo3::PyAny>) -> PyResult<serde_json::Value> {
        if let Ok(list) = v.downcast::<pyo3::types::PyList>() {
            let mut arr = Vec::with_capacity(list.len());
            for item in list.iter() {
                arr.push(conv(&item)?);
            }
            Ok(serde_json::Value::Array(arr))
        } else if let Ok(n) = v.extract::<num_bigint::BigInt>() {
            Ok(serde_json::Value::String(n.to_string()))
        } else if let Ok(s) = v.extract::<String>() {
            // Accept pre-stringified decimals; reject anything non-numeric.
            if s.trim_start_matches('-').chars().all(|c| c.is_ascii_digit()) && !s.is_empty() {
                Ok(serde_json::Value::String(s))
            } else {
                Err(crate::error::Error::Witness(format!("input value not a decimal integer: {s:?}")).into())
            }
        } else {
            Err(crate::error::Error::Witness(format!("input values must be ints or nested lists, got {v:?}")).into())
        }
    }

    let mut map = serde_json::Map::new();
    for (k, val) in inputs.iter() {
        let name: String = k
            .extract()
            .map_err(|_| crate::error::Error::Witness("input keys must be strings".into()))?;
        map.insert(name, conv(&val)?);
    }
    Ok(serde_json::Value::Object(map).to_string())
}

/// Generate a witness for a **legacy circom-1** circuit in-process (pure Rust, via `boa` — no
/// Node) and prove against a legacy CRS, returning the Ethereum `bytes` proof (§6b, §9.2, A2).
///
/// `circuit_json_path` is the compiled circom-1 circuit (e.g. Tornado's `withdraw.json`);
/// `inputs` maps each named input signal to an int (or nested lists of ints). Together with
/// `import_websnark_pk` / `import_snarkjs_pk`, this is the fully Node-free Tornado Mode-A path.
/// BN254 only (circom-1 has no other prime); a key on another curve raises `ValueError`.
#[cfg(feature = "native")]
#[pyfunction]
pub fn prove_legacy<'py>(
    py: Python<'py>,
    pk: &ProvingKey,
    circuit_json_path: &str,
    inputs: &Bound<'_, pyo3::types::PyDict>,
) -> PyResult<Bound<'py, PyBytes>> {
    crate::curve::require_bn254(pk.curve(), "prove_legacy")?;
    let circuit_json = std::fs::read_to_string(circuit_json_path)
        .map_err(|e| Error::Witness(format!("cannot read {circuit_json_path}: {e}")))?;
    let inputs_json = pydict_to_json_inputs(inputs)?;
    let bytes = py.allow_threads(|| -> Result<Vec<u8>> {
        let witness = crate::circom1::witness_from_circom1(&circuit_json, &inputs_json)?;
        prove_with_witness(pk, witness)
    })?;
    Ok(PyBytes::new_bound(py, &bytes))
}
