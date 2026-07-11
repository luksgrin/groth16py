//! Setup: local single-party parameter generation + ceremony import (§8, §10).

use ark_bn254::Bn254;
use ark_groth16::{Groth16, ProvingKey as ArkProvingKey};
use pyo3::prelude::*;

use crate::error::{Error, Result};
use crate::r1cs::{read_r1cs, R1cs, R1csCircuit};
use crate::vk::VerifyingKey;

/// A Groth16 proving key, opaque across the FFI (§4, §10).
///
/// Holds the `ark_groth16::ProvingKey<Bn254>` **and** the R1CS ([`R1cs`]) so proving can
/// synthesize the constraint system around a witness without re-reading the `.r1cs` (§9).
/// When produced by `setup_circom`, it also carries the circuit's `.wasm` witness calculator
/// so `prove(pk, inputs)` needs nothing else.
#[pyclass(module = "groth16py._groth16py")]
pub struct ProvingKey {
    pub(crate) pk: ArkProvingKey<Bn254>,
    pub(crate) r1cs: R1cs,
    pub(crate) wasm: Option<Vec<u8>>,
}

/// Native single-party Groth16 setup over an in-memory [`R1cs`] (§8). Pure Rust.
pub fn setup_from_r1cs(r1cs: R1cs) -> Result<(ProvingKey, VerifyingKey)> {
    setup_inner(r1cs, None)
}

fn setup_inner(r1cs: R1cs, wasm: Option<Vec<u8>>) -> Result<(ProvingKey, VerifyingKey)> {
    let circuit = R1csCircuit {
        r1cs: r1cs.clone(),
        witness: None,
    };
    // Secure RNG per §14 — never a fixed seed.
    let mut rng = rand::thread_rng();
    let pk = Groth16::<Bn254>::generate_random_parameters_with_reduction(circuit, &mut rng)
        .map_err(|e| Error::Setup(format!("parameter generation failed: {e}")))?;
    let vk = VerifyingKey::from_ark(&pk.vk);
    Ok((ProvingKey { pk, r1cs, wasm }, vk))
}

/// Native single-party Groth16 setup over a modern circom `.r1cs` (§8).
///
/// **UNSAFE FOR PRODUCTION FUNDS** — single-party setup leaks toxic waste (§8, §14).
/// Import ceremony output for real deployments. Requires a modern `.r1cs` (read purely in
/// Rust via [`crate::r1cs`], no wasmer); legacy `withdraw.json` is unsupported (§8).
///
/// Returns `(ProvingKey, VerifyingKey)`. Seeds the RNG from a secure source (§14).
#[pyfunction]
pub fn setup(py: Python<'_>, r1cs_path: &str) -> PyResult<(ProvingKey, VerifyingKey)> {
    let r1cs = read_r1cs(r1cs_path)?;
    Ok(py.allow_threads(|| setup_from_r1cs(r1cs))?)
}

/// In-process setup straight from a `.circom` source (§8, `native` feature).
///
/// Compiles the circuit (circom compiler crates) to `.r1cs` + `.wasm`, generates the Groth16
/// parameters from the R1CS, and stores the `.wasm` in the returned `ProvingKey` so
/// `prove(pk, inputs)` can compute the witness in-process. Same single-party / toxic-waste
/// caveat as `setup` (§8, §14). `link_libraries` are `-l` include dirs (e.g. circomlib).
#[cfg(feature = "native")]
#[pyfunction]
#[pyo3(signature = (circom_path, link_libraries = Vec::new()))]
pub fn setup_circom(
    py: Python<'_>,
    circom_path: &str,
    link_libraries: Vec<String>,
) -> PyResult<(ProvingKey, VerifyingKey)> {
    let links = link_libraries.into_iter().map(std::path::PathBuf::from).collect();
    let compiled = crate::compile::compile(circom_path, links)?;
    Ok(py.allow_threads(|| -> Result<_> {
        let r1cs = crate::r1cs::parse_r1cs(&compiled.r1cs)?;
        setup_inner(r1cs, Some(compiled.wasm))
    })?)
}
