//! `groth16py` — arkworks-backed Python bindings for the Groth16 lifecycle over BLS12-381
//! (recommended) and BN254 (default, for existing deployments).
//!
//! This crate is *glue only* (§1.1): every cryptographic capability is delegated to an
//! existing arkworks / circom-compat crate (§4.1). The modules here handle encoding
//! conversions, the PyO3 boundary, and the Solidity verifier template.
//!
//! Module map (§4):
//!   - [`curve`]    — curve ids, the per-curve glue trait, dispatch macros
//!   - [`encoding`] — snarkjs / Ethereum <-> arkworks conversions for BN254 (§6)
//!   - [`bls12_381`] — EIP-2537 byte encoding + snarkjs codec for BLS12-381
//!   - [`vk`]       — VerifyingKey import/export/serialize (§5)
//!   - [`verify`]   — proof verification, WASM-free (§10)
//!   - [`r1cs`]     — pure-Rust circom `.r1cs` reader, no wasmer (§9.1)
//!   - [`witness`]  — witness generation via `circom-witnesscalc`, pure Rust (§9)
//!   - [`prove`]    — proving via `ark-groth16` (§9)
//!   - [`setup`]    — local single-party setup / ceremony import (§8)
//!   - [`solidity`] — Solidity verifier emitter (§7, BN254)
//!   - [`vyper`]    — Vyper verifier emitter (BN254 alt_bn128 / BLS12-381 EIP-2537)
//!   - [`zkey_export`] — snarkjs `.zkey` writer (for snarkjs / rapidsnark / groth16-zorch)
//!   - [`interop`]  — snarkjs proof JSON <-> Ethereum calldata conversion
//!   - [`circom_reduction`] — the snarkjs/circom QAP reduction (native setup + imported zkeys)

use pyo3::prelude::*;

pub mod bls12_381;
#[cfg(feature = "native")]
pub mod circom1;
#[cfg(feature = "native")]
pub mod circom1_compile;
pub mod circom_reduction;
#[cfg(feature = "native")]
pub mod compile;
pub mod curve;
pub mod encoding;
pub mod error;
pub mod interop;
#[cfg(feature = "native")]
pub mod legacy;
#[cfg(feature = "native")]
pub mod persist;
pub mod prove;
pub mod r1cs;
pub mod setup;
pub mod solidity;
pub mod vyper;
pub mod verify;
pub mod vk;
#[cfg(feature = "native")]
pub mod wasm_witness;
#[cfg(feature = "native")]
pub mod websnark;
pub mod witness;
pub mod zkey_export;
#[cfg(feature = "native")]
pub mod zkey;

/// The compiled extension module, imported by `python/groth16py/__init__.py` as
/// `groth16py._groth16py`.
#[pymodule]
fn _groth16py(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    // --- classes (§10) ---
    m.add_class::<vk::VerifyingKey>()?;
    m.add_class::<verify::Verifier>()?;
    m.add_class::<setup::ProvingKey>()?;

    // --- module-level functions (§10) ---
    m.add_function(wrap_pyfunction!(setup::setup, m)?)?;
    m.add_function(wrap_pyfunction!(curve::scalar_field, m)?)?;
    m.add(
        "SUPPORTED_CURVES",
        pyo3::types::PyTuple::new_bound(py, curve::Curve::ALL.iter().map(|c| c.id())),
    )?;
    m.add_function(wrap_pyfunction!(prove::prove_wtns, m)?)?;
    // Interop with snarkjs-compatible provers (snarkjs, rapidsnark, groth16-zorch).
    m.add_function(wrap_pyfunction!(zkey_export::export_zkey, m)?)?;
    m.add_function(wrap_pyfunction!(interop::snarkjs_to_calldata, m)?)?;
    m.add_function(wrap_pyfunction!(interop::calldata_to_snarkjs, m)?)?;
    // In-process circom compile + wasmi witness generation build only under the `native`
    // feature (§9.1): setup straight from .circom, and prove(pk, inputs).
    #[cfg(feature = "native")]
    {
        m.add_function(wrap_pyfunction!(setup::setup_circom, m)?)?;
        m.add_function(wrap_pyfunction!(setup::import_zkey, m)?)?;
        m.add_function(wrap_pyfunction!(setup::import_snarkjs_pk, m)?)?;
        m.add_function(wrap_pyfunction!(setup::import_websnark_pk, m)?)?;
        m.add_function(wrap_pyfunction!(prove::prove, m)?)?;
        m.add_function(wrap_pyfunction!(prove::generate_witness, m)?)?;
        m.add_function(wrap_pyfunction!(prove::prove_legacy, m)?)?;
        m.add_function(wrap_pyfunction!(circom1_compile::compile_legacy, m)?)?;
    }

    // --- exception types (§10) ---
    error::register_exceptions(py, m)?;

    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
