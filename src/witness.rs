//! Witness generation — PURE RUST, NO WASMER (§9.1).
//!
//! Delegated to `circom-witnesscalc` (iden3): it evaluates a **precompiled circuit graph**
//! in pure Rust to produce the witness assignment `Vec<Fr>`. No bespoke witness calculator
//! (§1.1), and — unlike `ark-circom` — no embedded WASM runtime. This is the crate-based
//! WASM-free path (§9.1 option 2), now the default per the pure-Rust requirement.
//!
//! The graph artifact (a `.bin`) is produced at build time from the circom compiler output
//! by circom-witnesscalc's `build-circuit` tool — analogous to the `.wasm`, but consumed by
//! a pure-Rust evaluator instead of a WASM runtime. This module never touches wasmer.

use ark_bn254::Fr;

use crate::error::Result;

/// A full witness assignment (`Vec<Fr>`, index 0 == the constant wire `1`).
pub struct Witness {
    pub full_assignment: Vec<Fr>,
}

/// Evaluate the circuit graph over a general circom input map to produce the witness (§9).
///
/// `inputs` is an arbitrary signal→values map (JSON at the FFI boundary), e.g. for the
/// tornado withdraw circuit `{root, nullifierHash, recipient, relayer, fee, refund,
/// nullifier, secret, pathElements[], pathIndices[]}` — but the library imposes no circuit
/// schema; any circom circuit's inputs are accepted.
pub fn generate(_graph_path: &str, _inputs_json: &str) -> Result<Witness> {
    todo!("circom_witnesscalc::calc_witness(inputs, graph) -> Witness (pure Rust, §9.1)")
}
