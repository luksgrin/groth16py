//! R1CS ingestion — pure Rust, no wasmer (§9.1).
//!
//! Parses circom's documented `.r1cs` binary format (magic `r1cs`, section-based:
//! header, constraints, wire-to-label map) into arkworks-friendly constraint matrices.
//! This is file-format *glue*, not cryptography (§1.1) — deliberately independent of
//! `ark-circom` so no WASM runtime is pulled in.
//!
//! Used by [`crate::setup`] (parameter generation) and [`crate::prove`] (constraint
//! synthesis around a precomputed witness).

use ark_bn254::Fr;

use crate::error::Result;

/// Constraint matrices `(A, B, C)` plus wire counts, in arkworks index order.
///
/// Each constraint is `⟨A_i, w⟩ · ⟨B_i, w⟩ = ⟨C_i, w⟩`; entries are `(wire_index, coeff)`.
pub struct R1cs {
    pub num_inputs: usize,       // 1 (constant) + num_pub + num_priv_input
    pub num_public: usize,       // nPublic (drives the emitted verifier's array sizes)
    pub num_aux: usize,
    pub constraints: Vec<Constraint>,
}

/// One R1CS constraint as three sparse rows.
pub struct Constraint {
    pub a: Vec<(usize, Fr)>,
    pub b: Vec<(usize, Fr)>,
    pub c: Vec<(usize, Fr)>,
}

/// Read and parse a circom `.r1cs` file (§9.1).
pub fn read_r1cs(_path: &str) -> Result<R1cs> {
    todo!("parse circom .r1cs binary sections -> R1cs (pure Rust, §9.1)")
}
