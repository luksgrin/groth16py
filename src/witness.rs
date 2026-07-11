//! Witness generation via `ark-circom` (§9).
//!
//! Delegated entirely to `ark-circom`'s `CircomBuilder`/`CircomConfig`, which loads the
//! circuit `.wasm` + `.r1cs` and runs circom's compiled witness calculator. No bespoke
//! witness calculator (§1.1, §9). This is the *only* place WASM enters (§9.1).

use crate::error::Result;

/// Input map for the withdraw circuit (§9):
/// `{root, nullifierHash, recipient, relayer, fee, refund, nullifier, secret,
///   pathElements[], pathIndices[]}`.
///
/// Generic over any circom input map; values are big integers (decimal strings at the
/// FFI boundary).
pub struct Witness {
    #[allow(dead_code)]
    pub(crate) full_assignment: Vec<()>, // placeholder for Vec<Fr>
}

/// Load `.wasm` + `.r1cs`, feed the input map, and run circom's witness calculator (§9).
pub fn generate(_wasm_path: &str, _r1cs_path: &str, _inputs: &[(String, Vec<String>)]) -> Result<Witness> {
    todo!("ark-circom CircomBuilder: push_inputs, build, extract witness (§9)")
}
