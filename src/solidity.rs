//! Solidity verifier emitter (§7).
//!
//! Template substitution of VK constants into the standard snarkjs/websnark verifier
//! pattern — **not** a reimplementation of anything (§1.1, §7). The emitted contract must
//! be functionally identical to this repo's `contracts/Verifier.sol`:
//!
//!   - `verifyProof(bytes memory proof, uint256[N] memory input) public view returns (bool)`
//!   - decode `proof` as `uint256[8]` per the §6b layout
//!   - embed `alfa1`(G1), `beta2`/`gamma2`/`delta2`(G2), `IC[N+1]`(G1) as decimal literals
//!   - `vk_x = IC[0] + Σ input[i]·IC[i+1]`
//!   - `e(-A,B)·e(alfa1,beta2)·e(vk_x,gamma2)·e(C,delta2) == 1` via `alt_bn128` precompiles
//!   - include the `SNARK_SCALAR_FIELD` input guard
//!
//! Acceptance (§7, §11.2): regenerate from `withdraw_verification_key.json` and match the
//! 31 embedded constants of `contracts/Verifier.sol` exactly.

use crate::error::Result;
use crate::vk::VerifyingKey;

/// The verifier template with `{{PLACEHOLDER}}` slots. Kept as an embedded asset so the
/// pairing/negate-A ordering matches `contracts/Verifier.sol` byte-for-byte (§16).
const TEMPLATE: &str = include_str!("../templates/verifier.sol.tmpl");

/// Render a Solidity verifier for `vk` (§7).
pub fn render(_vk: &VerifyingKey, _pragma: &str, _contract_name: &str) -> Result<String> {
    let _ = TEMPLATE;
    todo!("substitute pragma, contract_name, nPublic, and VK decimal constants into TEMPLATE (§7)")
}
