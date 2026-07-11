//! Solidity verifier emitter (§7).
//!
//! Template substitution of VK constants into a standard verifier template — **not** a
//! reimplementation of anything (§1.1, §7). Fully **general** over any BN254 Groth16 VK:
//! the number of public inputs, the IC length, and the VK constants are all parameterized.
//!
//! Two ABI styles are supported:
//!   - [`Style::Bytes`]   — websnark / tornado `verifyProof(bytes, uint256[N])`, decoding
//!                          `uint256[8]` with the §6b Fp2 word order. Rendering this with
//!                          `nPublic = 6` and the withdraw VK reproduces
//!                          `tests/fixtures/Verifier.sol` exactly (§11.2).
//!   - [`Style::Snarkjs`] — canonical `verifyProof(uint[2], uint[2][2], uint[2], uint[N])`,
//!                          matching `snarkjs zkey export solidityverifier`. General default
//!                          for fresh deployments.

use crate::error::{Error, Result};
use crate::vk::VerifyingKey;

const TEMPLATE_BYTES: &str = include_str!("../templates/verifier_bytes.sol.tmpl");
const TEMPLATE_SNARKJS: &str = include_str!("../templates/verifier_snarkjs.sol.tmpl");

/// Solidity verifier ABI style (§7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// websnark / tornado `verifyProof(bytes, uint256[N])` (compat / no-redeploy).
    Bytes,
    /// canonical snarkjs `verifyProof(uint[2], uint[2][2], uint[2], uint[N])` (general default).
    Snarkjs,
}

impl Style {
    /// Parse the Python-facing style string (`"bytes"` | `"snarkjs"`).
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "bytes" => Ok(Style::Bytes),
            "snarkjs" => Ok(Style::Snarkjs),
            other => Err(Error::Encoding(format!(
                "unknown solidity style {other:?}; expected \"snarkjs\" or \"bytes\""
            ))),
        }
    }
}

/// Render a Solidity verifier for `vk` in the requested `style` (§7).
pub fn render(vk: &VerifyingKey, pragma: &str, contract_name: &str, style: Style) -> Result<String> {
    let _ = (vk, pragma, contract_name);
    match style {
        Style::Bytes => render_bytes(vk, pragma, contract_name),
        Style::Snarkjs => render_snarkjs(vk, pragma, contract_name),
    }
}

/// Render the websnark/`bytes` verifier (§7, §11.2 exact-repro path).
fn render_bytes(_vk: &VerifyingKey, _pragma: &str, _contract_name: &str) -> Result<String> {
    let _ = TEMPLATE_BYTES;
    // TODO(M3): substitute {{PRAGMA}}, {{CONTRACT_NAME}}, {{N_PUBLIC}}, {{IC_LEN}}=nPublic+1,
    // and generate {{VK_ASSIGNMENTS}} (the verifyingKey() body: alfa1/beta2/gamma2/delta2 +
    // IC[0..=nPublic]) as decimal literals with matching indentation, so nPublic=6 + the
    // withdraw VK reproduces tests/fixtures/Verifier.sol byte-for-byte.
    todo!("render bytes-style verifier from TEMPLATE_BYTES (§7)")
}

/// Render the canonical snarkjs verifier (§7, general default).
fn render_snarkjs(_vk: &VerifyingKey, _pragma: &str, _contract_name: &str) -> Result<String> {
    let _ = TEMPLATE_SNARKJS;
    // TODO(M3): substitute {{PRAGMA}}, {{CONTRACT_NAME}}, {{N_PUBLIC}}, and generate
    // {{VK_CONSTANTS}} in the snarkjs Groth16Verifier layout.
    todo!("render snarkjs-style verifier from TEMPLATE_SNARKJS (§7)")
}
