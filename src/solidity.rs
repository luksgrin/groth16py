//! Solidity verifier emitter (§7).
//!
//! Template substitution of VK constants into a standard verifier template — **not** a
//! reimplementation of anything (§1.1, §7). Fully **general** over any BN254 Groth16 VK:
//! the number of public inputs, the IC length, and the VK constants are all parameterized.
//!
//! Two ABI styles, sharing the same audited OKIMS `Pairing` library and `verifyingKey()`:
//!   - [`Style::Bytes`]   — websnark / tornado `verifyProof(bytes, uint256[N])`, decoding
//!                          `uint256[8]` with the §6b Fp2 word order. Its constant set
//!                          matches `tests/fixtures/Verifier.sol` exactly (§11.2).
//!   - [`Style::Snarkjs`] — canonical `verifyProof(uint[2], uint[2][2], uint[2], uint[N])`,
//!                          the shape `snarkjs zkey export solidityverifier` exposes. General
//!                          default for fresh deployments.
//!
//! Both store G2 coordinates in `(c1, c0)` order — the §6b swap — so a single proof works
//! across both styles and matches the deployed verifier.

use ark_bn254::{G1Affine, G2Affine};

use crate::encoding::fq_to_dec_str;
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
    let template = match style {
        Style::Bytes => TEMPLATE_BYTES,
        Style::Snarkjs => TEMPLATE_SNARKJS,
    };
    let out = template
        .replace("{{PRAGMA}}", pragma)
        .replace("{{CONTRACT_NAME}}", contract_name)
        .replace("{{IC_LEN}}", &vk.ic.len().to_string())
        .replace("{{N_PUBLIC}}", &vk.n_public.to_string())
        .replace("{{VK_ASSIGNMENTS}}", &vk_assignments(vk));
    Ok(out)
}

/// Build the body of `verifyingKey()` — the `vk.* = Pairing.*Point(...)` assignments, with
/// the exact indentation of `tests/fixtures/Verifier.sol` (§7).
fn vk_assignments(vk: &VerifyingKey) -> String {
    let mut parts = vec![
        g1_assign("vk.alfa1", &vk.alpha_1),
        g2_assign("vk.beta2", &vk.beta_2),
        g2_assign("vk.gamma2", &vk.gamma_2),
        g2_assign("vk.delta2", &vk.delta_2),
    ];
    for (i, ic) in vk.ic.iter().enumerate() {
        parts.push(g1_assign(&format!("vk.IC[{i}]"), ic));
    }
    parts.join("\n")
}

fn g1_assign(lhs: &str, p: &G1Affine) -> String {
    format!(
        "        {lhs} = Pairing.G1Point(\n            uint256({}),\n            uint256({})\n        );",
        fq_to_dec_str(&p.x),
        fq_to_dec_str(&p.y),
    )
}

/// G2 coordinates are emitted in `(c1, c0)` order — the §6b swap that the deployed
/// verifier and websnark rely on.
fn g2_assign(lhs: &str, p: &G2Affine) -> String {
    format!(
        "        {lhs} = Pairing.G2Point(\n            [\n                uint256({}),\n                uint256({})\n            ],\n            [\n                uint256({}),\n                uint256({})\n            ]\n        );",
        fq_to_dec_str(&p.x.c1),
        fq_to_dec_str(&p.x.c0),
        fq_to_dec_str(&p.y.c1),
        fq_to_dec_str(&p.y.c0),
    )
}
