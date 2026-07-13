//! Vyper verifier emitter — the Vyper 0.4.x counterpart of [`crate::solidity`].
//!
//! Template substitution of VK constants into a standard Groth16 verifier written in Vyper —
//! **not** a reimplementation. Fully general over any BN254 Groth16 VK. Mirrors the Solidity
//! emitter's two ABI [`Style`]s and shares the §6b `(c1, c0)` G2 word order, so a single proof
//! verifies across the Solidity and Vyper outputs alike.
//!
//! G1 addition/scalar-mul use Vyper's `ecadd`/`ecmul` builtins (alt_bn128 precompiles 6/7); the
//! pairing check calls precompile 8 via `raw_call`. Targets Vyper 0.4 only (`~=0.4.0`): the
//! syntax (`# pragma version`, `range(CONST)`, static `raw_call`, `abi_decode`) is 0.4-specific.

use ark_bn254::{G1Affine, G2Affine};

use crate::encoding::fq_to_dec_str;
use crate::error::Result;
use crate::solidity::Style;
use crate::vk::VerifyingKey;

const TEMPLATE_BYTES: &str = include_str!("../templates/verifier_bytes.vy.tmpl");
const TEMPLATE_SNARKJS: &str = include_str!("../templates/verifier_snarkjs.vy.tmpl");

/// Render a Vyper verifier for `vk` in the requested `style`.
///
/// `contract_name` has no in-source equivalent in Vyper (a `.vy` module *is* the contract, named
/// by its filename), so it is used only in the header comment.
pub fn render(vk: &VerifyingKey, pragma: &str, contract_name: &str, style: Style) -> Result<String> {
    let template = match style {
        Style::Bytes => TEMPLATE_BYTES,
        Style::Snarkjs => TEMPLATE_SNARKJS,
    };
    let out = template
        .replace("{{PRAGMA}}", pragma)
        .replace("{{CONTRACT_NAME}}", contract_name)
        .replace("{{N_PUBLIC}}", &vk.n_public.to_string())
        .replace("{{VK_CONSTANTS}}", &vk_constants(vk));
    Ok(out)
}

/// The module-level VK `constant(...)` declarations. G2 coordinates are emitted `(c1, c0)` — the
/// §6b swap the pairing precompile expects — exactly as [`crate::solidity`] does.
fn vk_constants(vk: &VerifyingKey) -> String {
    let mut parts = vec![
        format!("ALFA1: constant(uint256[2]) = {}", g1_lit(&vk.alpha_1)),
        format!("BETA2: constant(uint256[2][2]) = {}", g2_lit(&vk.beta_2)),
        format!("GAMMA2: constant(uint256[2][2]) = {}", g2_lit(&vk.gamma_2)),
        format!("DELTA2: constant(uint256[2][2]) = {}", g2_lit(&vk.delta_2)),
    ];
    let ic: Vec<String> = vk.ic.iter().map(g1_lit).collect();
    parts.push(format!(
        "IC: constant(uint256[2][{}]) = [\n    {},\n]",
        vk.ic.len(),
        ic.join(",\n    "),
    ));
    parts.join("\n")
}

/// A G1 point as a Vyper `[x, y]` literal.
fn g1_lit(p: &G1Affine) -> String {
    format!("[{}, {}]", fq_to_dec_str(&p.x), fq_to_dec_str(&p.y))
}

/// A G2 point as a Vyper `[[x_c1, x_c0], [y_c1, y_c0]]` literal — the `(c1, c0)` swap.
fn g2_lit(p: &G2Affine) -> String {
    format!(
        "[[{}, {}], [{}, {}]]",
        fq_to_dec_str(&p.x.c1),
        fq_to_dec_str(&p.x.c0),
        fq_to_dec_str(&p.y.c1),
        fq_to_dec_str(&p.y.c0),
    )
}
