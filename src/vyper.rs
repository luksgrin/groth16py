//! Vyper verifier emitter — the Vyper 0.4.x counterpart of [`crate::solidity`].
//!
//! Template substitution of VK constants into a standard Groth16 verifier written in Vyper —
//! **not** a reimplementation. Fully general over any BN254 Groth16 VK. Mirrors the Solidity
//! emitter's two ABI [`Style`]s and shares the §6b `(c1, c0)` G2 word order, so a single proof
//! verifies across the Solidity and Vyper outputs alike.
//!
//! BN254: G1 addition/scalar-mul use Vyper's `ecadd`/`ecmul` builtins (alt_bn128 precompiles
//! 6/7); the pairing check calls precompile 8 via `raw_call`.
//!
//! BLS12-381: a single `bytes` ABI, `verifyProof(proof: Bytes[512], input: uint256[N])`, over
//! the EIP-2537 precompiles (G1MSM `0x0c`, PAIRING_CHECK `0x0f`). The VK's G2 points are
//! negated at emit time, so the contract does no Fp arithmetic (381-bit coordinates do not fit
//! a `uint256`); see `templates/verifier_bls12_381.vy.tmpl` for the exact failure semantics.
//!
//! Targets Vyper 0.4 only (`~=0.4.0`): the syntax (`# pragma version`, `range(CONST)`, static
//! `raw_call`, `abi_decode`) is 0.4-specific.

use ark_bls12_381::Bls12_381;
use ark_bn254::{Bn254, G1Affine, G2Affine};
use ark_groth16::VerifyingKey as ArkVk;

use crate::curve::Curve;
use crate::encoding::fq_to_dec_str;
use crate::error::{Error, Result};
use crate::solidity::Style;
use crate::vk::VerifyingKey;

const TEMPLATE_BYTES: &str = include_str!("../templates/verifier_bytes.vy.tmpl");
const TEMPLATE_SNARKJS: &str = include_str!("../templates/verifier_snarkjs.vy.tmpl");
const TEMPLATE_BLS12_381: &str = include_str!("../templates/verifier_bls12_381.vy.tmpl");

/// Render a Vyper verifier for `vk` in the requested `style`.
///
/// `contract_name` has no in-source equivalent in Vyper (a `.vy` module *is* the contract, named
/// by its filename), so it is used only in the header comment. BLS12-381 keys support only
/// [`Style::Bytes`].
pub fn render(vk: &VerifyingKey, pragma: &str, contract_name: &str, style: Style) -> Result<String> {
    match vk.curve() {
        Curve::Bn254 => {
            let vk = vk.as_ark::<Bn254>().expect("curve checked");
            render_bn254(vk, pragma, contract_name, style)
        }
        Curve::Bls12_381 => {
            if style != Style::Bytes {
                return Err(Error::Curve(
                    "bls12-381 Vyper verifiers only have the \"bytes\" ABI".into(),
                ));
            }
            let vk = vk.as_ark::<Bls12_381>().expect("curve checked");
            Ok(render_bls12_381(vk, pragma, contract_name))
        }
    }
}

fn render_bn254(vk: &ArkVk<Bn254>, pragma: &str, contract_name: &str, style: Style) -> Result<String> {
    let template = match style {
        Style::Bytes => TEMPLATE_BYTES,
        Style::Snarkjs => TEMPLATE_SNARKJS,
    };
    let out = template
        .replace("{{PRAGMA}}", pragma)
        .replace("{{CONTRACT_NAME}}", contract_name)
        .replace("{{N_PUBLIC}}", &(vk.gamma_abc_g1.len() - 1).to_string())
        .replace("{{VK_CONSTANTS}}", &vk_constants(vk));
    Ok(out)
}

/// The module-level VK `constant(...)` declarations. G2 coordinates are emitted `(c1, c0)` — the
/// §6b swap the pairing precompile expects — exactly as [`crate::solidity`] does.
fn vk_constants(vk: &ArkVk<Bn254>) -> String {
    let mut parts = vec![
        format!("ALFA1: constant(uint256[2]) = {}", g1_lit(&vk.alpha_g1)),
        format!("BETA2: constant(uint256[2][2]) = {}", g2_lit(&vk.beta_g2)),
        format!("GAMMA2: constant(uint256[2][2]) = {}", g2_lit(&vk.gamma_g2)),
        format!("DELTA2: constant(uint256[2][2]) = {}", g2_lit(&vk.delta_g2)),
    ];
    let ic: Vec<String> = vk.gamma_abc_g1.iter().map(g1_lit).collect();
    parts.push(format!(
        "IC: constant(uint256[2][{}]) = [\n    {},\n]",
        vk.gamma_abc_g1.len(),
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

// ---------------------------------------------------------------- BLS12-381 (EIP-2537) ----

/// Render the BLS12-381 `bytes`-ABI verifier.
fn render_bls12_381(vk: &ArkVk<Bls12_381>, pragma: &str, contract_name: &str) -> String {
    use crate::bls12_381::{g1_to_bytes, g2_to_bytes};

    let n_public = vk.gamma_abc_g1.len() - 1;

    // Constants: alpha || -beta (one pairing pair), -gamma, -delta, and each IC point.
    let mut alpha_neg_beta = g1_to_bytes(&vk.alpha_g1).to_vec();
    alpha_neg_beta.extend_from_slice(&g2_to_bytes(&-vk.beta_g2));
    let mut consts = vec![
        bytes_const("ALPHA_NEG_BETA", &alpha_neg_beta),
        bytes_const("NEG_GAMMA", &g2_to_bytes(&-vk.gamma_g2)),
        bytes_const("NEG_DELTA", &g2_to_bytes(&-vk.delta_g2)),
    ];
    for (i, p) in vk.gamma_abc_g1.iter().enumerate() {
        consts.push(bytes_const(&format!("IC{i}"), &g1_to_bytes(p)));
    }

    // The G1MSM input, unrolled at emit time: IC0 || 1 || IC1 || input[0] || ...
    let mut terms = vec!["IC0".to_string(), "convert(1, bytes32)".to_string()];
    for i in 0..n_public {
        terms.push(format!("IC{}", i + 1));
        terms.push(format!("convert(input[{i}], bytes32)"));
    }
    let msm_input = format!("concat(\n        {},\n    )", terms.join(",\n        "));
    let msm_bytes = (n_public + 1) * (crate::bls12_381::G1_BYTES + 32);

    TEMPLATE_BLS12_381
        .replace("{{PRAGMA}}", pragma)
        .replace("{{CONTRACT_NAME}}", contract_name)
        .replace("{{N_PUBLIC}}", &n_public.to_string())
        .replace("{{VK_CONSTANTS}}", &consts.join("\n"))
        .replace("{{MSM_BYTES}}", &msm_bytes.to_string())
        .replace("{{MSM_INPUT}}", &msm_input)
}

/// A `NAME: constant(Bytes[n]) = b"\x..."` declaration. Escaped byte strings (rather than
/// `x"..."` hex literals, which need Vyper >= 0.4.1) keep the output compatible with all 0.4.x.
fn bytes_const(name: &str, bytes: &[u8]) -> String {
    let body: String = bytes.iter().map(|b| format!("\\x{b:02x}")).collect();
    format!("{name}: constant(Bytes[{}]) = b\"{body}\"", bytes.len())
}
