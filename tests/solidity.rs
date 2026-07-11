//! Solidity emitter tests (§7, §11.2).
//!
//! The `bytes`-style verifier rendered from the withdraw VK must carry exactly the same
//! numeric constant set (31 literals: 28 VK coordinates + SNARK_SCALAR_FIELD + PRIME_Q x2)
//! as the deployed `tests/fixtures/Verifier.sol`. Functional parity (the Fp2 swap, pairing
//! order) is covered on anvil by `tests/onchain/parity.sh` (§11.4).

use groth16py::solidity::{render, Style};
use groth16py::vk::VerifyingKey;

const VK_JSON: &str = include_str!("fixtures/withdraw_verification_key.json");
const FIXTURE_SOL: &str = include_str!("fixtures/Verifier.sol");

/// Extract every large decimal literal (>= 20 digits) — i.e. the field/VK constants —
/// as a sorted list. Ignores small numbers (indices, gas, precompile addrs, pragma).
fn constants(sol: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = sol.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i - start >= 20 {
                out.push(sol[start..i].to_string());
            }
        } else {
            i += 1;
        }
    }
    out.sort();
    out
}

#[test]
fn bytes_style_reproduces_fixture_constants() {
    let vk = VerifyingKey::from_snarkjs(VK_JSON).unwrap();
    let sol = render(&vk, "^0.8.29", "Verifier", Style::Bytes).unwrap();

    let emitted = constants(&sol);
    let fixture = constants(FIXTURE_SOL);

    assert_eq!(
        fixture.len(),
        31,
        "fixture should have 31 large numeric constants"
    );
    assert_eq!(
        emitted, fixture,
        "emitted bytes-style verifier must carry the fixture's exact constant set (§11.2)"
    );
}

#[test]
fn bytes_style_has_correct_signature_and_arity() {
    let vk = VerifyingKey::from_snarkjs(VK_JSON).unwrap();
    let sol = render(&vk, "^0.8.29", "Vault", Style::Bytes).unwrap();
    assert!(sol.contains("contract Vault"));
    assert!(sol.contains("verifyProof(bytes memory proof, uint256[6] memory input)"));
    assert!(sol.contains("Pairing.G1Point[7] IC"));
    assert!(sol.contains("pragma solidity ^0.8.29;"));
}

#[test]
fn snarkjs_style_has_abc_signature() {
    let vk = VerifyingKey::from_snarkjs(VK_JSON).unwrap();
    let sol = render(&vk, "^0.8.20", "Groth16Verifier", Style::Snarkjs).unwrap();
    assert!(sol.contains("contract Groth16Verifier"));
    assert!(sol.contains("uint256[2][2] memory b"));
    assert!(sol.contains("uint256[6] memory input"));
    // Same VK constants as the bytes style.
    let vk2 = VerifyingKey::from_snarkjs(VK_JSON).unwrap();
    let bytes_sol = render(&vk2, "^0.8.20", "X", Style::Bytes).unwrap();
    assert_eq!(constants(&sol), constants(&bytes_sol));
}

#[test]
fn unknown_style_errors() {
    assert!(Style::parse("plonk").is_err());
    assert!(Style::parse("bytes").is_ok());
    assert!(Style::parse("snarkjs").is_ok());
}
