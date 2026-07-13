//! Vyper emitter tests — the Vyper counterpart of `tests/solidity.rs`.
//!
//! The Vyper verifier must carry exactly the same numeric VK/field constant set as the deployed
//! `tests/fixtures/Verifier.sol` (so the same proof verifies across the Solidity and Vyper
//! outputs). Functional parity (the Fp2 swap, pairing order, and `verifyProof` semantics on the
//! alt_bn128 precompiles) is validated on anvil against a real proof — genuine → true, tampered
//! → false, for both styles — mirroring `tests/onchain/parity.sh`.

use groth16py::solidity::Style;
use groth16py::vk::VerifyingKey;
use groth16py::vyper::render;

const VK_JSON: &str = include_str!("fixtures/withdraw_verification_key.json");
const FIXTURE_SOL: &str = include_str!("fixtures/Verifier.sol");

/// The *unique* large decimal literals (>= 20 digits) — the field/VK constants — sorted. We
/// dedup because the Solidity fixture repeats `PRIME_Q` (library + contract) while the Vyper
/// output declares each field constant once; the meaningful invariant is the *set* of values.
fn constants(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            // Skip the tail of a hex literal (e.g. the precompile address `0x00…08`) — its digits
            // are all 0-9 so they'd masquerade as a big decimal. A decimal is never preceded by 'x'.
            let is_hex_tail = start > 0 && bytes[start - 1] == b'x';
            if i - start >= 20 && !is_hex_tail {
                out.push(src[start..i].to_string());
            }
        } else {
            i += 1;
        }
    }
    out.sort();
    out.dedup();
    out
}

#[test]
fn vyper_carries_the_deployed_verifier_constant_set() {
    let vk = VerifyingKey::from_snarkjs(VK_JSON).unwrap();
    let vy = render(&vk, "~=0.4.0", "Verifier", Style::Bytes).unwrap();
    // Same unique constant set (28 VK coordinates + SNARK_SCALAR_FIELD + PRIME_Q) as the deployed
    // Solidity verifier -> same VK, so the same proof verifies across both.
    assert_eq!(constants(&vy), constants(FIXTURE_SOL));
    assert_eq!(constants(&vy).len(), 30);
}

#[test]
fn both_styles_share_constants_and_differ_only_in_abi() {
    let vk = VerifyingKey::from_snarkjs(VK_JSON).unwrap();
    let snarkjs = render(&vk, "~=0.4.0", "V", Style::Snarkjs).unwrap();
    let bytes = render(&vk, "~=0.4.0", "V", Style::Bytes).unwrap();

    assert_eq!(constants(&snarkjs), constants(&bytes));

    // Vyper 0.4 pragma + parameterized nPublic / IC length.
    assert!(snarkjs.contains("# pragma version ~=0.4.0"));
    assert!(snarkjs.contains("N_PUBLIC: constant(uint256) = 6"));
    assert!(snarkjs.contains("IC: constant(uint256[2][7])"));

    // ABI shapes.
    assert!(snarkjs.contains(
        "def verifyProof(a: uint256[2], b: uint256[2][2], c: uint256[2], input: uint256[N_PUBLIC]) -> bool"
    ));
    assert!(bytes.contains("def verifyProof(proof: Bytes[256], input: uint256[N_PUBLIC]) -> bool"));

    // G1/G2 add/mul + pairing go through the alt_bn128 precompiles.
    assert!(snarkjs.contains("ecadd(") && snarkjs.contains("ecmul("));
    assert!(snarkjs.contains("0x0000000000000000000000000000000000000008"));

    // contract_name shows up only in the header comment.
    let named = render(&vk, "~=0.4.0", "MyVerifier", Style::Snarkjs).unwrap();
    assert!(named.contains("# MyVerifier — BN254 Groth16 verifier"));
}
