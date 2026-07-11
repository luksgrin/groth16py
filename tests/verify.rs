//! Verification tests (§11.3): cross-verify a real websnark/`prove.js` proof against the
//! deployed VK, and confirm any tampering flips the result to `false`.
//!
//! The fixture `withdraw_proof.json` was generated offline from tornadopy's own
//! `create_deposit` + `MerkleTree` and `scripts/prove.js` (websnark), so it verifies
//! against `withdraw_verification_key.json` (the same trusted setup as the deployed
//! `Verifier.sol`).

use groth16py::verify::verify_eth_bytes_dec;
use groth16py::vk::VerifyingKey;

const VK_JSON: &str = include_str!("fixtures/withdraw_verification_key.json");
const PROOF_JSON: &str = include_str!("fixtures/withdraw_proof.json");

fn load() -> (VerifyingKey, Vec<u8>, Vec<String>) {
    let vk = VerifyingKey::from_snarkjs(VK_JSON).expect("VK parses");
    let v: serde_json::Value = serde_json::from_str(PROOF_JSON).expect("proof fixture parses");
    let hex = v["proof"].as_str().unwrap().trim_start_matches("0x");
    let proof = hex::decode(hex).expect("proof hex decodes");
    let inputs: Vec<String> = v["public_inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    (vk, proof, inputs)
}

#[test]
fn real_proof_verifies_true() {
    let (vk, proof, inputs) = load();
    assert!(
        verify_eth_bytes_dec(&vk, &proof, &inputs).unwrap(),
        "a genuine websnark proof must verify against the matching VK (§11.3)"
    );
}

#[test]
fn flipped_public_input_verifies_false() {
    let (vk, proof, mut inputs) = load();
    // Perturb the first public input (root) by 1 — no longer the proven statement.
    inputs[0] = (inputs[0].parse::<num_bigint::BigUint>().unwrap() + 1u32).to_string();
    assert!(
        !verify_eth_bytes_dec(&vk, &proof, &inputs).unwrap(),
        "a tampered public input must fail verification (§11.3)"
    );
}

#[test]
fn tampered_proof_verifies_false() {
    let (vk, mut proof, inputs) = load();
    // Flip a bit in the A.x word; still on-curve is not guaranteed, so accept either a
    // false result or a decode/subgroup rejection — both mean "not accepted".
    proof[0] ^= 0x01;
    let result = verify_eth_bytes_dec(&vk, &proof, &inputs);
    assert!(
        matches!(result, Ok(false) | Err(_)),
        "a tampered proof must not verify (§11.3), got {result:?}"
    );
}

#[test]
fn wrong_input_count_errors() {
    let (vk, proof, mut inputs) = load();
    inputs.pop();
    assert!(
        verify_eth_bytes_dec(&vk, &proof, &inputs).is_err(),
        "wrong number of public inputs must error"
    );
}
