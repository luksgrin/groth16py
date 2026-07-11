//! Encoding round-trip tests (§11.1) and VK-import fidelity (§11.2, import half).
//!
//! snarkjs JSON -> arkworks -> Ethereum words -> arkworks -> JSON must be the identity,
//! exercising the Fp2 `(c0,c1)` <-> `(c1,c0)` swap in both directions (§6).

use groth16py::encoding::{
    fr_from_dec_str, g1_from_eth_words, g1_from_snarkjs, g1_to_eth_words, g1_to_snarkjs,
    g2_from_eth_words, g2_from_snarkjs, g2_to_eth_words, g2_to_snarkjs, proof_from_eth_bytes,
    proof_to_eth_bytes, SNARK_SCALAR_FIELD_DEC,
};
use groth16py::vk::VerifyingKey;

const VK_JSON: &str = include_str!("fixtures/withdraw_verification_key.json");

/// Pull the raw snarkjs G1/G2 arrays out of the fixture as decimal strings.
fn raw_vk() -> serde_json::Value {
    serde_json::from_str(VK_JSON).expect("fixture parses")
}

fn strs(v: &serde_json::Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect()
}

fn str_pairs(v: &serde_json::Value) -> Vec<Vec<String>> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|inner| strs(inner))
        .collect()
}

#[test]
fn g1_snarkjs_eth_snarkjs_is_identity() {
    let vk = raw_vk();
    let alfa = strs(&vk["vk_alfa_1"]); // [x, y, "1"]

    let p = g1_from_snarkjs(&alfa).expect("valid G1");
    let [x, y] = g1_to_eth_words(&p);
    let back = g1_from_eth_words(&x, &y).expect("valid G1 from words");
    assert_eq!(p, back, "G1 ark->eth->ark must be identity");

    let json = g1_to_snarkjs(&back);
    assert_eq!(json[0], alfa[0], "G1 x decimal preserved");
    assert_eq!(json[1], alfa[1], "G1 y decimal preserved");
    assert_eq!(json[2], "1");
}

#[test]
fn g2_snarkjs_eth_snarkjs_is_identity_with_swap() {
    let vk = raw_vk();
    let beta = str_pairs(&vk["vk_beta_2"]); // [[x_c0,x_c1],[y_c0,y_c1],["1","0"]]

    let p = g2_from_snarkjs(&beta).expect("valid G2");
    // Ethereum layout is [x_c1, x_c0, y_c1, y_c0] — the swap of snarkjs (c0,c1) order (§6b).
    let [xc1, xc0, yc1, yc0] = g2_to_eth_words(&p);
    assert_ne!(xc0, xc1, "sanity: the two x components differ");
    let back = g2_from_eth_words(&xc1, &xc0, &yc1, &yc0).expect("valid G2 from words");
    assert_eq!(p, back, "G2 ark->eth->ark must be identity across the swap");

    let json = g2_to_snarkjs(&back);
    assert_eq!(json[0][0], beta[0][0], "G2 x.c0 decimal preserved");
    assert_eq!(json[0][1], beta[0][1], "G2 x.c1 decimal preserved");
    assert_eq!(json[1][0], beta[1][0], "G2 y.c0 decimal preserved");
    assert_eq!(json[1][1], beta[1][1], "G2 y.c1 decimal preserved");
}

#[test]
fn proof_bytes_roundtrip() {
    // Build a synthetic (A, B, C) from real on-curve VK points and round-trip the full
    // 8-word Ethereum blob (§6b).
    let vk = VerifyingKey::from_snarkjs(VK_JSON).expect("VK parses");
    let ark = vk.to_ark();
    let a = ark.alpha_g1;
    let b = ark.beta_g2;
    let c = ark.gamma_abc_g1[0];

    let bytes = proof_to_eth_bytes(&a, &b, &c);
    assert_eq!(bytes.len(), 8 * 32);
    let (a2, b2, c2) = proof_from_eth_bytes(&bytes).expect("decode");
    assert_eq!((a, b, c), (a2, b2, c2), "proof bytes must round-trip");
}

#[test]
fn public_input_ge_r_is_rejected() {
    assert!(
        fr_from_dec_str(SNARK_SCALAR_FIELD_DEC).is_err(),
        "a public input == r must be rejected (field bound, §6)"
    );
    assert!(fr_from_dec_str("0").is_ok());
    assert!(fr_from_dec_str("1").is_ok());
}

#[test]
fn vk_import_shape() {
    let vk = VerifyingKey::from_snarkjs(VK_JSON).expect("VK parses");
    assert_eq!(vk.n_public(), 6, "withdraw circuit has 6 public inputs");
    // to_ark round-trips through from_ark preserving the key material.
    let ark = vk.to_ark();
    assert_eq!(ark.gamma_abc_g1.len(), 7, "IC has nPublic+1 = 7 entries");
    let back = VerifyingKey::from_ark(&ark);
    assert_eq!(back.n_public(), 6);
}
