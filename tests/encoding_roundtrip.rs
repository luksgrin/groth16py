//! Encoding round-trip tests (§11.1).
//!
//! snarkjs JSON -> arkworks -> Ethereum bytes -> arkworks -> JSON must be the identity,
//! exercising the Fp2 `(c0,c1)` <-> `(c1,c0)` swap in both directions (§6).

#[test]
#[ignore = "scaffold: implement once encoding.rs bodies land (M1, §11.1)"]
fn snarkjs_to_eth_to_snarkjs_is_identity() {
    // TODO: load a fixture G1/G2, convert snarkjs -> ark -> eth words -> ark -> snarkjs,
    // assert equality; assert the Fp2 component order swaps exactly once each way (§6).
}

#[test]
#[ignore = "scaffold: implement once encoding.rs bodies land (M1, §6)"]
fn public_input_ge_r_is_rejected() {
    // TODO: fr_from_dec_str(SNARK_SCALAR_FIELD_DEC) must error (field bound, §6).
}
