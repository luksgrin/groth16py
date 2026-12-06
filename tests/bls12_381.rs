//! BLS12-381 tests: setup -> prove -> verify over the BLS12-381 scalar field, the 512-byte
//! EIP-2537 proof encoding, key persistence/JSON round trips, curve-mismatch errors, and the
//! Vyper emitter. The circuit is the same hand-built `a * b = c` as `tests/native.rs`
//! (w0 = 1, w1 = c public, w2 = a, w3 = b), plus the in-process circom path under `native`.

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::PrimeField;
use groth16py::bls12_381::{proof_from_bytes, PROOF_BYTES, SCALAR_FIELD_DEC};
use groth16py::curve::Curve;
use groth16py::prove::prove_with_witness;
use groth16py::r1cs::{parse_r1cs, parse_r1cs_as, Constraint, R1cs};
use groth16py::setup::setup_from_r1cs;
use groth16py::solidity::Style;
use groth16py::verify::{prepare_as, verify_core, verify_eth_bytes_dec};
use groth16py::vk::VerifyingKey;
use ark_groth16::Proof;
use num_bigint::BigUint;

fn mul_r1cs() -> R1cs<Fr> {
    R1cs {
        num_wires: 4,
        num_public: 1,
        constraints: vec![Constraint {
            a: vec![(2, Fr::from(1u64))],
            b: vec![(3, Fr::from(1u64))],
            c: vec![(1, Fr::from(1u64))],
        }],
    }
}

fn witness(a: u64, b: u64) -> Vec<Fr> {
    vec![Fr::from(1u64), Fr::from(a * b), Fr::from(a), Fr::from(b)]
}

fn dec(v: &[u64]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

#[test]
fn setup_prove_verify_roundtrip() {
    let (pk, vk) = setup_from_r1cs(mul_r1cs()).expect("setup");
    assert_eq!(pk.curve(), Curve::Bls12_381);
    assert_eq!(vk.curve(), Curve::Bls12_381);
    assert_eq!(vk.n_public(), 1);

    let proof = prove_with_witness(&pk, witness(3, 4)).expect("prove");
    assert_eq!(proof.len(), PROOF_BYTES, "BLS12-381 proof is A||B||C = 512 bytes");

    // Typed path.
    let pvk = prepare_as::<Bls12_381>(&vk).unwrap();
    let (a, b, c) = proof_from_bytes(&proof).unwrap();
    let p = Proof::<Bls12_381> { a, b, c };
    assert!(verify_core(&pvk, &p, &[Fr::from(12u64)]).unwrap());
    assert!(!verify_core(&pvk, &p, &[Fr::from(13u64)]).unwrap());

    // Curve-dispatching path.
    assert!(verify_eth_bytes_dec(&vk, &proof, &dec(&[12])).unwrap());
    assert!(!verify_eth_bytes_dec(&vk, &proof, &dec(&[13])).unwrap());
}

#[test]
fn tampered_proofs_are_rejected() {
    let (pk, vk) = setup_from_r1cs(mul_r1cs()).unwrap();
    let proof = prove_with_witness(&pk, witness(3, 4)).unwrap();

    // Flipping a coordinate bit leaves the curve -> decoding error.
    let mut bad = proof.clone();
    bad[127] ^= 1;
    assert!(verify_eth_bytes_dec(&vk, &bad, &dec(&[12])).is_err());

    // A well-formed but wrong proof (A and C swapped) -> false.
    let mut swapped = proof.clone();
    swapped[..128].copy_from_slice(&proof[384..]);
    swapped[384..].copy_from_slice(&proof[..128]);
    assert!(!verify_eth_bytes_dec(&vk, &swapped, &dec(&[12])).unwrap());

    // Wrong length (e.g. a BN254-sized blob) -> error.
    assert!(verify_eth_bytes_dec(&vk, &proof[..256], &dec(&[12])).is_err());

    // Public input >= r -> error, never silently reduced.
    assert!(verify_eth_bytes_dec(&vk, &proof, &[SCALAR_FIELD_DEC.to_string()]).is_err());
}

#[test]
fn unsatisfying_witness_is_a_witness_error() {
    let (pk, _vk) = setup_from_r1cs(mul_r1cs()).unwrap();
    // Claim 3 * 4 == 13: a well-shaped witness that violates the circuit's one constraint.
    let mut bad = witness(3, 4);
    bad[1] = Fr::from(13u64);
    let err = prove_with_witness(&pk, bad).unwrap_err().to_string();
    assert!(err.contains("witness error") && err.contains("do not satisfy"), "{err}");
}

#[test]
fn witness_on_the_wrong_curve_is_rejected() {
    let (pk, _vk) = setup_from_r1cs(mul_r1cs()).unwrap();
    let bn_witness = vec![ark_bn254::Fr::from(1u64); 4];
    let err = prove_with_witness(&pk, bn_witness).unwrap_err().to_string();
    assert!(err.contains("curve mismatch"), "{err}");
}

#[test]
fn vk_bytes_and_json_round_trip() {
    let (_pk, vk) = setup_from_r1cs(mul_r1cs()).unwrap();
    let bytes = vk.to_bytes().unwrap();
    let back = VerifyingKey::from_bytes(&bytes).unwrap();
    assert_eq!(back.curve(), Curve::Bls12_381);
    assert_eq!(back.to_bytes().unwrap(), bytes);

    let json = vk.to_json().unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["curve"], "bls12381");
    let reparsed = VerifyingKey::from_snarkjs(&json).unwrap();
    assert_eq!(reparsed.curve(), Curve::Bls12_381);
    assert_eq!(reparsed.to_bytes().unwrap(), bytes);
}

#[test]
fn untagged_0_2_vk_bytes_load_as_bn254() {
    use ark_serialize::CanonicalSerialize;
    let vk = VerifyingKey::from_snarkjs(include_str!("fixtures/withdraw_verification_key.json")).unwrap();
    let mut legacy = Vec::new();
    vk.to_ark().serialize_uncompressed(&mut legacy).unwrap(); // the 0.2.0 `save` format
    let loaded = VerifyingKey::from_bytes(&legacy).unwrap();
    assert_eq!(loaded.curve(), Curve::Bn254);
    assert_eq!(loaded.to_json().unwrap(), vk.to_json().unwrap());
}

// --- .r1cs headers carry the prime; parsing into the wrong field is an error ---

fn r1cs_file(prime: &BigUint) -> Vec<u8> {
    fn u32le(x: u32) -> Vec<u8> {
        x.to_le_bytes().to_vec()
    }
    fn u64le(x: u64) -> Vec<u8> {
        x.to_le_bytes().to_vec()
    }
    fn fe(n: &BigUint) -> Vec<u8> {
        let mut v = n.to_bytes_le();
        v.resize(32, 0);
        v
    }
    let lc = |wire: u32| {
        let mut s = u32le(1);
        s.extend(u32le(wire));
        s.extend(fe(&BigUint::from(1u32)));
        s
    };
    let mut header = u32le(32);
    header.extend(fe(prime));
    for x in [4u32, 0, 1, 2] {
        header.extend(u32le(x));
    }
    header.extend(u64le(4));
    header.extend(u32le(1));
    let mut cons = lc(2);
    cons.extend(lc(3));
    cons.extend(lc(1));
    let mut out = b"r1cs".to_vec();
    out.extend(u32le(1));
    out.extend(u32le(2));
    out.extend(u32le(1));
    out.extend(u64le(header.len() as u64));
    out.extend(header);
    out.extend(u32le(2));
    out.extend(u64le(cons.len() as u64));
    out.extend(cons);
    out
}

#[test]
fn r1cs_prime_selects_and_guards_the_field() {
    let bls_r: BigUint = Fr::MODULUS.into();
    let bls_file = r1cs_file(&bls_r);
    let r1cs = parse_r1cs_as::<Fr>(&bls_file).expect("BLS .r1cs parses over BLS Fr");
    assert_eq!(r1cs.num_public, 1);
    let err = parse_r1cs(&bls_file).err().expect("BN254 parse of a BLS .r1cs must fail").to_string();
    assert!(err.contains("bls12-381"), "{err}");

    let bn_file = r1cs_file(&Curve::Bn254.scalar_modulus());
    assert!(parse_r1cs_as::<Fr>(&bn_file).is_err());
}

// --- emitters ---

#[test]
fn vyper_bls_verifier_shape() {
    let (_pk, vk) = setup_from_r1cs(mul_r1cs()).unwrap();
    let vy = groth16py::vyper::render(&vk, "~=0.4.0", "MulVerifier", Style::Bytes).unwrap();
    assert!(vy.contains("# pragma version ~=0.4.0"));
    assert!(vy.contains("# MulVerifier — BLS12-381 Groth16 verifier"));
    assert!(vy.contains("def verifyProof(proof: Bytes[512], input: uint256[N_PUBLIC]) -> bool"));
    assert!(vy.contains("N_PUBLIC: constant(uint256) = 1"));
    assert!(vy.contains(&format!("SNARK_SCALAR_FIELD: constant(uint256) = {SCALAR_FIELD_DEC}")));
    assert!(vy.contains("0x000000000000000000000000000000000000000C")); // G1MSM
    assert!(vy.contains("0x000000000000000000000000000000000000000F")); // PAIRING_CHECK
    assert!(vy.contains("ALPHA_NEG_BETA: constant(Bytes[384])"));
    assert!(vy.contains("NEG_GAMMA: constant(Bytes[256])"));
    assert!(vy.contains("IC1: constant(Bytes[128])"));
    assert!(vy.contains("msm_input: Bytes[320]"));

    // The snarkjs (uint256-coordinate) ABI cannot exist for BLS12-381; Solidity is not emitted.
    assert!(groth16py::vyper::render(&vk, "~=0.4.0", "V", Style::Snarkjs).is_err());
    let err = groth16py::solidity::render(&vk, "^0.8.29", "V", Style::Bytes).unwrap_err().to_string();
    assert!(err.contains("not implemented for bls12-381"), "{err}");
}

/// In-process circom compile over the BLS12-381 prime -> wasmi witness -> prove -> verify.
#[cfg(feature = "native")]
#[test]
fn circom_bls12_381_end_to_end() {
    use groth16py::compile::{compile, compile_for};
    use groth16py::r1cs::r1cs_prime;
    use groth16py::wasm_witness::{generate, generate_as};

    let compiled = compile_for("tests/fixtures/mul.circom", vec![], Curve::Bls12_381).expect("compile");
    assert_eq!(r1cs_prime(&compiled.r1cs).unwrap(), Curve::Bls12_381.scalar_modulus());
    let r1cs = parse_r1cs_as::<Fr>(&compiled.r1cs).expect("parse r1cs");
    let (pk, vk) = setup_from_r1cs(r1cs).expect("setup");

    let inputs = vec![
        ("a".to_string(), vec![3u32.into()]),
        ("b".to_string(), vec![4u32.into()]),
    ];
    let witness = generate_as::<Fr>(&compiled.wasm, &inputs).expect("wasmi witness");
    assert_eq!(witness[1], Fr::from(12u64));
    let proof = prove_with_witness(&pk, witness).expect("prove");
    assert!(verify_eth_bytes_dec(&vk, &proof, &dec(&[12])).unwrap());
    assert!(!verify_eth_bytes_dec(&vk, &proof, &dec(&[11])).unwrap());

    // A BLS-compiled calculator refuses to produce a BN254 witness, and vice versa.
    let err = generate(&compiled.wasm, &inputs).unwrap_err().to_string();
    assert!(err.contains("bls12-381"), "{err}");
    let bn = compile("tests/fixtures/mul.circom", vec![]).unwrap();
    assert!(generate_as::<Fr>(&bn.wasm, &inputs).is_err());

    // Witness values are reduced mod the BLS12-381 r, not BN254's: (r_bn254 + 1) * 1.
    let big = Curve::Bn254.scalar_modulus() + 1u32;
    let inputs = vec![("a".to_string(), vec![big.clone()]), ("b".to_string(), vec![1u32.into()])];
    let w = generate_as::<Fr>(&compiled.wasm, &inputs).unwrap();
    assert_eq!(w[1], Fr::from(big));
}
