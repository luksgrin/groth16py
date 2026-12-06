//! Interop with snarkjs-compatible provers: `.wtns` writer, `.zkey` export, the circom QAP basis
//! of native keys, and snarkjs proof JSON <-> calldata.
//!
//! Circuit (hand-built R1CS, circom wire order): w0 = 1, w1 = out (public), w2 = y (public),
//! w3 = x, w4 = s. Constraints: `x · y = s`, `(s + y) · (s + 1) = out`, plus a linear one
//! `(x + 2y) · 1 = x + 2y` so the coefficient section has multi-term rows and B constants.

use ark_ff::PrimeField;
use groth16py::curve::CurveSpec;
use groth16py::interop::{calldata_to_snarkjs_as, snarkjs_to_calldata_as, ProofJson};
use groth16py::prove::prove_with_witness;
use groth16py::r1cs::{Constraint, R1cs};
use groth16py::setup::setup_from_r1cs;
use groth16py::verify::verify_eth_bytes_dec;
use groth16py::witness::{parse_wtns_as, wtns_bytes};
use groth16py::zkey_export::proving_key_zkey_bytes;

fn circuit<F: PrimeField>() -> R1cs<F> {
    let one = F::ONE;
    R1cs {
        num_wires: 5,
        num_public: 2,
        constraints: vec![
            Constraint {
                a: vec![(3, one)],
                b: vec![(2, one)],
                c: vec![(4, one)],
            },
            Constraint {
                a: vec![(4, one), (2, one)],
                b: vec![(4, one), (0, one)],
                c: vec![(1, one)],
            },
            Constraint {
                a: vec![(3, one), (2, F::from(2u64))],
                b: vec![(0, one)],
                c: vec![(3, one), (2, F::from(2u64))],
            },
        ],
    }
}

fn assignment<F: PrimeField>(x: u64, y: u64) -> Vec<F> {
    let (x, y) = (F::from(x), F::from(y));
    let s = x * y;
    let out = (s + y) * (s + F::ONE);
    vec![F::ONE, out, y, x, s]
}

fn public_dec<F: PrimeField>(w: &[F]) -> Vec<String> {
    w[1..3].iter().map(|v| v.into_bigint().to_string()).collect()
}

#[test]
fn wtns_round_trip_both_curves() {
    let w = assignment::<ark_bn254::Fr>(3, 5);
    let bytes = wtns_bytes(&w);
    assert_eq!(&bytes[..4], b"wtns");
    assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 2, "wtns version 2");
    assert_eq!(parse_wtns_as::<ark_bn254::Fr>(&bytes).unwrap(), w);
    // The header prime pins the curve: a BN254 witness is rejected as BLS12-381.
    assert!(parse_wtns_as::<ark_bls12_381::Fr>(&bytes).is_err());

    let w = assignment::<ark_bls12_381::Fr>(3, 5);
    let bytes = wtns_bytes(&w);
    assert_eq!(parse_wtns_as::<ark_bls12_381::Fr>(&bytes).unwrap(), w);
    assert!(parse_wtns_as::<ark_bn254::Fr>(&bytes).is_err());
}

#[test]
fn native_keys_prove_and_export_on_both_curves() {
    fn check<F: groth16py::curve::CurveScalar>() {
        let (pk, vk) = setup_from_r1cs(circuit::<F>()).unwrap();
        let w = assignment::<F>(3, 5);
        let proof = prove_with_witness(&pk, w.clone()).unwrap();
        assert!(verify_eth_bytes_dec(&vk, &proof, &public_dec(&w)).unwrap());
        let zkey = proving_key_zkey_bytes(&pk).unwrap();
        assert_eq!(&zkey[..4], b"zkey");
    }
    check::<ark_bn254::Fr>();
    check::<ark_bls12_381::Fr>();
}

/// The acceptance test for the H basis: export a native key, re-import it (which proves with
/// the circom reduction, as snarkjs/rapidsnark/groth16-zorch do), and verify the proof against
/// the ORIGINAL verifying key.
#[cfg(feature = "native")]
#[test]
fn exported_native_zkey_reimports_and_proves_under_original_vk() {
    use groth16py::setup::proving_key_from_zkey;
    type F = ark_bn254::Fr;
    let (pk, vk) = setup_from_r1cs(circuit::<F>()).unwrap();
    let zkey = proving_key_zkey_bytes(&pk).unwrap();
    let (pk2, vk2) = proving_key_from_zkey(&zkey, None).unwrap();
    assert_eq!(vk2.to_ark_as::<ark_bn254::Bn254>().unwrap(), vk.to_ark_as::<ark_bn254::Bn254>().unwrap());

    let w = assignment::<F>(7, 9);
    let proof = prove_with_witness(&pk2, w.clone()).unwrap();
    assert!(verify_eth_bytes_dec(&vk, &proof, &public_dec(&w)).unwrap());
    let mut wrong = public_dec(&w);
    wrong[1] = "10".into();
    assert!(!verify_eth_bytes_dec(&vk, &proof, &wrong).unwrap());

    // Re-exporting the re-imported key reproduces the exported file byte for byte.
    assert_eq!(proving_key_zkey_bytes(&pk2).unwrap(), zkey);
}

/// Why `export_zkey` refuses keys made by groth16py < 0.4: their H query is in arkworks'
/// libsnark basis, and a circom-reduction prover produces proofs that do not verify.
#[cfg(feature = "native")]
#[test]
fn libsnark_basis_key_would_be_proven_wrongly_by_circom_provers() {
    use ark_ff::Field;
    use ark_groth16::Groth16;
    use groth16py::r1cs::R1csCircuit;
    use groth16py::setup::proving_key_from_zkey;
    use groth16py::vk::VerifyingKey;
    use groth16py::zkey_export::{write_zkey, Coeff};
    type E = ark_bn254::Bn254;
    type F = ark_bn254::Fr;
    let r1cs = circuit::<F>();
    let circ = R1csCircuit { r1cs: r1cs.clone(), witness: None };
    let mut ark_pk = Groth16::<E>::generate_random_parameters_with_reduction(circ, &mut rand::thread_rng()).unwrap();
    let vk = VerifyingKey::from_ark(&ark_pk.vk);
    // The libsnark basis even has one H point fewer (domain size − 1); pad with the identity so
    // the file is well-formed, which is what a naive exporter would have to do.
    assert_eq!(ark_pk.h_query.len(), 7, "3 constraints + 3 instance rows -> domain 8");
    ark_pk.h_query.push(ark_bn254::G1Affine::identity());

    let mut coeffs: Vec<Coeff<F>> = Vec::new();
    for (c, con) in r1cs.constraints.iter().enumerate() {
        coeffs.extend(con.a.iter().map(|&(w, v)| (0, c as u32, w as u32, v)));
        coeffs.extend(con.b.iter().map(|&(w, v)| (1, c as u32, w as u32, v)));
    }
    for s in 0..=r1cs.num_public {
        coeffs.push((0, (r1cs.constraints.len() + s) as u32, s as u32, F::ONE));
    }
    let zkey = write_zkey::<E>(&ark_pk, &coeffs, None).unwrap();
    let (pk2, _) = proving_key_from_zkey(&zkey, None).unwrap();
    let w = assignment::<F>(7, 9);
    let proof = prove_with_witness(&pk2, w.clone()).unwrap();
    assert!(
        !verify_eth_bytes_dec(&vk, &proof, &public_dec(&w)).unwrap(),
        "a libsnark-basis H query must not verify under the circom reduction"
    );
}

#[cfg(feature = "native")]
#[test]
fn snarkjs_fixture_zkey_reexports_byte_identical() {
    use groth16py::setup::proving_key_from_zkey;
    let original = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mul.zkey")).unwrap();
    let (pk, _) = proving_key_from_zkey(&original, None).unwrap();
    assert_eq!(proving_key_zkey_bytes(&pk).unwrap(), original);
}

#[test]
fn proof_json_round_trip_both_curves() {
    fn check<F: groth16py::curve::CurveScalar>() {
        let (pk, vk) = setup_from_r1cs(circuit::<F>()).unwrap();
        let w = assignment::<F>(2, 11);
        let proof = prove_with_witness(&pk, w.clone()).unwrap();
        let public: Vec<num_bigint::BigUint> = w[1..3].iter().map(|v| (*v).into()).collect();
        let (pj, pubj) = calldata_to_snarkjs_as::<F::Engine>(&proof, public.clone()).unwrap();
        assert!(pj.contains("\"protocol\":\"groth16\""));
        assert!(pj.contains(&format!("\"curve\":\"{}\"", F::Engine::CURVE.snarkjs_name())));
        let (bytes, public2) = snarkjs_to_calldata_as::<F::Engine>(&ProofJson::parse(&pj).unwrap(), &pubj).unwrap();
        assert_eq!(bytes, proof);
        assert_eq!(public2, public);
        assert!(verify_eth_bytes_dec(&vk, &bytes, &public_dec(&w)).unwrap());
        assert_eq!(bytes.len(), F::Engine::CURVE.proof_len());
    }
    check::<ark_bn254::Fr>();
    check::<ark_bls12_381::Fr>();
    // A public input >= r is rejected, not reduced.
    let too_big = format!("[\"{}\"]", ark_bn254::Fr::MODULUS);
    let (pk, _) = setup_from_r1cs(circuit::<ark_bn254::Fr>()).unwrap();
    let proof = prove_with_witness(&pk, assignment::<ark_bn254::Fr>(2, 3)).unwrap();
    let (pj, _) = calldata_to_snarkjs_as::<ark_bn254::Bn254>(&proof, vec![1u32.into()]).unwrap();
    assert!(snarkjs_to_calldata_as::<ark_bn254::Bn254>(&ProofJson::parse(&pj).unwrap(), &too_big).is_err());
    assert!(ProofJson::parse(&pj.replace("groth16", "plonk")).is_err());
}
