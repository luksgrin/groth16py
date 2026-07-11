//! Native proving tests (M4/M5, §11.6 — the toolchain-free half).
//!
//! Validates the full ark-groth16 loop — setup -> prove -> verify -> emit -> (bytes proof) —
//! with a hand-built R1CS, so it needs no circom / circom-witnesscalc toolchain. The
//! circuit proves knowledge of factors `a, b` with `a * b = c` and `c` public.
//!
//! Wire layout (circom convention): w0 = 1, w1 = c (public), w2 = a, w3 = b.
//! Constraint: (a) * (b) = (c)  ->  A = {w2:1}, B = {w3:1}, C = {w1:1}.

use ark_bn254::Fr;
use groth16py::prove::prove_with_witness;
use groth16py::r1cs::{Constraint, R1cs};
use groth16py::setup::setup_from_r1cs;
use groth16py::verify::{prepare, verify_core};
use ark_groth16::Proof;
use groth16py::encoding::proof_from_eth_bytes;
use groth16py::solidity::{render, Style};

fn mul_r1cs() -> R1cs {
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

/// Full assignment for a * b = c.
fn witness(a: u64, b: u64) -> Vec<Fr> {
    vec![Fr::from(1u64), Fr::from(a * b), Fr::from(a), Fr::from(b)]
}

#[test]
fn setup_prove_verify_roundtrip() {
    let (pk, vk) = setup_from_r1cs(mul_r1cs()).expect("setup");
    assert_eq!(vk.n_public(), 1);

    // a=3, b=4 -> c=12.
    let proof_bytes = prove_with_witness(&pk, witness(3, 4)).expect("prove");
    assert_eq!(proof_bytes.len(), 8 * 32, "proof is the 8-word eth blob (§6b)");

    let pvk = prepare(&vk);
    let (a, b, c) = proof_from_eth_bytes(&proof_bytes).unwrap();
    let proof = Proof { a, b, c };

    // Correct public input c=12 verifies.
    assert!(
        verify_core(&pvk, &proof, &[Fr::from(12u64)]).unwrap(),
        "native proof must verify against its matching VK (§11.6)"
    );
    // Wrong public input fails.
    assert!(
        !verify_core(&pvk, &proof, &[Fr::from(13u64)]).unwrap(),
        "wrong public input must fail"
    );
}

// --- file-format parsers: build real .r1cs / .wtns bytes for the mul circuit ---

use num_bigint::BigUint;

fn fr_le_32(dec: &str) -> Vec<u8> {
    let mut v = BigUint::parse_bytes(dec.as_bytes(), 10).unwrap().to_bytes_le();
    v.resize(32, 0);
    v
}

const BN254_FR: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

/// Serialize a circom `.r1cs` for `a*b=c` (w0=1, w1=c public, w2=a, w3=b).
fn build_r1cs_file() -> Vec<u8> {
    fn u32le(x: u32) -> Vec<u8> { x.to_le_bytes().to_vec() }
    fn u64le(x: u64) -> Vec<u8> { x.to_le_bytes().to_vec() }
    fn lc(wire: u32) -> Vec<u8> {
        let mut s = u32le(1); // nCoeffs
        s.extend(u32le(wire));
        s.extend(fr_le_32("1"));
        s
    }

    let mut header = u32le(32); // n8
    header.extend(fr_le_32(BN254_FR)); // prime
    header.extend(u32le(4)); // nWires
    header.extend(u32le(0)); // nPubOut
    header.extend(u32le(1)); // nPubIn (c)
    header.extend(u32le(2)); // nPrvIn (a, b)
    header.extend(u64le(4)); // nLabels
    header.extend(u32le(1)); // nConstraints

    let mut cons = lc(2); // A = a
    cons.extend(lc(3)); // B = b
    cons.extend(lc(1)); // C = c

    let mut out = b"r1cs".to_vec();
    out.extend(u32le(1)); // version
    out.extend(u32le(2)); // nSections
    out.extend(u32le(1)); // section type: header
    out.extend(u64le(header.len() as u64));
    out.extend(header);
    out.extend(u32le(2)); // section type: constraints
    out.extend(u64le(cons.len() as u64));
    out.extend(cons);
    out
}

/// Serialize a circom `.wtns` for the assignment [1, c, a, b].
fn build_wtns_file(a: u64, b: u64) -> Vec<u8> {
    fn u32le(x: u32) -> Vec<u8> { x.to_le_bytes().to_vec() }
    fn u64le(x: u64) -> Vec<u8> { x.to_le_bytes().to_vec() }

    let mut header = u32le(32); // n8
    header.extend(fr_le_32(BN254_FR)); // prime
    header.extend(u32le(4)); // nWitness

    let mut data = fr_le_32("1");
    data.extend(fr_le_32(&(a * b).to_string()));
    data.extend(fr_le_32(&a.to_string()));
    data.extend(fr_le_32(&b.to_string()));

    let mut out = b"wtns".to_vec();
    out.extend(u32le(2)); // version
    out.extend(u32le(2)); // nSections
    out.extend(u32le(1)); // header
    out.extend(u64le(header.len() as u64));
    out.extend(header);
    out.extend(u32le(2)); // data
    out.extend(u64le(data.len() as u64));
    out.extend(data);
    out
}

#[test]
fn file_based_setup_prove_verify() {
    use groth16py::r1cs::read_r1cs;
    use groth16py::witness::read_wtns;

    let dir = std::env::temp_dir();
    let r1cs_path = dir.join("groth16py_mul.r1cs");
    let wtns_path = dir.join("groth16py_mul.wtns");
    std::fs::write(&r1cs_path, build_r1cs_file()).unwrap();
    std::fs::write(&wtns_path, build_wtns_file(3, 4)).unwrap();

    let r1cs = read_r1cs(r1cs_path.to_str().unwrap()).expect("parse .r1cs");
    assert_eq!(r1cs.num_wires, 4);
    assert_eq!(r1cs.num_public, 1);
    assert_eq!(r1cs.constraints.len(), 1);

    let (pk, vk) = setup_from_r1cs(r1cs).expect("setup");

    let witness = read_wtns(wtns_path.to_str().unwrap()).expect("parse .wtns");
    assert_eq!(witness, vec![Fr::from(1u64), Fr::from(12u64), Fr::from(3u64), Fr::from(4u64)]);

    let proof_bytes = prove_with_witness(&pk, witness).expect("prove");
    let pvk = prepare(&vk);
    let (a, b, c) = proof_from_eth_bytes(&proof_bytes).unwrap();
    assert!(verify_core(&pvk, &Proof { a, b, c }, &[Fr::from(12u64)]).unwrap());

    let _ = std::fs::remove_file(&r1cs_path);
    let _ = std::fs::remove_file(&wtns_path);
}

#[test]
fn wrong_witness_length_errors() {
    let (pk, _vk) = setup_from_r1cs(mul_r1cs()).unwrap();
    assert!(prove_with_witness(&pk, vec![Fr::from(1u64)]).is_err());
}

/// Full in-process pipeline (§11.6): circom source -> compile (r1cs + wasm) -> setup ->
/// wasmi witness -> prove -> verify. No external tools (circom compiler + wasmi are linked).
#[cfg(feature = "native")]
#[test]
fn circom_in_process_end_to_end() {
    use groth16py::compile::compile;
    use groth16py::r1cs::parse_r1cs;
    use groth16py::wasm_witness::generate;

    let compiled = compile("tests/fixtures/mul.circom", vec![]).expect("compile circom");
    let r1cs = parse_r1cs(&compiled.r1cs).expect("parse r1cs");
    assert_eq!(r1cs.num_public, 1); // output c

    let (pk, vk) = setup_from_r1cs(r1cs).expect("setup");

    // Witness from the circom .wasm, run under wasmi (pure Rust).
    let inputs = vec![
        ("a".to_string(), vec![3u32.into()]),
        ("b".to_string(), vec![4u32.into()]),
    ];
    let witness = generate(&compiled.wasm, &inputs).expect("wasmi witness");
    let proof_bytes = prove_with_witness(&pk, witness).expect("prove");

    let pvk = prepare(&vk);
    let (a, b, c) = proof_from_eth_bytes(&proof_bytes).unwrap();
    assert!(
        verify_core(&pvk, &Proof { a, b, c }, &[Fr::from(12u64)]).unwrap(),
        "in-process circom->wasmi->prove must verify (c = 3*4 = 12)"
    );
    assert!(!verify_core(&pvk, &Proof { a, b, c }, &[Fr::from(11u64)]).unwrap());
}

#[test]
fn emitted_vk_matches_setup_vk_shape() {
    // The setup VK flows into the Solidity emitter (§7) with the right arity.
    let (_pk, vk) = setup_from_r1cs(mul_r1cs()).unwrap();
    let sol = render(&vk, "^0.8.20", "V", Style::Snarkjs).expect("emit");
    assert!(sol.contains("uint256[1] memory input"));
}
