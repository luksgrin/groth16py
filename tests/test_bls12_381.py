"""BLS12-381 tests for the Python API: curve selection, setup -> prove -> verify, the 512-byte
EIP-2537 proof encoding, key persistence, BN254-only legacy paths, and an on-chain check of
the emitted Vyper verifier against the EIP-2537 precompiles (titanoboa / py-evm Prague).

Requires the compiled extension (`uv run maturin develop`). The on-chain test is skipped when
`titanoboa` is not installed.
"""

import json
from pathlib import Path

import pytest

groth16py = pytest.importorskip("groth16py")

FIXTURES = Path(__file__).parent / "fixtures"
BLS = "bls12-381"

# BLS12-381 scalar field r and base field p.
R = 52435875175126190479447740508185965837690552500527637822603658699938581184513
P = int(
    "4002409555221667393417789825735904156556882819939007885332058136124031650490837864442687629129015664037894272559787"
)
BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617

native = pytest.mark.skipif(
    not hasattr(groth16py, "setup_circom"),
    reason="in-process circom compile + witness needs the `native` feature",
)


# --- curve selection surface ------------------------------------------------------------


def test_supported_curves_and_moduli():
    assert groth16py.SUPPORTED_CURVES == ("bn254", "bls12-381")
    assert groth16py.scalar_field() == BN254_R
    assert groth16py.scalar_field("bn254") == BN254_R
    assert groth16py.scalar_field(BLS) == R
    with pytest.raises(ValueError, match="unknown curve"):
        groth16py.scalar_field("bls12-377")


def test_unknown_curve_is_a_clear_value_error(tmp_path):
    r1cs = tmp_path / "mul.r1cs"
    r1cs.write_bytes(_mul_r1cs(R))
    with pytest.raises(ValueError, match=r'unknown curve "secp256k1".*bls12-381'):
        groth16py.setup(str(r1cs), curve="secp256k1")


# --- hand-built a*b=c circuit over the BLS12-381 prime (no circom needed) ----------------


def _fe(n: int) -> bytes:
    return int(n).to_bytes(32, "little")


def _u32(x):
    return int(x).to_bytes(4, "little")


def _u64(x):
    return int(x).to_bytes(8, "little")


def _mul_r1cs(prime: int) -> bytes:
    def lc(wire):
        return _u32(1) + _u32(wire) + _fe(1)

    header = _u32(32) + _fe(prime) + _u32(4) + _u32(0) + _u32(1) + _u32(2) + _u64(4) + _u32(1)
    cons = lc(2) + lc(3) + lc(1)
    return (
        b"r1cs" + _u32(1) + _u32(2)
        + _u32(1) + _u64(len(header)) + header
        + _u32(2) + _u64(len(cons)) + cons
    )


def _mul_wtns(prime: int, a: int, b: int) -> bytes:
    header = _u32(32) + _fe(prime) + _u32(4)
    data = _fe(1) + _fe(a * b) + _fe(a) + _fe(b)
    return (
        b"wtns" + _u32(2) + _u32(2)
        + _u32(1) + _u64(len(header)) + header
        + _u32(2) + _u64(len(data)) + data
    )


def test_setup_prove_wtns_verify(tmp_path):
    r1cs = tmp_path / "mul.r1cs"
    wtns = tmp_path / "mul.wtns"
    r1cs.write_bytes(_mul_r1cs(R))
    wtns.write_bytes(_mul_wtns(R, 3, 4))

    pk, vk = groth16py.setup(str(r1cs), curve=BLS)
    assert pk.curve == BLS and vk.curve == BLS and vk.n_public == 1

    proof = groth16py.prove_wtns(pk, str(wtns))
    assert len(proof) == 512
    verifier = groth16py.Verifier(vk)
    assert verifier.curve == BLS
    assert verifier.verify(proof, [12]) is True
    assert verifier.verify(proof, [13]) is False


def test_r1cs_and_wtns_must_match_the_curve(tmp_path):
    bls_r1cs = tmp_path / "bls.r1cs"
    bls_r1cs.write_bytes(_mul_r1cs(R))
    # The default curve is BN254; a BLS12-381 .r1cs is refused, not silently reduced.
    with pytest.raises(ValueError, match="bls12-381"):
        groth16py.setup(str(bls_r1cs))

    bn_pk, _ = _bn254_setup(tmp_path)
    bls_wtns = tmp_path / "bls.wtns"
    bls_wtns.write_bytes(_mul_wtns(R, 3, 4))
    with pytest.raises(ValueError, match="bls12-381"):
        groth16py.prove_wtns(bn_pk, str(bls_wtns))


def _bn254_setup(tmp_path):
    r1cs = tmp_path / "bn.r1cs"
    r1cs.write_bytes(_mul_r1cs(BN254_R))
    return groth16py.setup(str(r1cs))


def test_bn254_default_unchanged(tmp_path):
    pk, vk = _bn254_setup(tmp_path)
    assert pk.curve == "bn254" and vk.curve == "bn254"
    wtns = tmp_path / "bn.wtns"
    wtns.write_bytes(_mul_wtns(BN254_R, 3, 4))
    proof = groth16py.prove_wtns(pk, str(wtns))
    assert len(proof) == 256
    assert groth16py.Verifier(vk).verify(proof, [12]) is True


def test_vk_persistence_and_json(tmp_path):
    r1cs = tmp_path / "mul.r1cs"
    r1cs.write_bytes(_mul_r1cs(R))
    _, vk = groth16py.setup(str(r1cs), curve=BLS)

    vk.save(str(tmp_path / "vk.bin"))
    loaded = groth16py.VerifyingKey.load(str(tmp_path / "vk.bin"))
    assert loaded.curve == BLS
    assert loaded.to_json() == vk.to_json()

    doc = json.loads(vk.to_json())
    assert doc["curve"] == "bls12381" and doc["nPublic"] == 1
    reparsed = groth16py.VerifyingKey.from_snarkjs(vk.to_json())
    assert reparsed.curve == BLS
    assert reparsed.to_vyper() == vk.to_vyper()


def test_emitters(tmp_path):
    r1cs = tmp_path / "mul.r1cs"
    r1cs.write_bytes(_mul_r1cs(R))
    _, vk = groth16py.setup(str(r1cs), curve=BLS)
    vy = vk.to_vyper()
    assert "def verifyProof(proof: Bytes[512], input: uint256[N_PUBLIC]) -> bool" in vy
    assert vk.to_vyper(style="bytes") == vy
    with pytest.raises(ValueError, match="bytes"):
        vk.to_vyper(style="snarkjs")
    with pytest.raises(ValueError, match="not implemented for bls12-381"):
        vk.to_solidity()


# --- in-process circom 2 over the BLS12-381 prime (native) --------------------------------


@pytest.fixture(scope="module")
def bls_keys():
    if not hasattr(groth16py, "setup_circom"):
        pytest.skip("needs the `native` feature")
    return groth16py.setup_circom(str(FIXTURES / "mul.circom"), curve=BLS)


@pytest.fixture(scope="module")
def bls_proof(bls_keys):
    pk, _ = bls_keys
    return groth16py.prove(pk, {"a": 3, "b": 4})


def _off_subgroup_g1() -> bytes:
    """A point on y^2 = x^3 + 4 over Fp that is NOT in the prime-order subgroup (G1's cofactor
    is ~2^126, so the first point found is outside the subgroup with overwhelming probability;
    asserted below via the library's own decoder)."""
    x = 1
    while True:
        rhs = (x**3 + 4) % P
        y = pow(rhs, (P + 1) // 4, P)  # p = 3 mod 4
        if y * y % P == rhs:
            return x.to_bytes(64, "big") + y.to_bytes(64, "big")
        x += 1


def _swap_a_c(proof: bytes) -> bytes:
    return proof[384:] + proof[128:384] + proof[:128]


@native
def test_circom_round_trip(bls_keys, bls_proof):
    pk, vk = bls_keys
    assert pk.curve == vk.curve == BLS
    assert vk.n_public == 1
    assert len(bls_proof) == 512
    v = groth16py.Verifier(vk)
    assert v.verify(bls_proof, [12]) is True
    assert v.verify(bls_proof, [13]) is False  # wrong public input


@native
def test_tampered_and_malformed_proofs(bls_keys, bls_proof):
    _, vk = bls_keys
    v = groth16py.Verifier(vk)
    # Well-formed but wrong: verifies False.
    assert v.verify(_swap_a_c(bls_proof), [12]) is False
    # Bit flip in A.y: off-curve -> EncodingError.
    bad = bytearray(bls_proof)
    bad[127] ^= 1
    with pytest.raises(groth16py.EncodingError):
        v.verify(bytes(bad), [12])
    # On-curve but outside the subgroup -> EncodingError.
    with pytest.raises(groth16py.EncodingError, match="subgroup"):
        v.verify(_off_subgroup_g1() + bls_proof[128:], [12])
    # Non-zero EIP-2537 padding -> EncodingError.
    bad = bytearray(bls_proof)
    bad[0] = 1
    with pytest.raises(groth16py.EncodingError):
        v.verify(bytes(bad), [12])
    # Wrong length (a BN254-sized proof) -> EncodingError.
    with pytest.raises(groth16py.EncodingError):
        v.verify(bls_proof[:256], [12])
    # Field bound: input >= r is rejected, never reduced.
    with pytest.raises(groth16py.EncodingError):
        v.verify(bls_proof, [12 + R])


@native
def test_verify_snarkjs_layout(bls_keys, bls_proof):
    _, vk = bls_keys
    fp = [str(int.from_bytes(bls_proof[i * 64 : (i + 1) * 64], "big")) for i in range(8)]
    proof_json = json.dumps(
        {
            "pi_a": [fp[0], fp[1], "1"],
            "pi_b": [[fp[2], fp[3]], [fp[4], fp[5]], ["1", "0"]],  # EIP-2537 is (c0, c1) too
            "pi_c": [fp[6], fp[7], "1"],
            "protocol": "groth16",
            "curve": "bls12381",
        }
    )
    v = groth16py.Verifier(vk)
    assert v.verify_snarkjs(proof_json, '["12"]') is True
    assert v.verify_snarkjs(proof_json, '["13"]') is False


@native
def test_pk_persistence(bls_keys, tmp_path):
    pk, vk = bls_keys
    pk.save(str(tmp_path / "pk.bin"))
    loaded = groth16py.ProvingKey.load(str(tmp_path / "pk.bin"))
    assert loaded.curve == BLS
    proof = groth16py.prove(loaded, {"a": 5, "b": 7})
    assert groth16py.Verifier(vk).verify(proof, [35]) is True


@native
def test_legacy_paths_are_bn254_only(bls_keys, tmp_path):
    pk, _ = bls_keys
    for call in (
        lambda: groth16py.import_zkey(str(FIXTURES / "mul.zkey"), curve=BLS),
        lambda: groth16py.import_snarkjs_pk("pk.json", "vk.json", curve=BLS),
        lambda: groth16py.import_websnark_pk("pk.bin", "vk.json", "c.json", curve=BLS),
        lambda: groth16py.compile_legacy("x.circom", curve=BLS),
        lambda: groth16py.prove_legacy(pk, "withdraw.json", {}),
    ):
        with pytest.raises(ValueError, match="BN254-only"):
            call()


# --- on-chain: the emitted Vyper verifier on the EIP-2537 precompiles ----------------------


@native
def test_vyper_verifier_onchain(bls_keys, bls_proof):
    boa = pytest.importorskip("boa")
    _, vk = bls_keys
    contract = boa.loads(vk.to_vyper())

    # Genuine proof -> True; wrong public input / well-formed wrong proof -> False.
    assert contract.verifyProof(bls_proof, [12]) is True
    assert contract.verifyProof(bls_proof, [13]) is False
    assert contract.verifyProof(_swap_a_c(bls_proof), [12]) is False

    # Malformed input reverts (the precompile fails, or an explicit assert).
    bad = bytearray(bls_proof)
    bad[127] ^= 1  # A off-curve
    malformed = [
        (bytes(bad), [12]),
        (_off_subgroup_g1() + bls_proof[128:], [12]),  # A outside the subgroup
        (b"\x01" + bls_proof[1:], [12]),  # non-zero Fp padding
        (bls_proof[:511], [12]),  # wrong length
        (bls_proof, [12 + R]),  # public input >= r
    ]
    for proof, inputs in malformed:
        with pytest.raises(boa.BoaError):
            contract.verifyProof(proof, inputs)

    # Library and contract agree on a fresh proof with different inputs.
    pk, _ = bls_keys
    other = groth16py.prove(pk, {"a": 6, "b": 7})
    assert contract.verifyProof(other, [42]) is True
    assert groth16py.Verifier(vk).verify(other, [42]) is True
