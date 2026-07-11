"""Python acceptance tests (§11).

Requires the compiled extension (`uv run maturin develop`). The verify tests run against
the same fixtures as the Rust suite: the real withdraw VK and a websnark-generated proof.
"""

import json
from pathlib import Path

import pytest

groth16py = pytest.importorskip("groth16py")

FIXTURES = Path(__file__).parent / "fixtures"


def _vk():
    return groth16py.VerifyingKey.from_snarkjs_file(str(FIXTURES / "withdraw_verification_key.json"))


def _proof():
    d = json.loads((FIXTURES / "withdraw_proof.json").read_text())
    proof = bytes.fromhex(d["proof"].removeprefix("0x"))
    inputs = [int(x) for x in d["public_inputs"]]
    return proof, inputs


def test_module_surface():
    """The public API surface from §10 is importable."""
    for name in (
        "VerifyingKey",
        "Verifier",
        "ProvingKey",
        "setup",
        "prove_wtns",
        "EncodingError",
        "VerificationError",
        "SetupError",
        "WitnessError",
    ):
        assert hasattr(groth16py, name), name
    # `prove` (in-process witness gen) is only present in a `native`-feature build.


def test_vk_import():
    vk = _vk()
    assert vk.n_public == 6


def test_verify_real_proof_true():
    """§11.3 — a genuine websnark proof verifies True."""
    verifier = groth16py.Verifier(_vk())
    proof, inputs = _proof()
    assert verifier.verify(proof, inputs) is True


def test_flipped_input_verifies_false():
    """§11.3 — a tampered public input verifies False."""
    verifier = groth16py.Verifier(_vk())
    proof, inputs = _proof()
    inputs[0] += 1
    assert verifier.verify(proof, inputs) is False


def test_field_bound_raises():
    """§11.5 — a public input >= r raises."""
    verifier = groth16py.Verifier(_vk())
    proof, inputs = _proof()
    r = 21888242871839275222246405745257275088548364400416034343698204186575808495617
    inputs[0] = r
    with pytest.raises(Exception):
        verifier.verify(proof, inputs)


def test_wrong_input_count_raises():
    verifier = groth16py.Verifier(_vk())
    proof, inputs = _proof()
    with pytest.raises(Exception):
        verifier.verify(proof, inputs[:-1])


def _constants(sol: str) -> list[str]:
    """Every large (>= 20-digit) numeric literal — the field/VK constants — sorted."""
    import re

    return sorted(n for n in re.findall(r"\d+", sol) if len(n) >= 20)


def test_vk_import_reproduces_verifier_sol():
    """§11.2 — to_solidity(style="bytes") reproduces the fixture's constant set exactly."""
    sol = _vk().to_solidity(style="bytes")
    fixture = (FIXTURES / "Verifier.sol").read_text()
    assert len(_constants(fixture)) == 31
    assert _constants(sol) == _constants(fixture)


BN254_FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def _fr_le(n: int) -> bytes:
    return int(n).to_bytes(32, "little")


def _u32(x):
    return int(x).to_bytes(4, "little")


def _u64(x):
    return int(x).to_bytes(8, "little")


def _mul_r1cs() -> bytes:
    def lc(wire):
        return _u32(1) + _u32(wire) + _fr_le(1)

    header = _u32(32) + _fr_le(BN254_FR) + _u32(4) + _u32(0) + _u32(1) + _u32(2) + _u64(4) + _u32(1)
    cons = lc(2) + lc(3) + lc(1)
    return (
        b"r1cs" + _u32(1) + _u32(2)
        + _u32(1) + _u64(len(header)) + header
        + _u32(2) + _u64(len(cons)) + cons
    )


def _mul_wtns(a, b) -> bytes:
    header = _u32(32) + _fr_le(BN254_FR) + _u32(4)
    data = _fr_le(1) + _fr_le(a * b) + _fr_le(a) + _fr_le(b)
    return (
        b"wtns" + _u32(2) + _u32(2)
        + _u32(1) + _u64(len(header)) + header
        + _u32(2) + _u64(len(data)) + data
    )


def test_native_setup_prove_verify(tmp_path):
    """M4/M5 (§11.6, toolchain-free half): setup -> prove_wtns -> verify through the
    Python API, using a hand-built a*b=c circuit."""
    r1cs = tmp_path / "mul.r1cs"
    wtns = tmp_path / "mul.wtns"
    r1cs.write_bytes(_mul_r1cs())
    wtns.write_bytes(_mul_wtns(3, 4))

    pk, vk = groth16py.setup(str(r1cs))
    assert vk.n_public == 1

    proof = groth16py.prove_wtns(pk, str(wtns))
    assert len(proof) == 8 * 32

    verifier = groth16py.Verifier(vk)
    assert verifier.verify(proof, [12]) is True
    assert verifier.verify(proof, [13]) is False


@pytest.mark.skipif(
    not hasattr(groth16py, "prove"),
    reason="in-process witness gen needs the `native` feature (circom-witnesscalc)",
)
def test_native_prove_from_graph(tmp_path):
    """M4 native path: prove(pk, graph, inputs) generates the witness IN-PROCESS from a
    circom-witnesscalc graph (pure Rust, no wasmer), and it verifies."""
    r1cs = tmp_path / "mul.r1cs"
    r1cs.write_bytes(_mul_r1cs())  # matches mul.circom wire order: [1, c, a, b]

    pk, vk = groth16py.setup(str(r1cs))
    graph = str(FIXTURES / "mul_graph.bin")
    proof = groth16py.prove(pk, graph, {"a": 3, "b": 4})
    assert len(proof) == 8 * 32

    verifier = groth16py.Verifier(vk)
    assert verifier.verify(proof, [12]) is True  # 3 * 4
    assert verifier.verify(proof, [13]) is False


def test_to_solidity_styles():
    """§7 — both "snarkjs" (default) and "bytes" render; unknown style raises."""
    vk = _vk()
    snarkjs = vk.to_solidity()  # default
    assert "uint256[2][2] memory b" in snarkjs
    bytes_style = vk.to_solidity(style="bytes")
    assert "verifyProof(bytes memory proof, uint256[6] memory input)" in bytes_style
    # Same VK constants regardless of ABI style.
    assert _constants(snarkjs) == _constants(bytes_style)
    with pytest.raises(Exception):
        vk.to_solidity(style="plonk")
