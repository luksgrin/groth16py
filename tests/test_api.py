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
        "prove",
        "EncodingError",
        "VerificationError",
        "SetupError",
        "WitnessError",
    ):
        assert hasattr(groth16py, name), name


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


@pytest.mark.skip(reason="scaffold: implement at M1/M3 (§11.2)")
def test_vk_import_reproduces_verifier_sol():
    """§11.2 — from_snarkjs_file -> to_solidity(style="bytes") reproduces
    tests/fixtures/Verifier.sol exactly (31 constants, nPublic=6)."""


@pytest.mark.skip(reason="scaffold: implement at M3 (§7)")
def test_to_solidity_styles():
    """§7 — both "snarkjs" (default) and "bytes" styles render a valid verifier;
    an unknown style raises."""
