"""Python acceptance-test scaffold (§11).

Requires the compiled extension (`maturin develop`). Tests are skipped until the
Rust bodies land; they document the intended §11 acceptance criteria.
"""

import pytest

groth16py = pytest.importorskip("groth16py")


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


@pytest.mark.skip(reason="scaffold: implement at M1/M3 (§11.2)")
def test_vk_import_reproduces_verifier_sol():
    """§11.2 — from_snarkjs_file -> to_solidity(style="bytes") reproduces
    tests/fixtures/Verifier.sol exactly (31 constants, nPublic=6)."""


@pytest.mark.skip(reason="scaffold: implement at M3 (§7)")
def test_to_solidity_styles():
    """§7 — both "snarkjs" (default) and "bytes" styles render a valid verifier;
    an unknown style raises."""


@pytest.mark.skip(reason="scaffold: implement at M2 (§11.3)")
def test_cross_verify_existing_proof():
    """§11.3 — a prove.js/websnark proof verifies True; a flipped input bit -> False."""


@pytest.mark.skip(reason="scaffold: implement at M2 (§11.5)")
def test_field_bound():
    """§11.5 — a public input >= r raises / returns False."""
