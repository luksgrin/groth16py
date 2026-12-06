"""Cross-tool test: groth16py as the front end, groth16-zorch as the prover.

This is the recipe of docs/gpu-proving.md, step for step:

1. once per circuit (groth16py): compile + setup on BN254, export the `.zkey`, save the
   verifying key, emit the on-chain verifier;
2. per proof (groth16py): write the witness `.wtns` from the circuit inputs;
3. prove with `groth16-zorch circom prove circuit.zkey witness.wtns proof.json public.json`;
4. back in groth16py: verify the snarkjs-format proof, convert it to calldata, and call
   `verifyProof` on the emitted Vyper verifier (titanoboa); a tampered proof must fail.

groth16-zorch (https://github.com/fractalyze/groth16-zorch) installs only where its `frxlib`
wheels exist (CPython 3.11 on Linux x86_64 or macOS arm64), so this module skips everywhere
else. groth16-zorch 0.1.2 needs `frx==0.10.1 frxlib==0.10.1 zk-dtypes==0.0.16`: with the
`frx 0.10.2` that pip resolves by default, its prover aborts inside XLA even on its own test
fixture (see the CI job's control step). The dedicated CI job sets `GROTH16PY_REQUIRE_GROTH16_ZORCH=1`, which
turns the skip into a failure so the job cannot pass without running it.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import groth16py as g

FIXTURES = Path(__file__).parent / "fixtures"

try:
    import groth16_zorch  # noqa: F401
except Exception as exc:  # ImportError, or a broken native dependency
    reason = f"groth16-zorch is not importable here ({type(exc).__name__}: {exc})"
    if os.environ.get("GROTH16PY_REQUIRE_GROTH16_ZORCH") == "1":
        pytest.fail(reason + " but GROTH16PY_REQUIRE_GROTH16_ZORCH=1", pytrace=False)
    pytest.skip(reason, allow_module_level=True)

boa = pytest.importorskip("boa", reason="titanoboa (Python >= 3.10) runs the on-chain check")


def groth16_zorch_cli(*args, cwd):
    exe = shutil.which("groth16-zorch")
    cmd = [exe] if exe else [sys.executable, "-m", "groth16_zorch.cli"]
    env = dict(os.environ, PYTHONUNBUFFERED="1")  # keep its progress output if it aborts
    return subprocess.run(cmd + list(args), cwd=cwd, capture_output=True, text=True, env=env)


def _errors(stderr: str) -> str:
    """The informative lines of a (possibly crashing) groth16-zorch run, without stack frames."""
    keep = [l for l in stderr.splitlines() if not l.startswith((" ", "\t", "***"))]
    return "\n".join(keep[-40:])


def run_recipe(workdir: Path, circuit: str, link_libraries: list, inputs: dict):
    # --- 1. Once per circuit, with groth16py -----------------------------------------------
    pk, vk = g.setup_circom(circuit, link_libraries, curve="bn254")
    g.export_zkey(pk, str(workdir / "circuit.zkey"))
    (workdir / "verification_key.json").write_text(vk.to_json())
    (workdir / "Verifier.vy").write_text(vk.to_vyper(style="bytes"))
    pk.save(str(workdir / "circuit.pk"))

    # --- 2. Per proof: write the witness ---------------------------------------------------
    pk = g.ProvingKey.load(str(workdir / "circuit.pk"))
    expected_public = g.generate_witness(pk, inputs, str(workdir / "witness.wtns"))

    # --- 3. Prove with groth16-zorch -------------------------------------------------------
    res = groth16_zorch_cli(
        "circom", "prove", "circuit.zkey", "witness.wtns", "proof.json", "public.json", cwd=workdir
    )
    assert res.returncode == 0, f"groth16-zorch prove failed ({res.returncode}):\n{res.stdout}\n{_errors(res.stderr)}"

    # --- 4. Verify and submit with groth16py ----------------------------------------------
    vk = g.VerifyingKey.from_snarkjs_file(str(workdir / "verification_key.json"))
    proof_json = (workdir / "proof.json").read_text()
    public_json = (workdir / "public.json").read_text()
    verifier = g.Verifier(vk)
    assert verifier.verify_snarkjs(proof_json, public_json)

    proof, public_inputs = g.snarkjs_to_calldata(proof_json, public_json)
    assert len(proof) == 256
    assert public_inputs == expected_public
    assert verifier.verify(proof, public_inputs)

    contract = boa.loads((workdir / "Verifier.vy").read_text())
    assert contract.verifyProof(proof, public_inputs) is True
    return verifier, contract, proof, public_inputs


def _negate_a(proof: bytes) -> bytes:
    """Replace A by -A (still a valid curve point, so the proof decodes but must not verify)."""
    q = 21888242871839275222246405745257275088696311157297823662689037894645226208583  # BN254 base field
    y = int.from_bytes(proof[32:64], "big")
    return proof[:32] + ((q - y) % q).to_bytes(32, "big") + proof[64:]


def test_groth16_zorch_proves_groth16py_exports_mul(tmp_path):
    verifier, contract, proof, public = run_recipe(
        tmp_path, str(FIXTURES / "mul.circom"), [], {"a": 3, "b": 11}
    )
    assert public == [33]
    # Tampered proofs and inputs fail, off-chain and on-chain.
    assert not verifier.verify(proof, [34])
    assert contract.verifyProof(proof, [34]) is False
    assert not verifier.verify(_negate_a(proof), public)
    assert contract.verifyProof(_negate_a(proof), public) is False
    # groth16-zorch's own verifier accepts groth16py's verification_key.json.
    res = groth16_zorch_cli("circom", "verify", "verification_key.json", "public.json", "proof.json", cwd=tmp_path)
    assert res.returncode == 0 and "VALID" in res.stdout, res.stdout + _errors(res.stderr)
    tampered = json.loads((tmp_path / "public.json").read_text())
    tampered[0] = "34"
    (tmp_path / "public_bad.json").write_text(json.dumps(tampered))
    res = groth16_zorch_cli("circom", "verify", "verification_key.json", "public_bad.json", "proof.json", cwd=tmp_path)
    assert res.returncode != 0 and "INVALID" in res.stdout


def test_groth16_zorch_proves_groth16py_exports_larger_circuit(tmp_path):
    """~2.1k constraints with a public input and multi-term linear combinations."""
    verifier, contract, proof, public = run_recipe(
        tmp_path, str(FIXTURES / "chain.circom"), [g.circomlib_path(2)], {"x": 3, "y": 5}
    )
    assert public[1] == 5
    wrong = [public[0], 6]
    assert not verifier.verify(proof, wrong)
    assert contract.verifyProof(proof, wrong) is False
