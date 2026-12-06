"""Cross-tool tests against snarkjs and rapidsnark (independent of groth16-zorch).

groth16py exports the `.zkey` + `.wtns`; snarkjs (`snarkjs groth16 prove`) and rapidsnark
(`prover`) prove from them; groth16py and snarkjs verify. Also checks that snarkjs reads the
exported `.zkey` back to the same verifying key, and that snarkjs accepts groth16py's
`verification_key.json`.

Node is used only by this test (the library is Node-free). Each tool is located through an
environment variable or PATH and its tests skip when it is missing:

- `SNARKJS`: the snarkjs command (default: `snarkjs` on PATH);
- `RAPIDSNARK`: path to rapidsnark's `prover` binary (default: `prover` on PATH).

The CI job that installs them sets `GROTH16PY_REQUIRE_EXTERNAL=1`, turning skips into failures.
rapidsnark supports BN254 only, so it is tested on BN254; snarkjs on both curves.
"""

import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

import groth16py as g

FIXTURES = Path(__file__).parent / "fixtures"
REQUIRE = os.environ.get("GROTH16PY_REQUIRE_EXTERNAL") == "1"


def _tool(env: str, default: str):
    cmd = os.environ.get(env)
    if cmd:
        return shlex.split(cmd)
    exe = shutil.which(default)
    if exe:
        return [exe]
    if REQUIRE:
        pytest.fail(f"{default} not found (set {env}) but GROTH16PY_REQUIRE_EXTERNAL=1", pytrace=False)
    pytest.skip(f"{default} not found (set {env} or put it on PATH)")


@pytest.fixture(scope="module")
def snarkjs():
    return _tool("SNARKJS", "snarkjs")


@pytest.fixture(scope="module")
def rapidsnark():
    return _tool("RAPIDSNARK", "prover")


def _run(cmd, cwd):
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    assert res.returncode == 0, f"{cmd} failed ({res.returncode}):\n{res.stdout}\n{res.stderr}"
    return res


CIRCUITS = [
    ("mul", lambda: (str(FIXTURES / "mul.circom"), []), {"a": 3, "b": 11}),
    ("chain", lambda: (str(FIXTURES / "chain.circom"), [g.circomlib_path(2)]), {"x": 3, "y": 5}),
]


def _export(tmp_path, curve, circuit, inputs):
    path, links = circuit()
    pk, vk = g.setup_circom(path, links, curve=curve)
    g.export_zkey(pk, str(tmp_path / "circuit.zkey"))
    (tmp_path / "verification_key.json").write_text(vk.to_json())
    public = g.generate_witness(pk, inputs, str(tmp_path / "witness.wtns"))
    return vk, public


def _check_proof(tmp_path, vk, public, curve):
    proof_json = (tmp_path / "proof.json").read_text()
    public_json = (tmp_path / "public.json").read_text()
    verifier = g.Verifier(vk)
    assert verifier.verify_snarkjs(proof_json, public_json)
    proof, inputs = g.snarkjs_to_calldata(proof_json, public_json)
    assert inputs == public
    assert len(proof) == {"bn254": 256, "bls12-381": 512}[curve]
    assert verifier.verify(proof, inputs)
    assert not verifier.verify(proof, [inputs[0] + 1] + inputs[1:])


@pytest.mark.parametrize("curve", ["bn254", "bls12-381"])
@pytest.mark.parametrize("name,circuit,inputs", CIRCUITS, ids=[c[0] for c in CIRCUITS])
def test_snarkjs_proves_groth16py_exports(snarkjs, tmp_path, curve, name, circuit, inputs):
    vk, public = _export(tmp_path, curve, circuit, inputs)
    _run(snarkjs + ["groth16", "prove", "circuit.zkey", "witness.wtns", "proof.json", "public.json"], tmp_path)
    _check_proof(tmp_path, vk, public, curve)
    # snarkjs accepts groth16py's verification_key.json ...
    _run(snarkjs + ["groth16", "verify", "verification_key.json", "public.json", "proof.json"], tmp_path)
    # ... and reads the exported .zkey back to the same verifying key.
    _run(snarkjs + ["zkey", "export", "verificationkey", "circuit.zkey", "vk_from_zkey.json"], tmp_path)
    ours = json.loads((tmp_path / "verification_key.json").read_text())
    theirs = json.loads((tmp_path / "vk_from_zkey.json").read_text())
    assert {k: theirs[k] for k in ours} == ours


@pytest.mark.parametrize("name,circuit,inputs", CIRCUITS, ids=[c[0] for c in CIRCUITS])
def test_rapidsnark_proves_groth16py_exports(rapidsnark, tmp_path, name, circuit, inputs):
    vk, public = _export(tmp_path, "bn254", circuit, inputs)
    _run(rapidsnark + ["circuit.zkey", "witness.wtns", "proof.json", "public.json"], tmp_path)
    _check_proof(tmp_path, vk, public, "bn254")


def test_snarkjs_proves_reexported_fixture(snarkjs, tmp_path):
    """The re-exported snarkjs fixture is byte-identical (test_interop.py) and still proves."""
    pk, vk = g.import_zkey(str(FIXTURES / "mul.zkey"), str(FIXTURES / "mul.circom"))
    g.export_zkey(pk, str(tmp_path / "circuit.zkey"))
    public = g.generate_witness(pk, {"a": 6, "b": 7}, str(tmp_path / "witness.wtns"))
    _run(snarkjs + ["groth16", "prove", "circuit.zkey", "witness.wtns", "proof.json", "public.json"], tmp_path)
    _check_proof(tmp_path, vk, public, "bn254")
