"""Interop with snarkjs-compatible provers (snarkjs, rapidsnark, groth16-zorch), groth16py side.

Covers the 0.4 export APIs without any external tool: `.wtns` export (`generate_witness`),
`.zkey` export (`export_zkey`, `ProvingKey.zkey_exportable`), and snarkjs proof JSON <->
calldata (`snarkjs_to_calldata`, `calldata_to_snarkjs`). The cross-tool checks against the real
provers live in `test_snarkjs_interop.py` and `test_groth16_zorch.py`.
"""

import json
import struct
from pathlib import Path

import pytest

import groth16py as g

FIXTURES = Path(__file__).parent / "fixtures"
MUL = str(FIXTURES / "mul.circom")
CHAIN = str(FIXTURES / "chain.circom")
CURVES = ["bn254", "bls12-381"]


def _wtns_header(path):
    """(version, n8, prime, n_witness) of a .wtns file."""
    b = Path(path).read_bytes()
    assert b[:4] == b"wtns"
    version, n_sections = struct.unpack("<II", b[4:12])
    sec, size = struct.unpack("<IQ", b[12:24])
    assert (n_sections, sec) == (2, 1)
    n8 = struct.unpack("<I", b[24:28])[0]
    prime = int.from_bytes(b[28 : 28 + n8], "little")
    n_witness = struct.unpack("<I", b[28 + n8 : 32 + n8])[0]
    return version, n8, prime, n_witness


@pytest.fixture(scope="module", params=CURVES)
def mul_keys(request):
    return g.setup_circom(MUL, curve=request.param)


# --- .wtns export -------------------------------------------------------------------------------


def test_generate_witness_writes_standard_wtns(mul_keys, tmp_path):
    pk, vk = mul_keys
    wtns = tmp_path / "witness.wtns"
    public = g.generate_witness(pk, {"a": 3, "b": 11}, str(wtns))
    assert public == [33]
    version, n8, prime, n_witness = _wtns_header(wtns)
    assert (version, n8, n_witness) == (2, 32, 4)
    assert prime == g.scalar_field(pk.curve)
    # Read back by the existing reader and proven.
    proof = g.prove_wtns(pk, str(wtns))
    assert g.Verifier(vk).verify(proof, public)


def test_generate_witness_rejects_unsatisfying_inputs_and_missing_wasm(tmp_path):
    pk, _ = g.setup_circom(MUL)
    with pytest.raises(g.WitnessError):
        g.generate_witness(pk, {"a": 3}, str(tmp_path / "w.wtns"))
    ceremony, _ = g.import_zkey(str(FIXTURES / "mul.zkey"))
    with pytest.raises(g.WitnessError, match="witness calculator"):
        g.generate_witness(ceremony, {"a": 3, "b": 11}, str(tmp_path / "w.wtns"))


# --- .zkey export -------------------------------------------------------------------------------


def test_exported_zkey_reimports_and_proves_under_original_vk(tmp_path):
    """The H-basis acceptance test: the re-imported key proves with the circom reduction (as
    snarkjs, rapidsnark and groth16-zorch do); the proof must verify under the ORIGINAL VK."""
    pk, vk = g.setup_circom(MUL)
    assert pk.zkey_exportable
    zkey = tmp_path / "circuit.zkey"
    g.export_zkey(pk, str(zkey))
    pk2, vk2 = g.import_zkey(str(zkey), MUL)
    assert json.loads(vk2.to_json()) == json.loads(vk.to_json())
    verifier = g.Verifier(vk)
    assert verifier.verify(g.prove(pk2, {"a": 3, "b": 11}), [33])
    wtns = tmp_path / "w.wtns"
    g.generate_witness(pk, {"a": 5, "b": 7}, str(wtns))
    proof = g.prove_wtns(pk2, str(wtns))
    assert verifier.verify(proof, [35])
    assert not verifier.verify(proof, [36])
    # Exporting the re-imported key reproduces the exported file.
    g.export_zkey(pk2, str(tmp_path / "again.zkey"))
    assert (tmp_path / "again.zkey").read_bytes() == zkey.read_bytes()


def test_larger_circuit_export_round_trip(tmp_path):
    pk, vk = g.setup_circom(CHAIN, [g.circomlib_path(2)])
    zkey, wtns = tmp_path / "chain.zkey", tmp_path / "chain.wtns"
    g.export_zkey(pk, str(zkey))
    public = g.generate_witness(pk, {"x": 3, "y": 5}, str(wtns))
    assert public[1] == 5
    pk2, _ = g.import_zkey(str(zkey))
    assert g.Verifier(vk).verify(g.prove_wtns(pk2, str(wtns)), public)


def test_snarkjs_fixture_reexports_byte_identical(tmp_path):
    pk, _ = g.import_zkey(str(FIXTURES / "mul.zkey"))
    assert pk.zkey_exportable
    out = tmp_path / "mul.zkey"
    g.export_zkey(pk, str(out))
    assert out.read_bytes() == (FIXTURES / "mul.zkey").read_bytes()
    # Saved and reloaded, the key still carries the contributions section.
    pk.save(str(tmp_path / "pk"))
    g.export_zkey(g.ProvingKey.load(str(tmp_path / "pk")), str(tmp_path / "again.zkey"))
    assert (tmp_path / "again.zkey").read_bytes() == out.read_bytes()


def test_bls12_381_export_writes_bls_moduli(tmp_path):
    pk, _ = g.setup_circom(MUL, curve="bls12-381")
    out = tmp_path / "bls.zkey"
    g.export_zkey(pk, str(out))
    b = out.read_bytes()
    # Section 2 (Groth16 header) follows section 1 (12-byte header + 4-byte body).
    pos = 12 + 12 + 4
    assert struct.unpack("<IQ", b[pos : pos + 12])[0] == 2
    n8q = struct.unpack("<I", b[pos + 12 : pos + 16])[0]
    assert n8q == 48
    n8r_at = pos + 16 + n8q
    n8r = struct.unpack("<I", b[n8r_at : n8r_at + 4])[0]
    r = int.from_bytes(b[n8r_at + 4 : n8r_at + 4 + n8r], "little")
    assert (n8r, r) == (32, g.scalar_field("bls12-381"))


def test_saved_new_key_stays_exportable(tmp_path):
    pk, vk = g.setup_circom(MUL)
    pk.save(str(tmp_path / "pk"))
    pk2 = g.ProvingKey.load(str(tmp_path / "pk"))
    assert pk2.zkey_exportable
    g.export_zkey(pk, str(tmp_path / "a.zkey"))
    g.export_zkey(pk2, str(tmp_path / "b.zkey"))
    assert (tmp_path / "a.zkey").read_bytes() == (tmp_path / "b.zkey").read_bytes()


@pytest.mark.parametrize("tag", ["bn254", "bls12_381"])
def test_pre_0_4_native_keys_are_not_exportable(tmp_path, tag):
    """Keys saved by groth16py 0.3.0 have their H query in arkworks' libsnark basis; exporting
    them would make snarkjs-compatible provers produce invalid proofs, so it is refused. They
    still load and prove with groth16py (tests/test_compat_v0_3.py)."""
    pk = g.ProvingKey.load(str(FIXTURES / "v0_3" / f"mul_{tag}.pk"))
    assert not pk.zkey_exportable
    with pytest.raises(g.SetupError, match="groth16py < 0.4"):
        g.export_zkey(pk, str(tmp_path / "x.zkey"))
    assert not (tmp_path / "x.zkey").exists()


def test_pre_0_4_imported_zkey_key_is_exportable(tmp_path):
    pk = g.ProvingKey.load(str(FIXTURES / "v0_3" / "mul_zkey_bn254.pk"))
    assert pk.zkey_exportable
    out = tmp_path / "x.zkey"
    g.export_zkey(pk, str(out))
    original = (FIXTURES / "mul.zkey").read_bytes()
    exported = out.read_bytes()
    # 0.3.0 did not keep the contributions section: everything but section 10 is identical.
    assert len(exported) == len(original) - 464 + 68
    assert exported[: len(exported) - 68 - 12] == original[: len(original) - 464 - 12]


# --- snarkjs proof JSON <-> calldata -----------------------------------------------------------


@pytest.mark.parametrize("curve,length", [("bn254", 256), ("bls12-381", 512)])
def test_proof_json_round_trip(curve, length):
    pk, vk = g.setup_circom(MUL, curve=curve)
    proof = g.prove(pk, {"a": 3, "b": 11})
    proof_json, public_json = g.calldata_to_snarkjs(proof, [33], curve=curve)
    doc = json.loads(proof_json)
    assert doc["protocol"] == "groth16"
    assert doc["curve"] == {"bn254": "bn128", "bls12-381": "bls12381"}[curve]
    assert json.loads(public_json) == ["33"]
    assert g.Verifier(vk).verify_snarkjs(proof_json, public_json)
    # The curve comes from the JSON; passing it explicitly is equivalent.
    for kw in ({}, {"curve": curve}):
        data, public = g.snarkjs_to_calldata(proof_json, public_json, **kw)
        assert data == proof and len(data) == length and public == [33]


def test_proof_json_errors():
    pk, _ = g.setup_circom(MUL)
    proof_json, public_json = g.calldata_to_snarkjs(g.prove(pk, {"a": 3, "b": 11}), [33])
    with pytest.raises(ValueError, match="curve"):
        g.snarkjs_to_calldata(proof_json, public_json, curve="bls12-381")
    with pytest.raises(g.EncodingError, match="Groth16"):
        g.snarkjs_to_calldata(proof_json.replace("groth16", "plonk"), public_json)
    with pytest.raises(g.EncodingError):
        g.snarkjs_to_calldata(proof_json, json.dumps([str(g.scalar_field())]))
    bad = json.loads(proof_json)
    bad["pi_a"][1] = str(int(bad["pi_a"][1]) + 1)  # off the curve
    with pytest.raises(g.EncodingError):
        g.snarkjs_to_calldata(json.dumps(bad), public_json)
    with pytest.raises(g.EncodingError):
        g.calldata_to_snarkjs(b"\x00" * 255, [33])
    with pytest.raises(g.EncodingError):
        g.calldata_to_snarkjs(g.prove(pk, {"a": 3, "b": 11}), [g.scalar_field()])
