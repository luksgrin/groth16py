"""Backward compatibility with key files written by groth16py 0.3.0.

`tests/fixtures/v0_3/` holds proving keys, verifying keys and proofs that groth16py 0.3.0
(arkworks 0.5) saved for `mul.circom`:

- `mul_bn254.*` / `mul_bls12_381.*` — `setup_circom(..., curve=...)` keys, `pk.save`, `vk.save`,
  and a proof of `a=3, b=11` (public output `c=33`) made by `prove`;
- `mul_zkey_bn254.pk` — `import_zkey("mul.zkey", "mul.circom")` saved with `pk.save`.

Later versions must keep loading these files, proving with them, verifying the old proofs, and
writing them back byte-for-byte (the persisted formats are arkworks `CanonicalSerialize`).
"""

from pathlib import Path

import pytest

import groth16py as g

V03 = Path(__file__).parent / "fixtures" / "v0_3"
INPUTS = {"a": 3, "b": 11}
PUBLIC = [33]


@pytest.mark.parametrize("tag,curve", [("bn254", "bn254"), ("bls12_381", "bls12-381")])
def test_v0_3_native_keys_load_prove_verify(tmp_path, tag, curve):
    pk = g.ProvingKey.load(str(V03 / f"mul_{tag}.pk"))
    vk = g.VerifyingKey.load(str(V03 / f"mul_{tag}.vk"))
    assert pk.curve == curve and vk.curve == curve
    verifier = g.Verifier(vk)

    old_proof = (V03 / f"mul_{tag}.proof").read_bytes()
    assert verifier.verify(old_proof, PUBLIC)

    proof = g.prove(pk, INPUTS)
    assert len(proof) == len(old_proof)
    assert verifier.verify(proof, PUBLIC)
    assert not verifier.verify(proof, [34])

    # The persisted formats are stable: re-saving reproduces the 0.3.0 bytes.
    pk.save(str(tmp_path / "pk"))
    vk.save(str(tmp_path / "vk"))
    assert (tmp_path / "pk").read_bytes() == (V03 / f"mul_{tag}.pk").read_bytes()
    assert (tmp_path / "vk").read_bytes() == (V03 / f"mul_{tag}.vk").read_bytes()


def test_v0_3_imported_zkey_key_loads_and_proves(tmp_path):
    pk = g.ProvingKey.load(str(V03 / "mul_zkey_bn254.pk"))
    vk = g.VerifyingKey.from_snarkjs_file(str(V03.parent / "mul_vk.json"))
    proof = g.prove(pk, INPUTS)
    assert g.Verifier(vk).verify(proof, PUBLIC)
    pk.save(str(tmp_path / "pk"))
    assert (tmp_path / "pk").read_bytes() == (V03 / "mul_zkey_bn254.pk").read_bytes()
