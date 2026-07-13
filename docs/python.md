# Python guide

**`groth16py`** exposes the full Groth16 lifecycle to Python via PyO3. It ships type stubs (`_groth16py.pyi`), so IDEs and `mypy`/`pyright` get typing.

## Installing

```bash
pip install groth16py
```

Available on [PyPI](https://pypi.org/project/groth16py/). Wheels are self-contained (`abi3`, Python ≥ 3.9) — no Rust toolchain, no Node, no npm. To build from source instead (see [Publishing](publishing.md)):

```bash
maturin build --release
pip install target/wheels/groth16py-*.whl
```

## Track 2 — modern (circom-2), fresh circuit

Everything in-process: compile → single-party setup → witness → prove → verify → emit a verifier. The vendored circom-2 circuit and circomlib mean nothing is external.

```python
import groth16py

pk, vk = groth16py.setup_circom(groth16py.circuit_path("withdraw", 2),
                                [groth16py.circomlib_path(2)])   # or your own .circom
proof = groth16py.prove(pk, inputs)             # circom-2 witness via wasmi
assert groth16py.Verifier(vk).verify(proof, public_inputs)

open("Verifier.sol", "w").write(vk.to_solidity(style="bytes"))  # deploy, then verify on-chain
```

!!! warning "Single-party setup is dev-grade"
    `setup` / `setup_circom` generate a fresh CRS with a one-party toxic-waste secret — **never** use their output for mainnet value. Import a real ceremony with `import_zkey`, or reuse a deployed legacy key (Track 1).

## Track 1 — legacy, target a deployed verifier

Recompile the circom-1 circuit from source (wire-identical to `circom@0.0.35`), import the **deployed** key, and prove — the already-deployed `Verifier.sol` accepts the result, with no redeploy and no Node.

```python
import groth16py

# 1. Recompile from source — same wire order as the deployed circuit:
groth16py.compile_legacy(groth16py.circuit_path("withdraw"),   # circom-1 source
                         [groth16py.circomlib_path(1)],        # circom-1 circomlib
                         out="withdraw.json")
# 2. Import the deployed key (websnark .bin; a snarkjs-0.1.x .json works too):
pk, vk = groth16py.import_websnark_pk("withdraw_proving_key.bin",
                                      "withdraw_verification_key.json", "withdraw.json")
# 3. circom-1 witness in-process (boa), prove on the auto-detected FFT domain, verify:
proof = groth16py.prove_legacy(pk, "withdraw.json", inputs)
assert groth16py.Verifier(vk).verify(proof, public_inputs)
```

!!! tip "Already have a witness?"
    If a legacy-order `.wtns` exists (from any tool), skip `prove_legacy` and use `prove_wtns(pk, "withdraw.wtns")`.

## Verifying existing proofs

No circuit needed — ingest a snarkjs/websnark VK and proof and check the pairing:

```python
vk = groth16py.VerifyingKey.from_snarkjs_file("verification_key.json")
groth16py.Verifier(vk).verify(proof_bytes, public_inputs)          # Ethereum `bytes` proof
groth16py.Verifier(vk).verify_snarkjs(proof_json, public_json)     # snarkjs JSON proof
```

## API reference

### Setup & import

- `setup_circom(circom_path, link_libraries=[]) -> (ProvingKey, VerifyingKey)` — compile a circom-2 source in-process, then single-party setup. Dev-grade.
- `setup(r1cs_path) -> (ProvingKey, VerifyingKey)` — single-party setup from a `.r1cs`. Dev-grade.
- `import_zkey(zkey_path, circom_path=None, link_libraries=[]) -> (ProvingKey, VerifyingKey)` — import a snarkjs ceremony `.zkey` (the production path). Pass `circom_path` to also carry the `.wasm` for `prove`.
- `import_websnark_pk(bin_path, vk_json_path, circuit_json_path) -> (ProvingKey, VerifyingKey)` — the **deployed** websnark `.bin` key.
- `import_snarkjs_pk(pk_json_path, vk_json_path) -> (ProvingKey, VerifyingKey)` — a snarkjs-0.1.x `"groth"` JSON key.

### Compile

- `compile_legacy(circom_path, link_libraries=[], out=None) -> str` — compile a **circom-1** source (runs `circom@0.0.35` under boa), wire-identical to the original. Returns the circuit JSON; writes to `out` if given.

### Prove

- `prove(pk, inputs) -> bytes` — circom-2 witness (wasmi) + prove; needs a `pk` from `setup_circom` / `import_zkey(..., circom)`.
- `prove_legacy(pk, circuit_json_path, inputs) -> bytes` — circom-1 witness (boa) + legacy prove.
- `prove_wtns(pk, wtns_path) -> bytes` — prove from a precomputed `.wtns`.

`inputs` maps each named signal to an `int` or nested lists of `int`. All return the Ethereum `bytes` proof blob (`uint256[8]`).

### Verify

- `Verifier(vk).verify(proof: bytes, public_inputs: list[int]) -> bool`
- `Verifier(vk).verify_snarkjs(proof_json: str, public_json: str) -> bool`

### Keys

- `VerifyingKey.from_snarkjs(json) / from_snarkjs_file(path)` · `to_json()` · `save(path)` / `load(path)`
- `to_solidity(pragma="^0.8.29", contract_name="Verifier", style="snarkjs" | "bytes")` — emit a Solidity verifier.
- `to_vyper(pragma="~=0.4.0", contract_name="Verifier", style="snarkjs" | "bytes")` — emit a **Vyper 0.4.x** verifier. Same VK constants and `(c1, c0)` G2 order as the Solidity output, so one proof verifies against both. `contract_name` is cosmetic (a `.vy` is named by its file).
- `ProvingKey.save(path)` / `load(path)` — persist the CRS (+ `.wasm`) to reuse without recompiling.

### Vendored assets

- `circomlib_path(version) -> str` — path to the vendored circomlib `circuits/` dir (`1` = circom-1, `2` = circom-2), for `link_libraries`.
- `circuit_path(name="withdraw", version=1) -> str` — path to a vendored circuit source.
