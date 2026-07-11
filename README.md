# groth16py

An [arkworks](https://arkworks.rs)-backed Python library for the **BN254 Groth16**
lifecycle — setup, witness generation, prove, verify, and Solidity verifier export —
with **no Node.js**.

`pip install groth16py`: `abi3` wheels, no Rust toolchain at install time. Sits alongside
[`pedersenpy`](https://github.com/luksgrin/pedersen-py) in the `<primitive>py` family.

> **Status:** scaffold. Module layout and public API are in place; cryptographic bodies are
> `todo!()` stubs pending implementation per the milestones below. See
> [`groth16py-spec.md`](./groth16py-spec.md) for the authoritative spec (section numbers
> referenced throughout the source).

## Why

Replaces the Node-based proving/verification shim (`scripts/prove.js`) in `tornadopy` with
a pip-installable, Node-free component. Supersedes `zkpy` (wraps circom/snarkjs, needs Node)
and `python-snarks` (pure-Python, alpha `wasmer`, "research only").

**Guiding principle — composition, not reimplementation (§1.1):** every cryptographic
capability maps to an existing arkworks / circom-compat crate. This repo is *glue* — PyO3
bindings, encoding adapters, and a Solidity template — never new crypto.

## API sketch (§10)

```python
import groth16py

# construct a verifier from a snarkjs VK
vk = groth16py.VerifyingKey.from_snarkjs_file("withdraw_verification_key.json")
verifier = groth16py.Verifier(vk)

# verify (no WASM involved)
verifier.verify(proof_bytes, [root, nullifierHash, recipient, relayer, fee, refund])
verifier.verify_snarkjs(proof_json, public_json)

# emit the Solidity verifier
sol = vk.to_solidity(pragma="^0.8.29", contract_name="Verifier")

# native mode (modern .r1cs/.wasm): setup / prove
pk, vk = groth16py.setup("withdraw.r1cs")          # unsafe single-party — labelled (§8, §14)
proof = groth16py.prove(pk, "withdraw.wasm", "withdraw.r1cs", inputs)  # -> eth bytes
```

Two modes (§2):

- **Compat/import mode (no redeploy):** ingest an existing snarkjs VK/proof to verify and
  to regenerate the identical `Verifier.sol`. Needs only VK + proofs — no circuit. WASM-free.
- **Native mode (one redeploy):** recompile with modern circom → setup → witness → prove →
  verify → emit `Verifier.sol`, entirely through this library.

## Layout (§4)

```
Cargo.toml              # Rust core crate (cdylib + rlib)
pyproject.toml          # maturin build backend, abi3
src/
  lib.rs                # PyO3 module definition
  error.rs              # Result -> Python exception mapping (§10)
  encoding.rs           # snarkjs/ethereum <-> arkworks conversions (§6)
  vk.rs                 # VerifyingKey: import/export/serialize (§5)
  verify.rs             # proof verification, WASM-free (§10)
  witness.rs            # witness generation via ark-circom (§9)
  prove.rs              # proving via ark-groth16 (§9)
  setup.rs              # local setup / ceremony import (§8)
  solidity.rs           # Solidity verifier emitter (§7)
templates/
  verifier.sol.tmpl     # Solidity verifier template (§7)
python/groth16py/
  __init__.py           # re-exports the compiled extension
  _groth16py.pyi        # type stubs
  py.typed
tests/                  # Rust + Python acceptance tests (§11)
```

## Development

```sh
cargo test                 # Rust unit / encoding round-trip tests (§11.1)
maturin develop            # build + install the extension into the active venv
pytest                     # Python acceptance tests (§11)
```

## Milestones (§15)

1. **M1** — encoding + VK import (§5, §6)
2. **M2** — verification, WASM-free (§10)
3. **M3** — Solidity emitter; reproduce `contracts/Verifier.sol` (§7)
4. **M4** — witness + prove via `ark-circom` (§9)
5. **M5** — setup: single-party + ceremony import (§8)
6. **M6** — packaging: abi3 wheels + CI (§13)

## Security (§14)

Native setup is **single-party, not a ceremony** — never use its output for mainnet value;
import ceremony VKs for production. On-curve + correct-subgroup checks are enforced on all
imported points. The proving RNG is seeded from a secure source, never a fixed seed.

## License

MIT OR Apache-2.0.
