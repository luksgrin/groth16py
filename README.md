# groth16py

A **general**, [arkworks](https://arkworks.rs)-backed Python library for the **BN254
Groth16** lifecycle — setup, witness generation, prove, verify, and Solidity verifier
export — with **no Node.js** and **no WASM runtime (pure Rust)**.

Not tied to any one circuit: the number of public inputs, the VK, and the circuit inputs
are all general. The tornado `withdraw` circuit is just the driving example.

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

# emit the Solidity verifier — general over nPublic; two ABI styles
sol = vk.to_solidity(style="snarkjs")               # canonical snarkjs ABI (default)
sol = vk.to_solidity(style="bytes")                 # websnark/tornado `bytes` ABI (compat)

# native mode — fully in-process from circom source (§8, §9)
pk, vk = groth16py.setup_circom("circuit.circom", ["path/to/circomlib"])  # unsafe single-party (§8, §14)
proof = groth16py.prove(pk, {"a": 3, "b": 4})       # witness computed in-process -> eth bytes (§6b)

# or, without the circom compiler, prove from a precomputed .wtns witness:
pk, vk = groth16py.setup("circuit.r1cs")
proof = groth16py.prove_wtns(pk, "circuit.wtns")

# production path — import a snarkjs ceremony .zkey and prove against it (§8):
pk, vk = groth16py.import_zkey("circuit.zkey", "circuit.circom")   # verifies under the ceremony VK
proof = groth16py.prove(pk, inputs)
```

### Native proving: fully in-process, no external tools

`setup_circom` + `prove` do the **entire** circom → witness → proof pipeline in one process —
**pure Rust, no wasmer, no protoc, no external `circom`/`snarkjs`/Node**:

1. **Compile** — `setup_circom` links circom's own compiler crates (GPL, git-pinned) to turn
   `.circom` into `.r1cs` (for setup) + `.wasm` (the witness calculator). circom is pure Rust
   (LALRPOP only), so this needs no protoc/clang.
2. **Witness** — `prove(pk, inputs)` runs that `.wasm` under
   [`wasmi`](https://github.com/wasmi-labs/wasmi), a pure-Rust WASM **interpreter** (no native
   codegen, no wasmer), to compute the witness.
3. **Prove** — `ark-groth16` over the witness → the Ethereum `bytes` proof (§6b).

Escape hatch: `prove_wtns(pk, wtns_path)` proves from a `.wtns` witness produced by any tool,
for the default (non-native) build.

Build tiers:

- **Wheels / `maturin`** bundle the `native` feature (circom compiler + wasmi), so
  `pip install` users get in-process `setup_circom`/`prove` with **no build tools**. Building
  the wheel *from source* compiles the circom crates (pure Rust; ~1–2 min, no protoc/clang).
- **`cargo test` / the Rust crypto core** use the default (no-native) features — encoding,
  verify, `setup`, `prove_wtns`, and the Solidity emitter are pure arkworks, GPL-tooling-free,
  and build in seconds.

Nothing uses wasmer; the witness runtime is a pure-Rust interpreter.

### Solidity verifier styles

The emitter is a **template substitution**, not a reimplementation, and is general over any
BN254 Groth16 VK (nPublic, IC length, and constants are all parameterized):

- `style="snarkjs"` (default) — canonical `verifyProof(uint[2], uint[2][2], uint[2],
  uint[N])`, matching `snarkjs zkey export solidityverifier`. Use for fresh deployments.
- `style="bytes"` — websnark/tornado `verifyProof(bytes, uint256[N])` decoding `uint256[8]`
  with the §6b Fp2 word order. Use to match an already-deployed verifier of this shape;
  rendering with the withdraw VK reproduces `tests/fixtures/Verifier.sol` exactly (§11.2).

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
  r1cs.rs               # pure-Rust circom .r1cs reader + ConstraintSynthesizer (§9.1)
  witness.rs            # .wtns witness reader, pure Rust (§9)
  compile.rs            # in-process circom -> r1cs + wasm (circom crates, native) (§9.1)
  wasm_witness.rs       # circom .wasm run under wasmi, pure Rust (native) (§9.1)
  prove.rs              # proving via ark-groth16 (§9)
  setup.rs              # setup from .r1cs/.circom + import_zkey (ceremony) (§8)
  zkey.rs               # snarkjs .zkey (ceremony key) parser, native (§8)
  circom_reduction.rs   # snarkjs QAP reduction for zkey proving, native (§8)
  solidity.rs           # Solidity verifier emitter, 2 styles (§7)
templates/
  verifier_snarkjs.sol.tmpl   # canonical snarkjs ABI template (§7)
  verifier_bytes.sol.tmpl     # websnark/tornado `bytes` ABI template (§7)
python/groth16py/
  __init__.py           # re-exports the compiled extension
  _groth16py.pyi        # type stubs
  py.typed
tests/
  fixtures/Verifier.sol # ground-truth verifier for the `bytes`-style repro test (§11.2)
  ...                   # Rust + Python acceptance tests (§11)
```

### No wasmer — pure Rust

Instead of `ark-circom`'s bundled wasmer runtime, the circom `.wasm` witness calculator runs
under [`wasmi`](https://github.com/wasmi-labs/wasmi) — a pure-Rust WASM **interpreter** with
no native codegen. Circuit compilation uses circom's own pure-Rust compiler crates. Nothing
in the crate depends on wasmer, protoc, or clang, which removes the trickiest cross-platform
wheel-packaging risk entirely.

## Development

Python tooling is [uv](https://docs.astral.sh/uv/)-based; the extension builds with maturin.
No external build tools are needed (no protoc/clang/wasmer); a `maturin` build compiles the
circom compiler crates from source (~1–2 min), while the Rust-only `cargo test` skips them.

```sh
cargo test                       # Rust core (encoding, verify, setup, prove_wtns, emitter) — seconds

uv venv                          # create .venv
uv pip install maturin pytest    # install build + test tooling into it
uv run maturin develop           # build the extension (native: circom + wasmi) into .venv
uv run pytest                    # Python acceptance tests (§11)
```

## Milestones (§15)

1. **M1** — encoding + VK import (§5, §6)
2. **M2** — verification, WASM-free (§10)
3. **M3** — Solidity emitter (both styles); reproduce `tests/fixtures/Verifier.sol` (§7)
4. **M4** — witness + prove, fully in-process (circom compiler + wasmi under `native`; `.wtns` reader default) (§9) ✓
5. **M5** — setup: native single-party (`.r1cs`/`.circom`) **+ ceremony `.zkey` import** (§8) ✓
6. **M6** — packaging: abi3 wheels + CI (§13)

M1–M5 are validated end-to-end, including the **real tornado `withdraw` circuit** (ported to
circom 2 in [`circuits/`](./circuits)): in-process compile → setup → wasmi witness → prove →
verify, 28k constraints (§11.6).

## Security (§14)

Native setup is **single-party, not a ceremony** — never use its output for mainnet value;
import ceremony VKs for production. On-curve + correct-subgroup checks are enforced on all
imported points. The proving RNG is seeded from a secure source, never a fixed seed.

## License

**GPL-3.0.** In-process witness generation links the circom compiler (GPL-3.0) to build the
witness graph, so the whole library is distributed under GPL-3.0 — see [`LICENSE`](./LICENSE).
The emitted Solidity verifier templates carry their own MIT headers (Christian Reitwiessner /
OKIMS) and are independent outputs.
