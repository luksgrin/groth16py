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

# native mode (modern .r1cs): setup, then prove (§8, §9)
pk, vk = groth16py.setup("circuit.r1cs")            # unsafe single-party — labelled (§8, §14)

# prove from a precomputed .wtns witness (always available, pure Rust, no protoc):
proof = groth16py.prove_wtns(pk, "circuit.wtns")    # -> eth bytes (§6b)

# or generate the witness in-process from a circom-witnesscalc graph (needs the `native`
# feature; see below):
proof = groth16py.prove(pk, "circuit_graph.bin", inputs)
```

### Native proving & in-process witness generation

Witness generation is built into the library and runs **in-process, pure Rust, no wasmer**:
`prove(pk, graph, inputs)` evaluates a `circom-witnesscalc` **graph** to compute the witness,
then proves. The graph is a per-circuit build artifact (like `.wasm`/`.r1cs`), produced once
by the pure-Rust `build-circuit` CLI — that tool embeds the circom compiler, so it can only
ever be a build-time tool, never a library dependency.

Two entry points:

- `prove(pk, graph_path, inputs)` — in-process witness gen from a circom-witnesscalc graph.
- `prove_wtns(pk, wtns_path)` — prove from a precomputed `.wtns` witness (from any tool),
  when you'd rather generate the witness as a separate step.

Build tiers:

- **Wheels / `maturin`** bundle in-process `prove` (the `native` feature), so `pip install`
  users get it with **no build tools**. Building the wheel **from source** needs `protoc`
  (circom-witnesscalc serializes its graph with protobuf).
- **`cargo test` / the Rust crypto core** use the default (no-native) features and need
  **no protoc** — encoding, verify, setup, `prove_wtns`, and the Solidity emitter are all
  pure arkworks.

Nothing here uses wasmer; witness generation is graph-based pure Rust either way.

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
  r1cs.rs               # pure-Rust circom .r1cs reader, no wasmer (§9.1)
  witness.rs            # witness generation via circom-witnesscalc, pure Rust (§9)
  prove.rs              # proving via ark-groth16 (§9)
  setup.rs              # local setup / ceremony import (§8)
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

Witness generation is the only place WASM would enter (§9.1). Instead of `ark-circom`'s
bundled wasmer runtime, we use **`circom-witnesscalc`** (iden3), which evaluates a
precompiled circuit **graph** in pure Rust. The `.r1cs` is read by our own binary-format
parser (`r1cs.rs`). Nothing in the crate depends on wasmer, which also removes the
trickiest cross-platform wheel-packaging risk.

## Development

Python tooling is [uv](https://docs.astral.sh/uv/)-based; the extension builds with maturin.
Because the wheel bundles in-process witness generation, `maturin` builds need `protoc`
(`brew install protobuf` / `apt install protobuf-compiler`). The Rust-only `cargo test`
does not.

```sh
cargo test                       # Rust core (encoding, verify, setup, prove, emitter) — no protoc

uv venv                          # create .venv
uv pip install maturin pytest    # install build + test tooling into it
uv run maturin develop           # build the extension (native, in-process prove) into .venv
uv run pytest                    # Python acceptance tests (§11)
```

## Milestones (§15)

1. **M1** — encoding + VK import (§5, §6)
2. **M2** — verification, WASM-free (§10)
3. **M3** — Solidity emitter (both styles); reproduce `tests/fixtures/Verifier.sol` (§7)
4. **M4** — witness + prove, pure Rust (`.wtns` reader default; `circom-witnesscalc` graph under `native`) (§9) ✓ core
5. **M5** — setup: native single-party over a circom `.r1cs` (§8) ✓ core
6. **M6** — packaging: abi3 wheels + CI (§13)

## Security (§14)

Native setup is **single-party, not a ceremony** — never use its output for mainnet value;
import ceremony VKs for production. On-curve + correct-subgroup checks are enforced on all
imported points. The proving RNG is seeded from a secure source, never a fixed seed.

## License

**GPL-3.0.** In-process witness generation links the circom compiler (GPL-3.0) to build the
witness graph, so the whole library is distributed under GPL-3.0 — see [`LICENSE`](./LICENSE).
The emitted Solidity verifier templates carry their own MIT headers (Christian Reitwiessner /
OKIMS) and are independent outputs.
