# groth16py

A **general**, [arkworks](https://arkworks.rs)-backed Python library for the **BN254
Groth16** lifecycle — setup, witness generation, prove, verify, and Solidity verifier
export — with **no Node.js** and **no WASM runtime (pure Rust)**.

Not tied to any one circuit: the number of public inputs, the VK, and the circuit inputs
are all general. The tornado `withdraw` circuit is just the driving example.

**Guiding principle — composition, not reimplementation:** every cryptographic
capability maps to an existing arkworks / circom-compat crate. This repo is *glue* — PyO3
bindings, encoding adapters, and a Solidity template — never new crypto.


## Features

| | |
|---|---|
| **Verify** | in-process, WASM-free; Ethereum `bytes` or snarkjs JSON proof layouts |
| **Solidity export** | general over any BN254 VK; canonical snarkjs `(a,b,c)` or websnark `bytes` ABI; reproduces a deployed verifier's constants; anvil-verified |
| **Prove** | fully in-process from `.circom` source — circom compiler + `wasmi` interpreter, no wasmer/protoc/Node/external tools |
| **Setup** | single-party from `.r1cs`/`.circom` (labelled unsafe), **or import a snarkjs ceremony `.zkey`** (production path) |
| **Pure Rust** | no wasmer, no protoc, no clang; `abi3` wheels install with no toolchain |


## Install

```sh
pip install groth16py     # abi3 wheels — no Rust, no Node, no build tools
```

## Quick start

A complete prove-and-verify, start to finish: prove you know two factors `a, b` of a public
product `c`, with the whole circom → witness → proof pipeline running in-process.

```python
import groth16py

# 1. A tiny circuit: c = a * b, with c the public output.
with open("mul.circom", "w") as f:
    f.write("""
pragma circom 2.0.0;
template Mul() {
    signal input a;
    signal input b;
    signal output c;
    c <== a * b;
}
component main = Mul();
""")

# 2. Setup — compiles the circuit in-process (single-party; UNSAFE for mainnet funds).
pk, vk = groth16py.setup_circom("mul.circom")

# 3. Prove a=3, b=4 — the witness is computed in-process by running the circuit.
proof = groth16py.prove(pk, {"a": 3, "b": 4})       # -> Ethereum `bytes` proof

# 4. Verify against the public output c = 12.
verifier = groth16py.Verifier(vk)
assert verifier.verify(proof, [12]) is True
assert verifier.verify(proof, [13]) is False

# 5. Emit a Solidity verifier for on-chain verification.
with open("Verifier.sol", "w") as f:
    f.write(vk.to_solidity())
```

Other entry points for the common flows:

```python
# Verify existing snarkjs/websnark proofs — no circuit needed (compat mode):
vk = groth16py.VerifyingKey.from_snarkjs_file("verification_key.json")
groth16py.Verifier(vk).verify(proof_bytes, public_inputs)

# Prove against a trusted-setup ceremony key (production path):
pk, vk = groth16py.import_zkey("circuit.zkey", "circuit.circom")
proof = groth16py.prove(pk, inputs)

# Prove from a precomputed witness produced by any tool:
proof = groth16py.prove_wtns(pk, "circuit.wtns")
```


### Native proving: fully in-process, no external tools

`setup_circom` + `prove` do the **entire** circom → witness → proof pipeline in one process —
**pure Rust, no wasmer, no protoc, no external `circom`/`snarkjs`/Node**:

1. **Compile** — `setup_circom` links circom's own compiler crates (GPL, git-pinned) to turn
   `.circom` into `.r1cs` (for setup) + `.wasm` (the witness calculator). circom is pure Rust
   (LALRPOP only)..
2. **Witness** — `prove(pk, inputs)` runs that `.wasm` under
   [`wasmi`](https://github.com/wasmi-labs/wasmi), a pure-Rust WASM **interpreter** to compute the witness.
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



### Solidity verifier styles

The emitter is a **template substitution**, not a reimplementation, and is general over any
BN254 Groth16 VK (nPublic, IC length, and constants are all parameterized):

- `style="snarkjs"` (default) — canonical `verifyProof(uint[2], uint[2][2], uint[2],
  uint[N])`, matching `snarkjs zkey export solidityverifier`. Use for fresh deployments.
- `style="bytes"` — websnark/tornado `verifyProof(bytes, uint256[N])` decoding `uint256[8]`
  with the Fp2 word order.

Two modes (§2):

- **Compat/import mode (no redeploy):** ingest an existing snarkjs VK/proof to verify and
  to regenerate the identical `Verifier.sol`. Needs only VK + proofs — no circuit. WASM-free.
- **Native mode (one redeploy):** recompile with modern circom → setup → witness → prove →
  verify → emit `Verifier.sol`, entirely through this library.


## Documentation

- **Rust** — `cargo doc --features native --no-deps` (→ `target/doc/groth16py/index.html`).
- **Python** — `uv run pdoc groth16py -o docs/python` (reads the compiled module's
  docstrings; → `docs/python/index.html`).

Both are built and uploaded as artifacts by the `docs` workflow. The crate is **not on
crates.io / docs.rs**: the `native` feature depends on circom's compiler crates by git rev,
which crates.io rejects — so docs are built from source here.

## Potential improvements

- **Faster witness generation.** `wasmi` is a pure-Rust *interpreter*, so witness generation
  dominates large-circuit proving (~40 s for the 28k-constraint `withdraw` circuit in an
  unoptimized dev build; much faster in a `--release` wheel). A JIT/AOT WASM backend or a
  graph-based calculator would cut this — at the cost of heavier build deps. The interpreter is
  the deliberate tradeoff for zero-tooling portability; `prove_wtns` with an externally-computed
  witness is the escape hatch when latency matters.
- **Compilation caching.** `setup_circom` / `import_zkey(circom=...)` recompile the circuit on
  each call; caching the `.r1cs`/`.wasm` (or exposing a `compile()` that returns them) would
  avoid the redundant work.
- **More curves / proving systems.** BN254 Groth16 only, by design — BLS12-381, or
  PLONK/Halo2, would be additive.
- **Proof/VK interop formats.** Proofs are emitted as the Ethereum `bytes` blob; a
  snarkjs-JSON proof + `publicSignals` export (and its inverse) would round out interop.
- **Cross-platform wheels.** The manylinux/macOS/Windows matrix is written but only locally
  validated — the circom crates building on **Windows** is the main unknown to confirm on real
  CI.
- **On-chain parity for native proofs.** The emitter + anvil parity is validated with a
  websnark proof; deploying a freshly set-up verifier and checking a *native* proof on-chain
  would close the loop.
- **Ergonomics.** Richer input types (hex/decimal strings, not just ints), a fully-typed inputs
  mapping in the stubs, and finer-grained error messages.

## Security

Native setup is **single-party, not a ceremony** — never use its output for mainnet value;
import ceremony VKs for production. On-curve + correct-subgroup checks are enforced on all
imported points. The proving RNG is seeded from a secure source, never a fixed seed.

## License

**GPL-3.0.** In-process witness generation links the circom compiler (GPL-3.0) to build the
witness graph, so the whole library is distributed under GPL-3.0 — see [`LICENSE`](./LICENSE).
The emitted Solidity verifier templates carry their own MIT headers (Christian Reitwiessner /
OKIMS) and are independent outputs.
