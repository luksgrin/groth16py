# groth16py

A **general**, [arkworks](https://arkworks.rs)-backed Python library for the **BN254
Groth16** lifecycle — setup, witness generation, prove, verify, and Solidity verifier
export — in **pure Rust**, with **no Node.js** and **no wasmer/V8** at install or run time.

Not tied to any one circuit: the number of public inputs, the VK, and the circuit inputs
are all general. It spans **both** Groth16 generations — the modern circom-2 / snarkjs-ceremony
stack **and** the legacy circom-1 / snarkjs-0.1.x / websnark stack — so it can generate a proof
that an **already-deployed** legacy verifier accepts, with no redeploy and no Node. The tornado
`withdraw` circuit is the driving example.

**Guiding principle — composition, not reimplementation:** almost every capability maps to an
existing arkworks / circom crate; this repo is *glue* — PyO3 bindings, encoding adapters, and a
Solidity template. The one deliberate exception is legacy proving, where no maintained crate
exists (see [the toolchain landscape](#the-toolchain-landscape)).


## Features

| | |
|---|---|
| **Verify** | in-process, pairing-only (no witness, no WASM); Ethereum `bytes` or snarkjs JSON proof layouts |
| **Prove (modern)** | fully in-process from `.circom` — circom-2 compiler + `wasmi`, no wasmer/protoc/Node |
| **Prove (legacy)** | import a websnark `.bin` or snarkjs-0.1.x `.json` key and produce proofs a **deployed** verifier accepts; circom-1 witness runs in a pure-Rust JS engine — no Node |
| **Setup** | single-party from `.r1cs`/`.circom` (labelled unsafe), **or import a snarkjs ceremony `.zkey`** (production path) |
| **Solidity export** | general over any BN254 VK; canonical snarkjs `(a,b,c)` or websnark `bytes` ABI; reproduces a deployed verifier's constants byte-for-byte; anvil-verified |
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
# Verify existing snarkjs/websnark proofs — no circuit needed:
vk = groth16py.VerifyingKey.from_snarkjs_file("verification_key.json")
groth16py.Verifier(vk).verify(proof_bytes, public_inputs)

# Prove against a trusted-setup ceremony key (modern production path):
pk, vk = groth16py.import_zkey("circuit.zkey", "circuit.circom")
proof = groth16py.prove(pk, inputs)

# Prove from a precomputed witness produced by any tool:
proof = groth16py.prove_wtns(pk, "circuit.wtns")
```


## The toolchain landscape

Groth16 tooling comes in two generations that are **wire-incompatible**: a proof verifies only
if the proving key, the witness, and the prover's FFT domain all agree. groth16py implements
both generations and bridges the encodings, so you can meet an existing deployment where it is.

### The tools

| Tool | Gen | Role | Artifact / convention |
|---|---|---|---|
| **circom-1** (`circom@0.0.35`, Node) | legacy | circuit compiler | one JSON (e.g. `withdraw.json`): R1CS **+ templates as `eval`-able JS** witness code |
| **circom-2** (iden3/circom, Rust) | modern | circuit compiler | `.r1cs` + a `.wasm` witness calculator |
| **snarkjs 0.1.x** (`"groth"`, Node) | legacy | setup / prove / verify / Solidity | proving-key JSON (`polsA/B/C`, `A/B1/B2/C`, `hExps`, `vk_*`); FFT generator **g=5** |
| **websnark** (browser, WASM, Node) | legacy | prover | binary proving key `.bin` (Montgomery); FFT generator **g=7** |
| **snarkjs** (modern) | modern | ceremony / prove / verify | `.zkey` (Montgomery binary); `CircomReduction` QAP |
| **arkworks** | — | the crypto core groth16py is built on | native two-adic root of unity = generator **g=5** |

The classic legacy pipeline (Tornado): `circom-1` compiles → `snarkjs setup` makes the
proving/verification keys → `websnark buildpkey` re-encodes the PK JSON to `.bin` → the browser
`websnark` prover proves → `snarkjs generateverifier` emits `Verifier.sol`.

### The four axes that must line up

Get any one of these wrong and the pairing check fails:

1. **Witness calculator.** circom-2 emits a `.wasm` module. circom-1 emits **JavaScript**
   embedded in the circuit JSON — template functions `eval`-ed against a `ctx` host object
   (`setSignal`/`getSignal`/`callFunction`/…) with a `big-integer`-style API. There is no
   `.wasm`; running it needs a JS engine.

2. **FFT domain generator.** Setup places the R1CS constraints on the powers of a root of unity
   ω; the prover must interpolate the quotient polynomial `H` on the **same** ω. snarkjs 0.1.x
   and arkworks derive ω from generator **g=5**; websnark uses **g=7** (`buildFFT(…, 7)`). A key
   made under one and proven under the other yields an off-domain `H` → invalid proof. **The
   generator is not stored in the key.**

3. **Proving-key encoding.**

   | | field form | point at infinity | Fp2 order |
   |---|---|---|---|
   | snarkjs 0.1.x JSON | decimal, standard form | `z == 0` (projective `[x, y, z]`) | `(c0, c1)` |
   | websnark `.bin` | Montgomery, little-endian | `(0, 1)` | `(c0, c1)` |
   | modern `.zkey` | Montgomery, binary framed | `(0, 0)` | `(c0, c1)` |

   …plus the Ethereum G2 Fp2 **word swap** in proof/VK byte layouts.

4. **QAP reduction.** `LibsnarkReduction` (arkworks native), `CircomReduction` (snarkjs modern
   `.zkey`), and websnark's `H = top-N coefficients of A·B` on the g-domain are three different
   `H` layouts for the same circuit.

### How groth16py replicates each

| To replicate | How | API |
|---|---|---|
| circom-2 witness | circom compiler crates → `.wasm` → [`wasmi`](https://github.com/wasmi-labs/wasmi) interpreter | `setup_circom`, `prove` |
| **circom-1 witness** | runs the `eval`-able templates in [**boa**](https://github.com/boa-dev/boa), a pure-Rust JS engine — no Node/V8 | `prove_legacy` |
| modern `.zkey` proving | `CircomReduction` | `import_zkey` + `prove` |
| **websnark / snarkjs-0.1.x proving** | a manual **g=7/g=5 NTT** Groth16 prover; the domain is **auto-detected** (build on each, keep the one that verifies against the key's own VK) | `import_websnark_pk` / `import_snarkjs_pk` + `prove_legacy` / `prove_wtns` |
| all three key encodings | encoding adapters normalize Montgomery↔standard, the infinity conventions, and the Fp2/word order into arkworks points | the importers above |
| snarkjs / websnark verifier | pure-arkworks pairing + both Solidity ABIs | `Verifier`, `to_solidity` |

### Recipes

**Modern — fresh circuit, one deploy:**

```python
pk, vk = groth16py.setup_circom("circuit.circom")   # or import_zkey(...) for a real ceremony
proof  = groth16py.prove(pk, {"a": 3, "b": 4})
open("Verifier.sol", "w").write(vk.to_solidity())    # style="snarkjs" (default)
```

**Legacy Mode A — prove for an already-deployed verifier, no redeploy, no Node:**

```python
# The deployed Tornado key is the websnark .bin (a snarkjs-0.1.x .json works the same way).
pk, vk = groth16py.import_websnark_pk(
    "withdraw_proving_key.bin",          # deployed proving key (Montgomery .bin)
    "withdraw_verification_key.json",    # its VK
    "withdraw.json",                     # the circom-1 compiled circuit
)
# circom-1 witness is generated in-process (boa), then proven on the auto-detected FFT domain:
proof = groth16py.prove_legacy(pk, "withdraw.json", inputs)   # inputs: {signal: int | nested[]}
assert groth16py.Verifier(vk).verify(proof, public_inputs)
```

This is validated end-to-end: a `prove_legacy` proof for the Tornado `withdraw` circuit verifies
**on-chain against the deployed `Verifier.sol`** (anvil `verifyProof == true`; tampered inputs →
`false`), with no Node.js anywhere. If you already have a legacy-order witness from any tool, use
`prove_wtns(pk, "withdraw.wtns")` instead of `prove_legacy`.


## Build tiers

- **Wheels / `maturin`** bundle the `native` feature (circom-2 compiler + `wasmi` + `boa`), so
  `pip install` users get in-process `setup_circom` / `prove` / `prove_legacy` with **no build
  tools**. Building the wheel *from source* compiles the circom and boa crates (pure Rust; a few
  minutes, no protoc/clang).
- **`cargo test` / the crypto core** use the default (no-native) features — encoding, verify,
  `setup`, `prove_wtns`, and the Solidity emitter are pure arkworks, GPL-tooling-free, and build
  in seconds.


## Solidity verifier styles

The emitter is a **template substitution**, not a reimplementation, and is general over any
BN254 Groth16 VK (nPublic, IC length, and constants are all parameterized):

- `style="snarkjs"` (default) — canonical `verifyProof(uint[2], uint[2][2], uint[2], uint[N])`,
  matching `snarkjs zkey export solidityverifier`. Use for fresh deployments.
- `style="bytes"` — websnark/tornado `verifyProof(bytes, uint256[N])`, decoding `uint256[8]`
  with the Fp2 word order. Reproduces a deployed tornado verifier's constants byte-for-byte.


## Documentation

- **Rust** — `cargo doc --features native --no-deps` (→ `target/doc/groth16py/index.html`).
- **Python** — `uv run pdoc groth16py -o docs/python` (reads the compiled module's docstrings).

Both are built and uploaded as artifacts by the `docs` workflow. The crate is **not on
crates.io / docs.rs**: the `native` feature depends on circom's compiler crates by git rev,
which crates.io rejects — so docs are built from source here.


## Potential improvements

- **Faster / cached witness generation.** Both witness backends are pure-Rust interpreters, so
  witness computation dominates large-circuit proving: `wasmi` for circom-2, and `boa` for
  circom-1 (~3–4 s for the 28k-constraint `withdraw` circuit, much of it re-parsing the ~19 MB
  circuit JSON on every call). Caching the parsed circuit / `.r1cs` / `.wasm` (or a JIT backend)
  would cut this; `prove_wtns` with an externally-computed witness is the escape hatch when
  latency matters.
- **More curves / proving systems.** BN254 Groth16 only, by design — BLS12-381, or PLONK/Halo2,
  would be additive.
- **Proof/VK interop formats.** Proofs are emitted as the Ethereum `bytes` blob; a snarkjs-JSON
  proof + `publicSignals` export (and its inverse) would round out interop.
- **Cross-platform wheels.** The manylinux/macOS/Windows matrix is written but only locally
  validated — the circom + boa crates building on **Windows** is the main unknown to confirm on CI.
- **On-chain parity for *native* proofs.** The legacy path is anvil-verified against the deployed
  verifier; deploying a freshly set-up verifier and checking a *native* (circom-2) proof on-chain
  would close the same loop for new deployments.
- **Ergonomics.** Richer input types (hex/decimal strings, not just ints), a fully-typed inputs
  mapping in the stubs, and finer-grained error messages.


## Security

Native setup is **single-party, not a ceremony** — never use its output for mainnet value;
import ceremony VKs (or a legacy deployed key) for production. On-curve + correct-subgroup checks
are enforced on all imported points. The proving RNG is seeded from a secure source, never a
fixed seed. Legacy proving self-checks each candidate proof against the key's own VK before
returning, so a domain/encoding mismatch fails closed rather than emitting a bad proof.


## License

**GPL-3.0.** In-process witness generation links the circom compiler (GPL-3.0), and the legacy
witness harness is derived from snarkjs 0.1.x (GPL-3.0), so the whole library is distributed
under GPL-3.0 — see [`LICENSE`](./LICENSE). The emitted Solidity verifier templates carry their
own MIT headers (Christian Reitwiessner / OKIMS) and are independent outputs.
