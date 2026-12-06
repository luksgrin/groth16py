# groth16py

A **general**, [arkworks](https://arkworks.rs)-backed Python library for the **Groth16**
lifecycle — setup, witness generation, prove, verify, and Solidity/Vyper verifier export in
**pure Rust** — over **BLS12-381** (recommended) and **BN254** (default, for compatibility with
existing deployments). The curve is a parameter: `curve="bls12-381"` or `curve="bn254"`.

> **Security note.** On 2026-12-06 the Ethereum Foundation
> [advised](https://blog.ethereum.org/2026/12/06/bn254-security-warning) that BN254 "should now
> be treated as insecure, including against classical, non-quantum attackers". The advisory
> publishes neither the attack nor a revised security level. groth16py 0.3 therefore adds
> **BLS12-381**, which has a larger security margin and is verifiable on Ethereum through the
> EIP-2537 precompiles live since Pectra. **Use BLS12-381 for anything new**, but read it as
> "not BN254" rather than "proven safe": it is also a pairing-friendly curve, and the curve is a
> parameter precisely so it can be swapped again. BN254 remains the default only so existing
> code, keys and deployed verifiers keep working unchanged. See [Curves](#curves) and
> [Security](#security).

Not tied to any one circuit: the number of public inputs, the VK, and the circuit inputs
are all general. It spans **both** Groth16 generations — the modern circom-2 / snarkjs-ceremony
stack **and** the legacy circom-1 / snarkjs-0.1.x / websnark stack — so it can generate a proof
that an **already-deployed** legacy verifier accepts, with no redeploy and no Node. The [tornado
`withdraw` circuit](https://github.com/tornadocash/tornado-core/blob/master/circuits/withdraw.circom) is the driving example.

Almost every capability maps to an
existing arkworks / circom crate; this repo is *glue* — PyO3 bindings, encoding adapters, and a
Solidity template. The one deliberate exception is legacy proving, where no maintained crate
exists (see [the toolchain landscape](#the-toolchain-landscape)).


## Features

| | |
|---|---|
| **Verify** | in-process, pairing-only (no witness, no WASM); Ethereum `bytes` or snarkjs JSON proof layouts |
| **Compile** | both generations in-process — circom-2 (compiler crates) **and** circom-1 (`circom@0.0.35` run in a pure-Rust JS engine, wire-identical to the original); circomlib + sources vendored |
| **Prove (modern)** | fully in-process from `.circom` — circom-2 compiler + `wasmi`, no wasmer/protoc/Node |
| **Prove (legacy)** | import a websnark `.bin` or snarkjs-0.1.x `.json` key and produce proofs a **deployed** verifier accepts; circom-1 witness runs in a pure-Rust JS engine — no Node |
| **Setup** | single-party from `.r1cs`/`.circom` (labelled unsafe), **or import a snarkjs ceremony `.zkey`** (production path) |
| **Curves** | **BLS12-381** and **BN254**, selected per key (`curve=`); keys remember their curve and every operation dispatches on it |
| **Verifier export** | BN254: **Solidity** *and* **Vyper (0.4.x)**, canonical snarkjs `(a,b,c)` or websnark `bytes` ABI; reproduces a deployed verifier's constants byte-for-byte. BLS12-381: **Vyper (0.4.x)** on the **EIP-2537** precompiles. All checked on-chain against library proofs |
| **Interop** | export the proving key as a snarkjs `.zkey` and witnesses as `.wtns`, convert snarkjs `proof.json` ⇄ calldata — so snarkjs, rapidsnark or [groth16-zorch](#gpu-proving-with-groth16-zorch-optional) (GPU) can do the proving step |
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

# 2. Setup — compiles the circuit in-process over BLS12-381's scalar field
#    (single-party; UNSAFE for mainnet funds).
pk, vk = groth16py.setup_circom("mul.circom", curve="bls12-381")
assert pk.curve == vk.curve == "bls12-381"

# 3. Prove a=3, b=4 — the witness is computed in-process by running the circuit.
proof = groth16py.prove(pk, {"a": 3, "b": 4})       # -> 512-byte Ethereum `bytes` proof

# 4. Verify against the public output c = 12.
verifier = groth16py.Verifier(vk)
assert verifier.verify(proof, [12]) is True
assert verifier.verify(proof, [13]) is False

# 5. Emit a Vyper verifier (EIP-2537 precompiles) for on-chain verification.
with open("Verifier.vy", "w") as f:
    f.write(vk.to_vyper())
```

Omit `curve=` (or pass `curve="bn254"`) for the 0.2.x behaviour: a BN254 key, a 256-byte proof,
and `vk.to_solidity()` / `vk.to_vyper()` on the alt_bn128 precompiles.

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

# Hand the proving step to another prover (snarkjs, rapidsnark, groth16-zorch):
groth16py.export_zkey(pk, "circuit.zkey")
groth16py.generate_witness(pk, inputs, "witness.wtns")
proof, public_inputs = groth16py.snarkjs_to_calldata(proof_json, public_json)
```


## GPU proving with groth16-zorch (optional)

The `.zkey` / `.wtns` export and proof-conversion APIs added in 0.4.0 exist to make
[**groth16-zorch**](https://github.com/fractalyze/groth16-zorch) usable as an **optional GPU
proving back end**, with groth16py as the front end: groth16py compiles the circuit, runs the
setup, computes the witness, exports the verifier and turns the proof into on-chain calldata;
groth16-zorch (a separate, third-party, Apache-2.0 project) only proves. The two exchange
standard circom/snarkjs files — groth16py does not depend on or import groth16-zorch.

```python
import groth16py

# Once per circuit (anywhere groth16py runs). groth16-zorch is BN254-only.
pk, vk = groth16py.setup_circom("circuit.circom", curve="bn254")
groth16py.export_zkey(pk, "circuit.zkey")
open("verification_key.json", "w").write(vk.to_json())
open("Verifier.vy", "w").write(vk.to_vyper(style="bytes"))

# Per proof: the witness, computed in-process by groth16py.
groth16py.generate_witness(pk, {"a": 3, "b": 11}, "witness.wtns")
```

```bash
# On a machine with Python 3.11 (Linux x86_64 or Apple Silicon macOS). groth16-zorch 0.1.2
# needs frx 0.10.1: it aborts with the 0.10.2 pip picks by default. GPU: see the tutorial.
pip install groth16-zorch==0.1.2 "frx==0.10.1" "frxlib==0.10.1" "zk-dtypes==0.0.16"
groth16-zorch circom prove circuit.zkey witness.wtns proof.json public.json
```

```python
# Back in groth16py: verify, convert to calldata, submit.
proof, public_inputs = groth16py.snarkjs_to_calldata(open("proof.json").read(),
                                                     open("public.json").read())
assert groth16py.Verifier(vk).verify(proof, public_inputs)
# on-chain: Verifier.verifyProof(proof, public_inputs)
```

The full step-by-step tutorial is in the docs:
[GPU proving with groth16-zorch](https://luksgrin.github.io/groth16py/gpu-proving/) (source:
[`docs/gpu-proving.md`](docs/gpu-proving.md)); the CI job `cross-tool (groth16-zorch prover)`
runs exactly that recipe against groth16-zorch from PyPI. Know the limits before choosing it:

- **BN254 only** — groth16-zorch cannot prove BLS12-381 circuits, which groth16py recommends for
  new work since the 2026-12-06 Ethereum Foundation BN254 advisory (see [Curves](#curves)).
- **CPython 3.11** (Linux x86_64, or macOS on Apple Silicon) for the proving step
  (groth16-zorch's `frxlib` dependency ships cp311 wheels only); the other steps run wherever
  groth16py does, and the files can be copied across. groth16-zorch 0.1.2 must be paired with
  `frx==0.10.1` (see the tutorial).
- **Only worthwhile for large circuits** — witness generation stays on the CPU in groth16py and
  only proving moves to the GPU. No performance figures are claimed here; measure your circuit.
- The same exported `.zkey` / `.wtns` also work with **snarkjs** (`snarkjs groth16 prove`, BN254
  and BLS12-381) and **rapidsnark** (`prover`, BN254); CI checks both.

**Exportable keys.** `export_zkey` works for keys from `setup` / `setup_circom` made by groth16py
≥ 0.4 and for `import_zkey` keys (re-exporting a snarkjs `.zkey` reproduces it byte for byte).
snarkjs-style provers compute the quotient with circom's QAP reduction, so since 0.4 native setup
generates its parameters in that basis; keys saved by earlier versions use arkworks' libsnark
basis, still load and prove with groth16py, but are refused by `export_zkey`
(`pk.zkey_exportable` is `False`) because other provers would turn them into invalid proofs.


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

The classic legacy pipeline (followed for example by [Tornado](https://github.com/tornadocash/tornado-core)): `circom-1` compiles → `snarkjs setup` makes the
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
| circom-2 compile + witness | circom compiler crates → `.r1cs` + `.wasm` → [`wasmi`](https://github.com/wasmi-labs/wasmi) interpreter | `setup_circom`, `prove` |
| **circom-1 compile** | runs the actual `circom@0.0.35` compiler in [**boa**](https://github.com/boa-dev/boa) (pure-Rust JS engine, no Node) — output is **wire-identical** to the original, so it stays compatible with the deployed keys | `compile_legacy` |
| **circom-1 witness** | runs the `eval`-able templates in boa | `prove_legacy` |
| modern `.zkey` proving | `CircomReduction` | `import_zkey` + `prove` |
| **websnark / snarkjs-0.1.x proving** | a manual **g=7/g=5 NTT** Groth16 prover; the domain is **auto-detected** (build on each, keep the one that verifies against the key's own VK) | `import_websnark_pk` / `import_snarkjs_pk` + `prove_legacy` / `prove_wtns` |
| all three key encodings | encoding adapters normalize Montgomery↔standard, the infinity conventions, and the Fp2/word order into arkworks points | the importers above |
| snarkjs / websnark verifier | pure-arkworks pairing + both Solidity ABIs | `Verifier`, `to_solidity` |

Both circomlibs and the circuit sources are **vendored in the wheel** (`circomlib_path(1|2)`,
`circuit_path(name, 1|2)`), so either track runs from a bare `pip install` — no npm, no Node, no
external checkout.

### Recipes

**Modern (Track 2) — fresh circuit, one deploy** (vendored circom-2 circuit + circomlib, nothing external):

```python
pk, vk = groth16py.setup_circom(groth16py.circuit_path("withdraw", 2),
                                [groth16py.circomlib_path(2)])   # or your own .circom / import_zkey(...)
proof  = groth16py.prove(pk, inputs)                             # circom-2 witness via wasmi
open("Verifier.sol", "w").write(vk.to_solidity(style="bytes"))  # deploy this, then verify on-chain
```

**Legacy (Track 1) — target an already-deployed verifier, no redeploy, no Node, no committed artifacts:**

```python
# 1. Recompile the circom-1 circuit from source — wire-identical to circom@0.0.35, so it stays
#    compatible with the deployed keys (both circuit source + circomlib are vendored):
groth16py.compile_legacy(groth16py.circuit_path("withdraw"),   # circom-1 source
                         [groth16py.circomlib_path(1)],        # circom-1 circomlib
                         out="withdraw.json")
# 2. Import the deployed key (websnark .bin; a snarkjs-0.1.x .json works the same way):
pk, vk = groth16py.import_websnark_pk("withdraw_proving_key.bin",
                                      "withdraw_verification_key.json", "withdraw.json")
# 3. circom-1 witness in-process (boa), prove on the auto-detected FFT domain, verify:
proof = groth16py.prove_legacy(pk, "withdraw.json", inputs)    # inputs: {signal: int | nested[]}
assert groth16py.Verifier(vk).verify(proof, public_inputs)
```

Both flows are validated end-to-end on the Tornado `withdraw` circuit: Track 1's recompiled
circuit is byte-identical (constraints + wire order) to the committed one and its proof verifies
**on-chain against the deployed `Verifier.sol`** (anvil `verifyProof == true`); Track 2's proof
verifies against a freshly emitted verifier.

This is validated end-to-end: a `prove_legacy` proof for the Tornado `withdraw` circuit verifies
**on-chain against the deployed `Verifier.sol`** (anvil `verifyProof == true`; tampered inputs →
`false`), with no Node.js anywhere. If you already have a legacy-order witness from any tool, use
`prove_wtns(pk, "withdraw.wtns")` instead of `prove_legacy`.


## Curves

| | `"bls12-381"` (recommended) | `"bn254"` (default, compatibility) |
|---|---|---|
| Status | larger security margin; see [Security](#security) | treat as insecure (Ethereum Foundation advisory, 2026-12-06) |
| circom prime | `bls12381` | `bn128` |
| Scalar field `r` | `groth16py.scalar_field("bls12-381")` (255-bit) | `groth16py.scalar_field("bn254")` (254-bit) |
| Proof bytes | 512: `A (G1, 128) ‖ B (G2, 256) ‖ C (G1, 128)`, EIP-2537 encoding | 256: `uint256[8]`, EIP-197 word order |
| EVM precompiles | EIP-2537 (`0x0b`–`0x11`, Prague/Pectra) | EIP-196/197 (`0x06`–`0x08`) |
| Verifier export | Vyper | Solidity, Vyper |
| Legacy paths (circom-1, websnark, snarkjs-0.1.x, `.zkey` import) | — | yes |
| `.zkey` / `.wtns` export | yes (snarkjs) | yes (snarkjs, rapidsnark, groth16-zorch) |

**Selecting the curve.** `setup(r1cs_path, curve="bn254")` and
`setup_circom(circom_path, link_libraries=[], curve="bn254")` take the curve; the `.r1cs` /
`.wtns` / `.wasm` headers carry the circuit's prime and a mismatch raises `ValueError` rather
than silently reducing into the wrong field. `ProvingKey`, `VerifyingKey` and `Verifier` expose
`.curve`, and `prove`, `prove_wtns`, `Verifier.verify`, `to_vyper`, `save`/`load` and `to_json`
dispatch on it. Unknown curve ids raise `ValueError`; `groth16py.SUPPORTED_CURVES` lists the
valid ones. snarkjs VK JSON with `"curve": "bls12381"` imports as BLS12-381. The legacy
(circom-1 / websnark / snarkjs-0.1.x) and `.zkey` import paths are BN254-only and raise
`ValueError` if asked for another curve. `.zkey` / `.wtns` *export* works on both curves (the
BLS12-381 key uses snarkjs's FFT domain, so snarkjs proves it); rapidsnark and groth16-zorch
prove BN254 only.

**BLS12-381 proof encoding** (EIP-2537): every `Fp` coordinate is 64 bytes big-endian whose top
16 bytes are zero; an `Fp2` element `c0 + c1·u` is `c0 ‖ c1` (no swap, unlike BN254's EIP-197
`(c1, c0)`); a point is `x ‖ y`; the point at infinity is all zeros. Public inputs are plain
integers `< r` (passed to the contract as `uint256[N]`).

**circomlib is BN254-only.** The vendored circomlib's hash and curve gadgets are specific to the
BN254 scalar field: MiMC and Poseidon use round constants / parameters generated for it, Pedersen
and EdDSA work on BabyJubJub (a curve defined over BN254's `r`), and `compconstant` / `aliascheck`
/ `sign` / `Num2Bits_strict` assume 254-bit field elements. They still *compile* under
`curve="bls12-381"`, but they are then neither the same functions nor sound (BLS12-381's `r` is
255 bits). Circuits that only use generic field arithmetic (like `mul.circom`) work on either
curve; a BLS12-381 port of circomlib is out of scope for this release.

**Key files.** `save` writes a curve tag; files written by 0.2.x carry none and load as BN254.
Keys saved by 0.2.x / 0.3.x keep loading and proving in 0.4 (checked against key files saved by
0.3.0); proving keys saved by 0.4 use new source tags that 0.3 cannot read.


## Build tiers

- **Wheels / `maturin`** bundle the `native` feature (circom-2 compiler + `wasmi` + `boa`) and
  the vendored circomlibs/sources, so `pip install` users get in-process `setup_circom` /
  `compile_legacy` / `prove` / `prove_legacy` with **no build tools and nothing external**.
  Building the wheel *from source* compiles the circom and boa crates (pure Rust; a few minutes,
  no protoc/clang).
- **`cargo test` / the crypto core** use the default (no-native) features — encoding, verify,
  `setup`, `prove_wtns`, and the Solidity emitter are pure arkworks, GPL-tooling-free, and build
  in seconds.


## Verifier export — Solidity & Vyper

The emitters are **template substitutions**, not reimplementations, and are general over any
Groth16 VK (nPublic, IC length, and constants are all parameterized).

### BLS12-381 (EIP-2537) — Vyper

```python
pk, vk = groth16py.setup_circom("circuit.circom", curve="bls12-381")
open("Verifier.vy", "w").write(vk.to_vyper())          # Vyper 0.4.x, pragma ~=0.4.0
# on-chain:  verifyProof(proof: Bytes[512], input: uint256[N]) -> bool
proof = groth16py.prove(pk, inputs)                      # 512 bytes, pass as-is
```

The contract computes `vk_x = IC[0] + Σ input[i]·IC[i+1]` with one **G1MSM** (`0x0c`) call and
checks `e(A, B)·e(α, −β)·e(vk_x, −γ)·e(C, −δ) = 1` with one **PAIRING_CHECK** (`0x0f`) call. The VK's
G2 points are negated when the contract is emitted, so no 381-bit field arithmetic happens
on-chain. Failure semantics: malformed input **reverts** — proof length ≠ 512, a public input
`≥ r`, or a point that is badly encoded / off-curve / outside the prime-order subgroup (the
precompile fails, burning the gas forwarded to it); a well-formed proof that does not verify
**returns `False`**. About 194k gas for one public input (pairing: 37,700 + 4 × 32,600).
`to_solidity()` raises `ValueError` ("not implemented for bls12-381") on a BLS12-381 key.

### BN254 — Solidity & Vyper

Two languages, two ABI styles each:

```python
vk.to_solidity(style="snarkjs")   # or "bytes"        → Solidity (default pragma ^0.8.29)
vk.to_vyper(style="snarkjs")      # or "bytes"        → Vyper 0.4.x (default pragma ~=0.4.0)
```

- `style="snarkjs"` (default) — canonical `verifyProof(a, b, c, input)`, matching
  `snarkjs zkey export solidityverifier`. Use for fresh deployments.
- `style="bytes"` — websnark/tornado `verifyProof(bytes, input)`, decoding `uint256[8]` with the
  Fp2 word order. Reproduces a deployed tornado verifier's constants byte-for-byte.

The **Vyper** emitter targets **0.4.x only** (`~=0.4.0`): G1 add/mul use the `ecadd`/`ecmul`
builtins (alt_bn128 precompiles 6/7) and the pairing calls precompile 8 via `raw_call`. It emits
the same VK constants and `(c1, c0)` G2 order as the Solidity emitter, so **one proof verifies
across both** — validated on anvil (genuine → true, tampered → false) for all four combinations.
(`contract_name` is cosmetic in Vyper — a `.vy` module is named by its filename — so it appears
only in the header comment.)


## Potential improvements

Two that would be genuinely fun to build:

- **Node-free trusted setup (ceremony).** Today `setup`/`setup_circom` are single-party and leak
  toxic waste (dev-grade only); production keys come from an external ceremony imported via
  `import_zkey`. A pure-Rust **phase-2 (Groth16) MPC contribution** flow — accept/verify/append
  contributions, in-process, no Node/snarkjs — would let groth16py *run* a ceremony end to end,
  not just consume its output.
- **Seeded / reproducible setup.** `setup(..., seed=…)` (a deterministic CSPRNG instead of system
  randomness) so a *dev* verifier can be regenerated bit-for-bit from source without shipping key
  blobs — handy for CI and reproducible builds. Explicitly dev-only: seeding real ceremony
  entropy would be a security footgun, and it does **not** make the *deployed* legacy keys
  reproducible (those need the original ceremony).

Smaller polish:

- **Faster / cached witness generation.** Both witness backends are pure-Rust interpreters, so
  witness computation dominates large-circuit proving: `wasmi` for circom-2, and `boa` for
  circom-1 (~3–4 s for the 28k-constraint `withdraw` circuit, much of it re-parsing the ~19 MB
  circuit JSON on every call). Caching the parsed circuit / `.r1cs` / `.wasm` (or a JIT backend)
  would cut this; `prove_wtns` with an externally-computed witness is the escape hatch when
  latency matters.
- **Faster circom-1 compilation.** `compile_legacy` runs the whole `circom@0.0.35` compiler under
  boa (~2–3 min for `withdraw`), since boa is an interpreter. It's a one-time, off-the-hot-path
  step (compile once, reuse the `.json`), so this is low priority — but a faster JS engine or a
  native front-end would help.
- **Ergonomics.** Richer input types (hex/decimal strings, not just ints), a fully-typed inputs
  mapping in the stubs, and finer-grained error messages.


## Security

**Curve choice.** On 2026-12-06 the Ethereum Foundation
[advised](https://blog.ethereum.org/2026/12/06/bn254-security-warning) that BN254 be treated as
insecure, including against classical attackers. The advisory gives no attack details and no
revised security level, so how weak BN254 now is, and whether other pairing-friendly curves are
affected, is not public. What was known before it: tower-NFS (exTNFS) attacks on the pairing
target group had already lowered BN254's estimate from the ~128 bits it was designed for to
roughly 100 bits, while published estimates for BLS12-381's target group are roughly 117 to 126
bits, with ~2^127 for its G1/G2 groups.

BLS12-381 was added for that reason and is the curve to use for new circuits, keys and verifiers;
Ethereum verifies it with the EIP-2537 precompiles. This is a larger margin, not a guarantee:
BLS12-381 rests on the same kind of assumptions as BN254, and a system that must survive an
unpublished attack on elliptic-curve or pairing discrete logs needs a hash-based proof system
rather than a different curve. The curve is a parameter so that it can be replaced again. BN254
stays in groth16py — and stays the default — **only** for compatibility with existing deployments
(e.g. already-deployed Tornado-style verifiers and their legacy keys); do not start new
deployments on it.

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
