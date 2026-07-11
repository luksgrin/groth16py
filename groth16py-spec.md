# Spec: `groth16py` — an arkworks-backed Python library for Groth16 (setup, witness, prove, verify, Solidity export)

**Status:** Draft for implementation
**Audience:** Engineer implementing the library (Rust + Python, no prior context on this repo assumed)
**Driving use case:** Replace the Node-based proving/verification shim (`scripts/prove.js`) in `tornadopy` with a pip-installable, Node-free component that covers the full Groth16 lifecycle for the Tornado withdraw circuit.

> **Implementation amendments (2026-07-11).** Three decisions refine this draft; the sections below are updated to match:
> 1. **General, not tornado-specific.** The library targets *arbitrary* BN254 Groth16 circuits. `nPublic`, the VK, the circuit inputs, and the emitted verifier are all parameterized; the withdraw circuit is only the driving example.
> 2. **Pure Rust, no wasmer — fully in-process circom.** Instead of `ark-circom` (wasmer) or the `circom-witnesscalc`+`build-circuit` graph approach (protoc/bindgen), we link circom's own compiler crates (GPL, pinned git) to compile `.circom` → `.r1cs` + `.wasm` in-process, and run the `.wasm` under `wasmi` (pure-Rust WASM interpreter). No wasmer, no protoc, no external tools. R1CS is read by our own parser (`r1cs.rs`).
> 3. **uv for Python.** Local dev and CI use `uv` + virtual environments (§13).
> 4. **arkworks 0.5.** The core is on arkworks 0.5 (was 0.4 in the draft) — current arkworks, and coherent project-wide.
> 5. **License: GPL-3.0.** In-process witness-graph building links the circom compiler (GPL-3.0), so the library is distributed under GPL-3.0 (was MIT/Apache in the draft). The emitted Solidity verifier templates keep their own MIT headers.

---

## 1. Purpose

Build **`groth16py`**: a Python package, backed by a Rust core using [arkworks](https://arkworks.rs), that covers the full BN254 Groth16 lifecycle from Python with **no Node.js**:

1. **Witness generation** — compute the circuit witness from inputs.
2. **Proving** — produce a Groth16 proof.
3. **Verification** — verify a proof against public inputs, in-process.
4. **Verifier construction** — emit a Solidity `Verifier` contract from a verifying key, matching the snarkjs-generated verifier pattern this repo deploys (`contracts/Verifier.sol`).
5. **Setup** — produce proving/verifying keys (single-party; ceremony import supported).

The model to imitate is [`pedersenpy`](https://github.com/luksgrin/pedersen-py): a Rust/arkworks core exposed to Python via PyO3, shipped as `abi3` wheels, `pip install`-able with no Rust toolchain required at install time.

**Package name (final):** `groth16py` — PyPI distribution `groth16py`, import name `groth16py`. Chosen to sit alongside `pedersenpy` in the same `<primitive>py` family; the backend (arkworks) is deliberately kept out of the name so it can change without a rename.

### 1.1 Guiding principle: composition, not reimplementation

**Every cryptographic capability must map to an existing, maintained Rust crate.** We write *glue* (PyO3 bindings, JSON/encoding adapters, a Solidity template), never new crypto or a new witness calculator. §4.1 is the authoritative capability→crate map; if a capability there has no crate, it is out of scope until one exists. This is a hard design constraint, not a preference.

---

## 2. Background & the compatibility question

This project's withdraw circuit (`circuits/withdraw.circom`, ~28k constraints, 6 public inputs) was compiled with **legacy** circom, and its trusted setup produced snarkjs/websnark artifacts:

- `build/circuits/withdraw.json` — legacy compiled circuit (NOT modern circom-2 `.r1cs`/`.wasm`)
- `build/circuits/withdraw_proving_key.{json,bin}` — Groth16 proving key
- `build/circuits/withdraw_verification_key.json` — Groth16 VK
- `contracts/Verifier.sol` — Solidity verifier generated from the VK, **already deployed on-chain**

Groth16 is Groth16 — a proof `(A, B, C)` and the VK are just BN254 group elements — so arkworks can interoperate **iff the (de)serialization conventions are converted correctly** (§6). Two modes:

- **Compat/import mode (no redeploy):** ingest the *existing* snarkjs VK/proof to *verify* and to *regenerate the identical* `Verifier.sol`. Needs only the VK + proofs (both convertible); does **not** need the circuit.
- **Native mode (self-consistent, requires one redeploy):** recompile `withdraw.circom` with **modern circom** to get `.r1cs` + `.wasm`, then do setup → witness → prove → verify → emit `Verifier.sol` entirely through this library, and deploy that verifier. Because the library generates the matching verifier, this is internally consistent. Legacy `withdraw.json` cannot drive witness/setup — modern recompilation is required for those (§8, §9).

### 2.1 Prior art (why we build this instead of adopting)

- **`zkpy`** (PyPI 0.2.0): a Python *wrapper around `circom` + `snarkjs`* — it shells out to the JS toolchain and **requires Node**. It does not meet the Node-free goal; it is effectively a nicer `prove.js`.
- **`python-snarks`** (PyPI 0.0.3): a *pure-Python* reimplementation of snarkjs Groth16, using the `wasmer` Python package for witness generation, with `export_solidity_verifier`. Node-free, but **not arkworks** (slow, ~unaudited), explicitly *"for research purpose, not for product,"* and pinned to an **alpha** `wasmer 1.0.0a3`. Unsuitable as a dependency.

`groth16py` supersedes both: Rust/arkworks core (fast, auditable, `abi3` wheels), no Node, and no fragile Python `wasmer` dependency (see §9.1).

---

## 3. Goals / Non-goals

**Goals**
- `pip install groth16py`; no Node, no `snarkjs`, no Rust toolchain at install time.
- Full lifecycle: setup, witness generation, prove, verify, Solidity verifier export.
- Byte-compatible interop with snarkjs `verification_key.json` / `proof.json` and the Ethereum proof `bytes` layout.
- Regenerate this repo's `contracts/Verifier.sol` from the same VK.
- Every crypto capability delegated to an existing crate (§4.1); glue only.

**Non-goals**
- Curves other than BN254 (`alt_bn128`) in v1.
- Proving systems other than Groth16 in v1.
- **Reimplementing** the circom compiler, a witness calculator, or any pairing/field/MSM primitive by hand.
- Trusted-setup *ceremony coordination* (only single-party local setup + ceremony-artifact import).
- A circom source front-end: circuits enter as compiled artifacts (`.r1cs`/`.wasm`), produced by the external `circom` binary (which is itself Rust; kept as a build-time tool, not embedded).

---

## 4. Architecture

```
groth16py/
├── Cargo.toml                # Rust core crate (cdylib)
├── pyproject.toml            # maturin build backend, abi3
├── src/                      # Rust
│   ├── lib.rs                # PyO3 module definition
│   ├── encoding.rs           # snarkjs/ethereum <-> arkworks conversions (§6)
│   ├── vk.rs                 # VerifyingKey: import/export/serialize
│   ├── verify.rs             # proof verification (no WASM)
│   ├── witness.rs            # witness generation via ark-circom (§9)
│   ├── prove.rs              # proving via ark-groth16
│   ├── setup.rs              # local Groth16 setup / ceremony import (§8)
│   └── solidity.rs           # Solidity verifier emitter (template, §7)
└── python/groth16py/
    ├── __init__.py           # re-exports the compiled extension
    └── _groth16py.pyi        # type stubs (mypy/pyright), like pedersenpy
```

- **Rust core**: arkworks + `ark-circom`. Exposed via **PyO3**, built/packaged with **maturin** → **abi3** wheels (Python ≥ 3.9), matching `pedersenpy`.
- **FFI boundary**: Python passes/receives JSON strings, `bytes`, Python ints, and file paths (for `.r1cs`/`.wasm`). All heavy crypto stays in Rust. No group elements cross the FFI as Python objects in v1.

### 4.1 Capability → crate map (authoritative)

| Capability | Crate(s) | Notes |
|---|---|---|
| BN254 curve, fields `Fr`/`Fq`, pairing | `ark-bn254`, `ark-ec`, `ark-ff` | `alt_bn128`; matches EVM precompiles |
| Groth16 setup / prove / verify | `ark-groth16` | `Groth16`, `PreparedVerifyingKey`, `prove`, `verify_proof` |
| Circuit compilation (`native`) | **circom compiler crates** (`parser`, `constraint_generation`, `compiler`, …; GPL, pinned git) | `.circom` → `.r1cs` + `.wasm`, in-process. Pure Rust (LALRPOP), no protoc/clang. WAT assembled with `wast`. |
| Witness generation (`native`, **pure Rust, no wasmer**) | **`wasmi`** (pure-Rust WASM interpreter) | runs circom's `.wasm` witness calculator via the circom-2 ABI. No native codegen, no wasmer. Chosen over `ark-circom` (wasmer) and `circom-witnesscalc` (protoc). |
| R1CS ingestion | **`r1cs.rs`** (our pure-Rust parser) | parse circom's documented `.r1cs` binary format directly; file-format glue, not crypto (§1.1). Avoids pulling `ark-circom`/wasmer. |
| snarkjs ⇄ arkworks ⇄ Ethereum encoding | **`encoding.rs`** (ours) + `ark-serialize` | G1/G2 ⇄ `U256`, the Fp2 component swap. `encoding.rs` is the sole source of truth (no `ark-circom` `ethereum` module). |
| JSON parsing (snarkjs vk/proof) | `serde`, `serde_json` | |
| Python bindings / packaging | `pyo3` (abi3), `maturin` | |
| Solidity verifier text | **none — template substitution** | emit VK constants into the standard verifier template; **not** crypto, not reimplementation (§7) |

If any future need lacks a crate here, it is out of scope per §1.1.

---

## 5. Data model

BN254 Groth16 verifying key (matching snarkjs `verification_key.json`):

| Field | Type | Notes |
|---|---|---|
| `protocol` | string | accept `"groth16"` and legacy `"groth"` |
| `curve` | string | `"bn128"`/`"bn254"` |
| `nPublic` | int | 6 for the withdraw circuit |
| `vk_alpha_1` | G1 | snarkjs `vk_alfa_1` |
| `vk_beta_2`, `vk_gamma_2`, `vk_delta_2` | G2 | |
| `IC` | G1[nPublic+1] | length 7 here |

Proof (snarkjs `proof.json`): `pi_a: G1`, `pi_b: G2`, `pi_c: G1`, `protocol`.

Public inputs (withdraw), in order: `[root, nullifierHash, recipient, relayer, fee, refund]` — exactly the array passed to `Verifier.verifyProof(bytes, uint256[6])`.

---

## 6. Encoding conventions (critical — silent-failure zone)

Prefer `ark-circom`'s `ethereum` conversions; keep `encoding.rs` as authoritative fallback and documentation. Convert precisely between three representations, with round-trip tests (§11.1).

**(a) snarkjs JSON** — field elements as **decimal strings**; G1 `[x,y,z]` (`z=="1"`); G2 `[[x_c0,x_c1],[y_c0,y_c1],["1","0"]]` — **Fp2 in `(c0,c1)` order**.

**(b) Ethereum `bytes` proof** (what `contracts/Verifier.sol` decodes via `abi.decode(proof,(uint256[8]))`): big-endian 32-byte words
`[A.x, A.y, B.x_c1, B.x_c0, B.y_c1, B.y_c0, C.x, C.y]` — **each Fp2 pair is `(c1,c0)`, the swap of snarkjs JSON.** This is the exact swap already relied on in `scripts/prove.js` (websnark `toSolidityInput`) and `src/tornadopy/proof.py`.

**(c) arkworks in-memory** — `Fq2::new(c0, c1)` uses `(c0,c1)` order (matches snarkjs JSON, opposite of the Ethereum layout). Use **uncompressed** forms at the boundary.

**Field bound:** reject any public input `≥ r = 21888242871839275222246405745257275088548364400416034343698204186575808495617` (mirror the on-chain `require(input[i] < SNARK_SCALAR_FIELD)`).

**Subgroup checks:** validate imported points with `is_on_curve` + `is_in_correct_subgroup_assuming_on_curve`; reject otherwise (the precompiles subgroup-check too).

---

## 7. Solidity verifier generation

Given a VK, emit a verifier by **template substitution of the VK constants**, not by reimplementing anything. **General over any BN254 Groth16 VK**: `nPublic`, the IC length, and the constants are all parameterized (amendment 1). Two ABI styles (`vk.to_solidity(style=...)`):

- **`style="snarkjs"` (default)** — canonical `verifyProof(uint[2] a, uint[2][2] b, uint[2] c, uint[<nPublic>] input)`, matching `snarkjs zkey export solidityverifier`. The general choice for fresh deployments (`templates/verifier_snarkjs.sol.tmpl`).
- **`style="bytes"`** — websnark/tornado `verifyProof(bytes memory proof, uint256[<nPublic>] memory input)`, the shape `tests/fixtures/Verifier.sol` uses (`templates/verifier_bytes.sol.tmpl`). Rendering this with `nPublic=6` + the withdraw VK reproduces that file exactly (§11.2). Use it to match an already-deployed verifier of this shape.

The `bytes`-style contract:

- Interface: `verifyProof(bytes memory proof, uint256[<nPublic>] memory input) public view returns (bool)`.
- Decode `proof` as `uint256[8]` → `A=G1(p0,p1)`, `B=G2([p2,p3],[p4,p5])`, `C=G1(p6,p7)` (§6b layout).
- Embed VK constants: `alfa1`(G1), `beta2`,`gamma2`,`delta2`(G2), `IC[nPublic+1]`(G1) as decimal `uint256` literals.
- `vk_x = IC[0] + Σ input[i]·IC[i+1]`; pairing product `e(-A,B)·e(alfa1,beta2)·e(vk_x,gamma2)·e(C,delta2) == 1` via the `alt_bn128` precompiles, reusing the exact `Pairing` library layout in `contracts/Verifier.sol`.
- Include the `SNARK_SCALAR_FIELD` input guard. Pragma configurable (repo uses `^0.8.29`).

**Acceptance test (strong):** regenerate the `bytes` style from `build/circuits/withdraw_verification_key.json` and match `tests/fixtures/Verifier.sol`'s embedded constant set exactly (sorted numeric literals — 31 constants). Deploy to anvil and confirm `verifyProof == true` for a known-good proof.

---

## 8. Setup

- **Import mode (production path) — implemented:** `import_zkey(zkey_path, circom?)` parses a
  snarkjs Groth16 `.zkey` into the ceremony CRS (`ark_groth16::ProvingKey`) + `VerifyingKey`
  (`zkey.rs`), and proves against it with snarkjs's QAP reduction (`circom_reduction.rs`), so
  proofs verify under the ceremony VK. The zkey's field elements are in Montgomery form
  (`Fq::new_unchecked`). A snarkjs `verification_key.json` is also importable for verify/emit
  via `VerifyingKey.from_snarkjs` (accepts both `vk_alfa_1` and `vk_alpha_1`).
- **Native single-party setup:** `ark-groth16` parameter generation over the R1CS. **Non-ceremony, unsafe for production funds** (leaks toxic waste). For real deployments, import ceremony output.
- Setup needs a modern circom `.r1cs` (via `setup`) or the `.circom` source (via `setup_circom`); legacy `withdraw.json` is unsupported.

---

## 9. Witness generation & proving

Delegated to circom's own compiler (in-process, amendment 2) + `wasmi` + `ark-groth16` — no
bespoke witness calculator. The R1CS is read in pure Rust by `r1cs.rs` (§9.1).

**The whole circom → witness → proof pipeline runs in one process** (the `native` Cargo
feature, on by default in `pyproject.toml`), pure Rust, no external tools:

1. `setup_circom(circom_path, links)` links **circom's own compiler crates** (GPL, pinned git
   rev) to compile `.circom` → `.r1cs` (for setup) + `.wasm` (the witness calculator). circom
   is pure Rust (LALRPOP only) — no protoc/clang/wasmer. `write_wasm` emits WAT, assembled to
   binary with the `wast` crate (as circom's own `wat_to_wasm` does).
2. `prove(pk, inputs)` runs that `.wasm` under **`wasmi`** — a pure-Rust WASM *interpreter*
   (no native codegen, no wasmer) — via the circom-2 witness-calculator ABI, to compute the
   witness, then proves with `ark-groth16`.

`pip install` users get this with no build tools; a *from-source* wheel build just compiles
the circom crates (pure Rust, ~1–2 min). We deliberately do **not** use `circom-witnesscalc` +
`build-circuit` (graph approach): that needed `protoc` + `bindgen` and a niche graph builder;
linking circom's compiler + `wasmi` is lighter, uses circom's reference wasm backend, and
needs no protoc.

The Rust crypto core (`cargo test`, default features) links none of the circom/wasmi crates:
encoding, verify, `setup(r1cs_path)`, `prove_wtns(pk, wtns_path)` (prove from a precomputed
`.wtns`), and the Solidity emitter are pure arkworks. `prove_wtns` is the escape hatch when a
witness is generated by a separate step rather than in-process.

- **Witness input map** (general): any circom signal map, e.g. for withdraw
  `{root, nullifierHash, recipient, relayer, fee, refund, nullifier, secret, pathElements[], pathIndices[]}`.
- **Prove:** `ark-groth16` over the witness + proving key.
- **Export:** emit the proof as the Ethereum `bytes` blob (§6b) so `tornadopy`'s `proof.py` submits it unchanged.

### 9.1 Witness engine choice (this is where WASM enters — and *only* here)

`python-snarks` needs `wasmer` because witness generation means **executing circom's compiled witness calculator (a WASM program)**. Verification needs no witness, hence **no WASM** — the entire verifier/verification path (§6, §7, §10 `verify*`) is WASM-free.

For the proving path (no reimplementation — glue over circom's own compiler + a stock WASM interpreter):

**circom compiler + `wasmi` — the chosen approach (amendment 2).** We link circom's own
compiler crates (GPL, pinned git rev) to compile `.circom` → `.r1cs` + `.wasm` in-process, and
run the `.wasm` witness calculator under **`wasmi`**, a pure-Rust WASM *interpreter* (no native
codegen, no wasmer). circom is pure Rust (LALRPOP), so the whole path needs **no protoc, no
clang, no external tools** — and it uses circom's own reference wasm backend.

Two alternatives were rejected: **`ark-circom`** bundles wasmer (the pure-Rust requirement
rules it out); **`circom-witnesscalc`** (graph-based) is pure Rust but its build needs
`protoc` + `bindgen`, and its `build-circuit` graph builder is a niche tool that still embeds
the circom compiler. Linking circom directly + `wasmi` is lighter and more standard.

The interpreter is slower than a native-codegen/graph evaluator, but pure Rust and portable;
fast enough for the §12 target. `wasmi` is the tradeoff for zero heavy build deps.

### 9.2 Compatibility caveat (must stay explicit)

An arkworks proof only verifies against its **matching** VK. It will **not** verify against the *existing deployed* verifier unless the proving key came from the *same* setup as the deployed VK. So the proving path is end-to-end useful in **native mode** (recompile → setup → prove → emit+deploy the matching verifier). This is the same "valid proof, wrong verifier" class of bug already encountered in this repo — keep it front-of-mind in docs and tests.

---

## 10. Python API

```python
import groth16py

# construct a verifier
vk = groth16py.VerifyingKey.from_snarkjs(json_str)            # or .from_snarkjs_file(path)
verifier = groth16py.Verifier(vk)                             # PreparedVerifyingKey under the hood

# verify (no WASM involved)
verifier.verify(proof: bytes, public_inputs: list[int]) -> bool          # Ethereum bytes layout
verifier.verify_snarkjs(proof_json: str, public_json: str) -> bool       # snarkjs JSON layout

# emit the Solidity verifier
sol: str = vk.to_solidity(pragma="^0.8.29", contract_name="Verifier")

# setup / witness / prove (native mode; modern .r1cs/.wasm)
pk, vk = groth16py.setup(r1cs_path)                            # unsafe single-party; labelled
proof: bytes = groth16py.prove(pk, wasm_path, r1cs_path, inputs: dict)    # witness + prove -> eth bytes
```

Errors: `groth16py.{EncodingError, VerificationError, SetupError, WitnessError}` mapped from Rust `Result`. `verify*` returns `bool`; malformed inputs raise. Release the GIL (`py.allow_threads`) around pairing/MSM/witness.

---

## 11. Testing & acceptance criteria

Ground truth: this repo's on-chain verifier on anvil + the existing snarkjs artifacts.

1. **Encoding round-trips** (Rust): snarkjs JSON → arkworks → Ethereum bytes → arkworks → JSON is identity; the Fp2 swap exercised both ways.
2. **VK import fidelity:** `from_snarkjs_file("build/circuits/withdraw_verification_key.json")` → `to_solidity()` reproduces `contracts/Verifier.sol`'s constant set exactly (31 constants).
3. **Cross-verify existing proofs:** a websnark/`prove.js`-generated proof + captured public inputs verifies `True`; any flipped input bit → `False`.
4. **On-chain parity:** deploy `to_solidity()` output to anvil; deployed `verifyProof` and `verifier.verify` agree across ≥ 20 cases (valid / tampered input / tampered proof / out-of-field).
5. **Field-bound:** public input `≥ r` raises/`False`.
6. **Native end-to-end:** modern-recompiled circuit → `setup` → `prove` → `to_solidity()` → anvil `verifyProof == true`; and `verifier.verify` agrees.

CI runs 1–5 without Node; 6 gated behind a modern-circom job.

---

## 12. Performance targets
- Verify: < 10 ms.
- Solidity generation: < 50 ms.
- Witness + prove (~28k-constraint circuit): target < 2 s on a modern laptop (arkworks; vs ~5 s websnark, minutes for legacy snarkjs).

---

## 13. Packaging & CI
- `maturin` backend; **abi3** wheels for CPython ≥ 3.9 (match `pedersenpy`).
- Wheels: manylinux x86_64/aarch64, macOS x86_64/arm64, Windows x86_64. No Rust toolchain for `pip install`; sdist compiles as fallback.
- Ship `py.typed` + `.pyi`.
- **Python tooling: `uv` + virtual environments** (amendment 3). Local dev: `uv venv`, `uv pip install maturin pytest`, `uv run maturin develop`, `uv run pytest`.
- CI: `cargo test`, then `uv`-managed `maturin develop` + `pytest` per platform; §11.1–5 in a Foundry+anvil job; §11.6 in a modern-circom job.
- **No wasmer, no protoc, no clang (amendment 2):** the `native` witness path links only circom's pure-Rust compiler crates + `wasmi` + `wast` — all pure Rust — so there is no native WASM backend and no protobuf/bindgen build step to port across wheel targets. The original draft's likeliest packaging snag is fully designed out. A *from-source* wheel build just compiles the circom crates (~1–2 min); prebuilt wheels install with nothing. The circom crates are pinned by git rev for reproducibility.

---

## 14. Security considerations
- Native setup is **single-party, not a ceremony** — never use its output for mainnet value; import ceremony VKs for production.
- Constant-time not required (verification is public-data-only; standard arkworks arithmetic acceptable for proving here — document the threat model).
- Enforce on-curve + correct-subgroup checks on all imported points.
- Seed the proving RNG from a secure source; never a fixed seed.

---

## 15. Milestones
1. **M1 — Encoding + VK import** (§5, §6): parse snarkjs VK; round-trips. *Exit:* §11.1–2.
2. **M2 — Verification** (§10 verify; WASM-free): verify existing proofs in Python. *Exit:* §11.3.
3. **M3 — Solidity emitter** (§7): reproduce `contracts/Verifier.sol`; on-chain parity. *Exit:* §11.2, §11.4.
4. **M4 — Witness + prove** (§9, via `ark-circom`): native proving to eth `bytes`. *Exit:* §11.6 prove half.
5. **M5 — Setup** (§8): native single-party setup ✓ + ceremony `.zkey` import ✓ (validated against a snarkjs-generated key). *Exit:* §11.6 end-to-end.
6. **M6 — Packaging** (§13): abi3 wheels + wasmer-backend matrix, stubs, CI. *Exit:* `pip install` on all targets; full §11 in CI.

M1–M3 deliver verifier construction + verification (no WASM, no redeploy). M4–M5 deliver witness/prove/setup and imply deploying the library-generated verifier once.

---

## 16. Open questions / risks
- **Encoding conventions:** `encoding.rs` owns the snarkjs/Ethereum ⇄ arkworks conversions outright (no `ark-circom`); the Fp2 swap/endianness must be pinned down by the §11.1 round-trips. `encoding.rs` is the sole source of truth.
- **In-process circom + `wasmi`:** we link circom's unpublished compiler crates by pinned git rev (`ad44e91`), so upgrades are a deliberate, tested bump — the internal APIs aren't stable. circom emits WAT with legacy opcodes, assembled via `wast` pinned to `=39.0.0` (newer `wat`/`wast` dropped those aliases — the pin is load-bearing). Because we use circom's own compiler, any circuit `circom` accepts compiles (unlike `circom-witnesscalc`'s partial support). **Validated on the real tornado `withdraw` circuit** (ported to circom 2, `circuits/`): 28,275 constraints, in-process compile → setup → wasmi witness → prove → verify (True) / tampered (False), verifier emitted. **Perf caveat:** `wasmi` is an interpreter, so witness gen dominates — ~40 s for withdraw in an unoptimized `maturin develop` build (well over the §12 <2 s target; a `--release` wheel is far faster, but the interpreter is the tradeoff for zero heavy build deps). For latency-critical large circuits, generate the witness out-of-process and use `prove_wtns`.
- **Legacy vs modern artifacts:** verify/verifier-export need only VK+proofs (convertible); witness/setup need a modern circom recompile of `withdraw.circom`. Confirm the recompiled circuit yields the same constraints (so the emitted verifier can match) or accept the one-time redeploy.
- **`groth` vs `groth16` protocol string:** accept both on import; the BN254 Groth16 group elements are identical.
- **Pairing sign/order:** match `contracts/Verifier.sol`'s negate-`A` and pairing ordering precisely in the emitter; diff against the deployed contract, don't assume.
