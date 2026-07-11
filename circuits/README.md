# Example circuits — tornado `withdraw`, ported to circom 2

`withdraw.circom` + `merkleTree.circom` are the tornado.cash withdraw circuit, ported from the
legacy circom-1 source to **circom 2** so `groth16py.setup_circom` can compile them in-process.

## Port changes (behaviour unchanged)

- Added `pragma circom 2.0.0;`.
- Dropped the legacy `private` keyword — circom 2 makes inputs private by default; the public
  ones are declared on `component main { public [...] }` in the withdraw circuit's expected
  order `[root, nullifierHash, recipient, relayer, fee, refund]`.
- Added a missing `;` after `s * (1 - s) === 0` in `DualMux` (legacy circom tolerated it).
- Includes resolve circomlib via `-l` (bare `include "pedersen.circom";` etc.); `MiMCSponge`
  now takes its `nRounds` (220) explicitly, per circom-2 circomlib.

Pedersen and MiMCSponge are unchanged algorithms, so a witness built from the tornado Python
crypto (same circomlib hashes) satisfies the constraints.

## Running the full in-process pipeline

Needs a **circom-2 circomlib** (e.g. `npm install circomlib@2`) for the includes:

```python
import groth16py

circomlib = "node_modules/circomlib/circuits"
pk, vk = groth16py.setup_circom("circuits/withdraw.circom", [circomlib])   # unsafe single-party (§8)
proof = groth16py.prove(pk, inputs)          # inputs: the withdraw signal map (see below)
groth16py.Verifier(vk).verify(proof, [root, nullifierHash, recipient, relayer, fee, refund])
```

`inputs` is the circom signal map
`{root, nullifierHash, recipient, relayer, fee, refund, nullifier, secret, pathElements[20],
pathIndices[20]}` — the values must be *consistent* (nullifierHash = Pedersen(nullifier),
root = the MiMC merkle root of the leaf + path), or the constraints won't hold and verification
returns `False`. Generate them from a real deposit + Merkle path (e.g. tornado's tooling).

## Validated result (dev build)

Compiling + running this circuit fully in-process (circom compiler crates → `.r1cs` + `.wasm`,
witness via wasmi, prove via ark-groth16): **28,275 constraints, 6 public inputs**, a genuine
proof verifies `True` and a tampered public input verifies `False`, and `to_solidity` emits a
matching `uint256[6]` verifier.

> **Performance:** wasmi is a pure-Rust *interpreter*, so witness generation for a ~28k-constraint
> circuit is the bottleneck (tens of seconds in an unoptimized `maturin develop` build; much
> faster in a `--release` wheel). This is the deliberate tradeoff for zero heavy build deps
> (no wasmer/protoc). For latency-critical large circuits, generate the witness out-of-process
> and use `prove_wtns`.
