# Test fixtures

- **`withdraw_verification_key.json`** — the deployed tornado withdraw circuit's snarkjs VK
  (`protocol: "groth"`, `nPublic: 6`), copied from the source repo. Ground truth for M1–M3.
- **`Verifier.sol`** — the deployed Solidity verifier generated from that VK (websnark/`bytes`
  ABI). The M3 emitter reproduces its 31-constant set exactly.
- **`withdraw_proof.json`** — a real websnark proof + public inputs, generated offline from
  the source repo's `create_deposit` + `MerkleTree` + `scripts/prove.js`. Verifies against
  the VK above (M2).
- **`mul.circom`** — a trivial `a * b = c` circuit (output `c`, private inputs `a, b`). Used
  by the native in-process path (M4): `setup_circom` compiles it to `.r1cs` + `.wasm` with the
  circom compiler crates, and `prove` runs the `.wasm` under `wasmi` (pure Rust) to compute
  the witness — no external tools, no pre-built artifacts to check in.
- **`mul.zkey`** — a snarkjs Groth16 ceremony key for `mul.circom` (powers-of-tau → groth16
  setup → phase-2 contribution). Used by the `import_zkey` test (§8/M5): proving against it
  yields proofs that verify under its VK.
- **`mul_vk.json`** — snarkjs's exported `verification_key.json` for `mul.zkey` (modern
  `vk_alpha_1` spelling); the imported VK must equal it.
