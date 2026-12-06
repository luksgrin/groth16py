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
- **`v0_3/`** — key files written by groth16py **0.3.0** (arkworks 0.5) for `mul.circom`:
  `setup_circom` proving/verifying keys and a proof (`a=3, b=11`, public `c=33`) on BN254 and
  BLS12-381, and the `import_zkey("mul.zkey", "mul.circom")` key, all saved with
  `ProvingKey.save` / `VerifyingKey.save`. `tests/test_compat_v0_3.py` checks that later
  versions still load them, prove with them, verify the old proofs and re-save them
  byte-for-byte. Regenerate only with groth16py 0.3.0 (they are a compatibility record).
- **`chain.circom`** — a larger field-generic interop circuit (~2.1k constraints: a chain of
  quadratic steps over a public input, plus circomlib's `Num2Bits(64)`), compiled with
  `link_libraries=[circomlib_path(2)]`. Used by the `.zkey`/`.wtns` export tests and the
  cross-tool tests (groth16-zorch, snarkjs, rapidsnark) on top of `mul.circom`.
