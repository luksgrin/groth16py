# Test fixtures

- **`withdraw_verification_key.json`** — the deployed tornado withdraw circuit's snarkjs VK
  (`protocol: "groth"`, `nPublic: 6`), copied from the source repo. Ground truth for M1–M3.
- **`Verifier.sol`** — the deployed Solidity verifier generated from that VK (websnark/`bytes`
  ABI). The M3 emitter reproduces its 31-constant set exactly.
- **`withdraw_proof.json`** — a real websnark proof + public inputs, generated offline from
  the source repo's `create_deposit` + `MerkleTree` + `scripts/prove.js`. Verifies against
  the VK above (M2).
- **`mul.circom`** — a trivial `a * b = c` circuit (output `c`, private inputs `a, b`).
- **`mul_graph.bin`** — the `circom-witnesscalc` witness graph for `mul.circom`, used by the
  in-process native prove path (M4). Regenerate with the pure-Rust CLI:

  ```sh
  build-circuit tests/fixtures/mul.circom tests/fixtures/mul_graph.bin
  ```

  (`build-circuit` is circom-witnesscalc's graph builder; it embeds the circom compiler, so
  it is a build-time tool, not a library dependency.)
