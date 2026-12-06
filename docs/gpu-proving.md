# GPU proving with groth16-zorch (optional)

groth16py 0.4.0 adds export APIs — `export_zkey`, `generate_witness`, `snarkjs_to_calldata` /
`calldata_to_snarkjs` — whose purpose is to let **[groth16-zorch](https://github.com/fractalyze/groth16-zorch)
serve as an optional GPU proving back end, with groth16py as the front end**:

| Step | Tool |
|---|---|
| compile the circuit, trusted setup, witness generation | **groth16py** |
| proving (CPU, or GPU with CUDA 12) | **groth16-zorch** |
| verification, calldata, on-chain verifier | **groth16py** |

The two tools never import each other: they exchange the standard circom/snarkjs files
(`circuit.zkey`, `witness.wtns`, `proof.json`, `public.json`). groth16py does not depend on,
import or bundle groth16-zorch.

This page is a step-by-step tutorial. The same recipe, step for step, is the cross-tool test
`tests/test_groth16_zorch.py`, which CI runs against groth16-zorch from PyPI.

!!! warning "BN254 only"
    groth16-zorch proves **BN254** keys only, so this route cannot prove BLS12-381 circuits —
    the curve groth16py recommends for new work since the Ethereum Foundation's 2026-12-06
    BN254 advisory (see [Curves](concepts.md#curves)). Read
    [What to know before choosing this route](#what-to-know-before-choosing-this-route) first.

## 1. Install

```bash
pip install groth16py groth16-zorch
```

For the GPU tier (CUDA 12), install groth16-zorch with the CUDA plugins from Fractalyze's
package index, as its README describes:

```bash
pip install groth16-zorch 'frx[cuda12]' --extra-index-url https://fractalyze.github.io/pypi/simple/
```

!!! warning "Pin frx for groth16-zorch 0.1.2"
    With the `frx` / `frxlib` **0.10.2** that pip picks by default, groth16-zorch 0.1.2's
    prover aborts inside XLA (`RET_CHECK failure ... algebraic_simplifier`), even on
    groth16-zorch's own test fixture — independently of groth16py. The CPU tier proves
    correctly with:

    ```bash
    pip install groth16-zorch==0.1.2 "frx==0.10.1" "frxlib==0.10.1" "zk-dtypes==0.0.16"
    ```

    This is the set the cross-tool CI job uses. The GPU tier has not been tested here; if you
    use it, keep the CUDA plugins at the version that matches your `frx`, and check a proof
    with `groth16-zorch circom verify` or groth16py first.

groth16-zorch installs only on **CPython 3.11** (its `frxlib` dependency ships cp311 wheels
only), on **Linux x86_64** — where the cross-tool CI job runs — or macOS on Apple Silicon (per
its README; the recipe also passed there locally). So the proving step (3) must run on such a
machine. Steps 1, 2 and 4 use only groth16py and run anywhere groth16py does (Linux, macOS,
Windows; CPython ≥ 3.9); copy `circuit.zkey` and `witness.wtns` to the proving machine and
`proof.json` / `public.json` back.

## 2. Once per circuit: compile, set up, export

With groth16py, on BN254:

```python
import groth16py

# Compile the circuit in-process and run the (single-party) setup on BN254.
pk, vk = groth16py.setup_circom("circuit.circom", curve="bn254")

# The proving key, in snarkjs's .zkey format — what groth16-zorch proves with.
groth16py.export_zkey(pk, "circuit.zkey")

# The verifying key (snarkjs verification_key.json; groth16-zorch's verifier reads it too).
open("verification_key.json", "w").write(vk.to_json())

# The on-chain verifier: Vyper (or vk.to_solidity(style="bytes")), taking the proof as bytes.
open("Verifier.vy", "w").write(vk.to_vyper(style="bytes"))

# Keep the proving key to write witnesses later without recompiling.
pk.save("circuit.pk")
```

!!! warning "Single-party setup is dev-grade"
    `setup_circom` generates the toxic waste in one process. For real value, run a ceremony
    with snarkjs and load it with `pk, vk = groth16py.import_zkey("ceremony.zkey",
    "circuit.circom")`; such a key needs no export (groth16-zorch proves with the ceremony
    `.zkey` directly), and `export_zkey` on it reproduces the file byte for byte.

`export_zkey` refuses keys other provers would turn into invalid proofs — native keys saved by
groth16py < 0.4 (whose H query uses a different QAP basis) and legacy websnark keys — with a
`SetupError`; `pk.zkey_exportable` tells in advance. Re-run the setup with groth16py ≥ 0.4 to
get an exportable key (a new setup means a new verifying key and verifier).

## 3. Per proof: witness with groth16py, proof with groth16-zorch

Write the witness from the circuit inputs (computed in-process; inputs that do not satisfy the
circuit raise `WitnessError` here rather than producing a bad proof later):

```python
pk = groth16py.ProvingKey.load("circuit.pk")
public_signals = groth16py.generate_witness(pk, {"a": 3, "b": 11}, "witness.wtns")
```

Then prove on the groth16-zorch machine:

```bash
groth16-zorch circom prove circuit.zkey witness.wtns proof.json public.json
```

groth16-zorch also has a Python API (see its README); this tutorial uses only the CLI, which is
what the cross-tool test exercises.

## 4. Verify and submit with groth16py

```python
import groth16py

vk = groth16py.VerifyingKey.from_snarkjs_file("verification_key.json")
proof_json = open("proof.json").read()
public_json = open("public.json").read()

# Verify the snarkjs-format proof off-chain.
verifier = groth16py.Verifier(vk)
assert verifier.verify_snarkjs(proof_json, public_json)

# Convert to the calldata the emitted verifier takes: 256 proof bytes + uint256 inputs.
proof, public_inputs = groth16py.snarkjs_to_calldata(proof_json, public_json)
assert verifier.verify(proof, public_inputs)
```

On-chain, call `verifyProof(proof, public_inputs)` on the deployed `Verifier.vy`. For example
with [titanoboa](https://github.com/vyperlang/titanoboa) (what the test uses):

```python
import boa

verifier_contract = boa.loads(open("Verifier.vy").read())
assert verifier_contract.verifyProof(proof, public_inputs) is True
```

or with web3.py, `contract.functions.verifyProof(proof, public_inputs).call()` (a Solidity
verifier from `vk.to_solidity(style="bytes")` has the same `verifyProof(bytes, uint256[N])`
signature). A tampered proof or a wrong public input makes it return `False`.

`calldata_to_snarkjs(proof, public_inputs)` goes the other way, e.g. to check a groth16py proof
with `snarkjs groth16 verify` or `groth16-zorch circom verify`.

## What to know before choosing this route

- **BN254 only.** groth16-zorch cannot prove BLS12-381 circuits, which groth16py recommends
  for new work since the 2026-12-06 Ethereum Foundation BN254 advisory. If you are on
  BLS12-381, prove with groth16py itself (or with snarkjs, which also handles BLS12-381 `.zkey`
  exports).
- **Only worthwhile for large circuits.** Witness generation still runs on the CPU inside
  groth16py; only the proving step moves to the GPU, and the files have to be written and read
  in between. For small and medium circuits, `groth16py.prove(pk, inputs)` in one process is
  simpler. No performance figures are given here: measure on your own circuit and hardware.
- **A separate third-party project.** groth16-zorch is developed by Fractalyze
  (Apache-2.0), with its own release cycle, platform support (CPython 3.11 only) and
  dependencies (`frx`, `frxlib` — see the pin above). groth16py only guarantees the files it
  writes and reads; the cross-tool CI job checks the combination with groth16-zorch 0.1.2 from
  PyPI.
- **The same files work with snarkjs and rapidsnark.** At step 3 you can instead run
  `snarkjs groth16 prove circuit.zkey witness.wtns proof.json public.json` (BN254 and
  BLS12-381) or rapidsnark's `prover circuit.zkey witness.wtns proof.json public.json`
  (BN254); steps 2 and 4 are unchanged. CI checks both, too.
