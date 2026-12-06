# groth16py

**The complete Groth16 lifecycle for Python, over BLS12-381 and BN254 — pure Rust, no Node.js.** Setup, circuit compilation, witness generation, proving, verification, and **Solidity + Vyper** verifier export, spanning **both** circom generations.

!!! warning "Use BLS12-381 for new work"
    On 2026-12-06 the Ethereum Foundation [advised](https://blog.ethereum.org/2026/12/06/bn254-security-warning) that BN254 be treated as insecure, without publishing the attack or a revised security level. groth16py 0.3 adds **BLS12-381** (`curve="bls12-381"`), which has a larger security margin and is verifiable on Ethereum through the EIP-2537 precompiles (Pectra). It is a larger margin rather than a proof of safety, which is why the curve is a parameter. BN254 stays the default only for compatibility with existing deployments. See [Curves](concepts.md#curves).

`circom`, `snarkjs`, and `websnark` are the usual Groth16 toolchain — but they are Node.js tools, and the modern (circom-2) and legacy (circom-1) stacks are wire-incompatible with each other. groth16py implements both, in one pip-installable extension, so you can stand up a fresh circuit **or** meet an already-deployed verifier where it is — with no Node, no npm, and no external artifacts.

The Python package is on [**PyPI**](https://pypi.org/project/groth16py/): `pip install groth16py`.

<div class="grid cards" markdown>

- :material-language-python: **Python bindings** — the full lifecycle, typed.
  [Python guide →](python.md)
- :material-language-rust: **Rust core** — the arkworks-backed crate.
  [Rust guide →](rust.md)
- :material-cog-transfer: **How it works** — the two generations, the four axes that must line up.
  [Concepts →](concepts.md)
- :material-check-decagram: **Compatibility** — circom / snarkjs / websnark, on-chain validated.
  [Compatibility →](compatibility.md)
- :material-expansion-card: **GPU proving (optional)** — groth16py as the front end, groth16-zorch proving on a GPU.
  [Tutorial →](gpu-proving.md)

</div>

## At a glance

Two tracks, each self-contained on a bare install:

| Track | Path | groth16py | Deploy |
|---|---|---|---|
| **Modern** (circom-2) | fresh circuit → fresh setup | `setup_circom` → `prove` → `verify` | one new verifier |
| **Legacy** (circom-1 / websnark) | reuse a **deployed** verifier | `compile_legacy` → `import_websnark_pk` → `prove_legacy` → `verify` | **none** (no redeploy) |

Both are validated end-to-end on the Tornado `withdraw` circuit — the legacy path produces proofs the **already-deployed** `Verifier.sol` accepts on-chain (anvil `verifyProof == true`).

Since 0.4.0 groth16py can also hand the proving step to another prover: it exports the proving key as a snarkjs `.zkey` and the witness as a `.wtns`, and converts the returned `proof.json` to calldata. This exists to enable [**groth16-zorch** as an optional GPU proving back end](gpu-proving.md) (BN254 only), with groth16py as the front end; the same files work with snarkjs and rapidsnark.

## Install

=== "Python"

    ```bash
    pip install groth16py   # on PyPI: https://pypi.org/project/groth16py/
    ```

    ```python
    import groth16py

    # circom-2, fully in-process over BLS12-381: compile → setup → witness → prove → verify
    pk, vk = groth16py.setup_circom("circuit.circom", curve="bls12-381")
    proof  = groth16py.prove(pk, inputs)           # 512-byte EIP-2537 proof
    assert groth16py.Verifier(vk).verify(proof, public_inputs)
    open("Verifier.vy", "w").write(vk.to_vyper())  # EIP-2537 Vyper verifier
    ```

=== "Rust"

    ```toml
    [dependencies]
    groth16py = { git = "https://github.com/luksgrin/groth16py" }
    ```

    ```rust
    // The pairing check is pure arkworks — no witness, no WASM.
    let pvk = groth16py::verify::prepare_as::<ark_bls12_381::Bls12_381>(&vk)?;
    let ok = groth16py::verify::verify_core(&pvk, &proof, &public_inputs)?;
    ```

!!! note "Wheels are self-contained"
    Wheels are `abi3` (one per platform, CPython ≥ 3.9) and bundle everything: the circom-2 compiler crates, the `wasmi` WASM interpreter, the `boa` JS engine for the legacy path, and the vendored circomlibs + circuit sources. **No Rust toolchain, no Node, no npm** to install or run.

The project is [GPL-3.0 licensed](https://github.com/luksgrin/groth16py/blob/main/LICENSE).
