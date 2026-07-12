# Vendored circom-1 assets

Shipped in the wheel so the legacy (circom-1 / Track-1) flow runs from a bare `pip install` —
no npm, no Node, no external checkout. Resolved at runtime via `groth16py.circomlib_path(1)` and
`groth16py.circuit_path(name)`.

| Path | Source | Ref | License |
|------|--------|-----|---------|
| `circomlib1/circuits/*.circom` | [tornadocash/circomlib](https://github.com/tornadocash/circomlib) (circom-1 fork) | `c372f14d` | GPL-3.0 |
| `circuits1/{withdraw,merkleTree}.circom` | [tornadocash/tornado-core](https://github.com/tornadocash/tornado-core) `circuits/` | — | MIT |

Unmodified upstream sources. `compile_legacy(circuit_path("withdraw"), [circomlib_path(1)])`
reproduces the committed `withdraw.json` with byte-identical wire order (see `circom1_compile.rs`).
