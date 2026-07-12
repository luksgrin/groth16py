# Vendored circuit assets

Shipped in the wheel so **both** tracks run from a bare `pip install` — no npm, no Node, no
external checkout. Resolved at runtime via `groth16py.circomlib_path(version)` and
`groth16py.circuit_path(name, version)`.

| Path | Source | Ref | License |
|------|--------|-----|---------|
| `circomlib1/circuits/*.circom` | [tornadocash/circomlib](https://github.com/tornadocash/circomlib) (circom-1 fork) | `c372f14d` | GPL-3.0 |
| `circuits1/{withdraw,merkleTree}.circom` | [tornadocash/tornado-core](https://github.com/tornadocash/tornado-core) `circuits/` | — | MIT |
| `circomlib2/circuits/**/*.circom` | [iden3/circomlib](https://github.com/iden3/circomlib) | v2.0.5 | GPL-3.0 |
| `circuits2/{withdraw,merkleTree}.circom` | this repo's circom-2 port of the tornado source | — | GPL-3.0 |

Unmodified upstream sources (the `circuits1/*` and `circomlib1/*` are circom-1; `circuits2/*` and
`circomlib2/*` are circom-2). Track 1: `compile_legacy(circuit_path("withdraw"), [circomlib_path(1)])`
reproduces the committed `withdraw.json` with byte-identical wire order. Track 2:
`setup_circom(circuit_path("withdraw", 2), [circomlib_path(2)])` for a fresh, redeployable setup.
