# Concepts

## The idea

A Groth16 proof is a constant-size argument that a witness satisfies an arithmetic circuit. The circuit is compiled to an R1CS (a system of constraints $A\vec z \circ B\vec z = C\vec z$), turned into a **QAP**, and a one-time **trusted setup** produces a proving key (a CRS) and a verifying key. Proving reduces to a few multi-scalar multiplications over BN254 plus one quotient polynomial

$$
H(x) \;=\; \frac{A(x)\,B(x) - C(x)}{Z(x)},
$$

and verification is three pairings. The math is standardized — what is **not** standardized is the toolchain that produces the circuit, the keys, the witness, and the proof. groth16py's job is to speak every dialect.

## Two generations

Groth16 tooling comes in two generations that are **wire-incompatible**: a proof verifies only if the proving key, the witness, and the prover's FFT domain all agree. The classic legacy pipeline (e.g. [Tornado Cash](https://github.com/tornadocash/tornado-core)):

```mermaid
flowchart LR
  src["withdraw.circom<br/>(circom-1)"] --> c1["circom@0.0.35"]
  c1 --> cj["withdraw.json<br/>(R1CS + JS witness code)"]
  cj --> sj["snarkjs setup<br/>(g=5 FFT)"]
  sj --> pk["proving key .json + VK"]
  pk --> bp["websnark buildpkey"]
  bp --> bin["proving key .bin<br/>(Montgomery)"]
  bin --> ws["websnark prover<br/>(g=7 FFT)"]
  pk --> gv["snarkjs generateverifier"]
  gv --> sol["Verifier.sol"]
```

The modern pipeline replaces circom-1 with the Rust **circom-2** compiler (`.r1cs` + a `.wasm` witness calculator) and snarkjs's `.zkey` ceremony format. groth16py implements **both** and bridges the encodings.

## The four axes that must line up

Get any one of these wrong and the pairing check fails.

### 1. Witness calculator

circom-2 emits a `.wasm` module. **circom-1 emits JavaScript** embedded in the circuit JSON — template functions `eval`-ed against a `ctx` host object (`setSignal` / `getSignal` / `callFunction` / …) with a `big-integer`-style API. There is no `.wasm`; running it needs a JS engine.

### 2. FFT domain generator

Setup places the R1CS constraints on the powers of a root of unity $\omega$; the prover must interpolate $H$ on the **same** $\omega$. The root is derived from a field generator $g$ as $\omega = g^{(q-1)/2^{k}}$ for the $2^{k}$-point domain:

$$
\text{snarkjs 0.1.x, arkworks:}\quad g = 5
\qquad\qquad
\text{websnark:}\quad g = 7 \;\;(\texttt{buildFFT(…, 7)}).
$$

A key made under one generator and proven under the other yields an off-domain $H$ → an invalid proof. **The generator is not stored in the key**, so groth16py builds a proof on each domain and keeps the one that verifies against the key's own VK.

!!! warning "This is the subtle one"
    The deployed Tornado proving key uses websnark's $g=7$ domain, while a stock `snarkjs setup` key uses $g=5$. Two structurally identical keys, two different domains — indistinguishable from the bytes alone. groth16py auto-detects.

### 3. Proving-key encoding

The same CRS is serialized three incompatible ways:

| Format | Field form | Point at infinity | Fp2 order |
|---|---|---|---|
| snarkjs 0.1.x JSON | decimal, standard form | `z == 0` (projective `[x, y, z]`) | $(c_0, c_1)$ |
| websnark `.bin` | Montgomery, little-endian | $(0, 1)$ | $(c_0, c_1)$ |
| modern `.zkey` | Montgomery, binary framed | $(0, 0)$ | $(c_0, c_1)$ |

…plus the Ethereum G2 Fp2 **word swap** in proof/VK byte layouts. Encoding adapters normalize all of these into arkworks points.

### 4. QAP reduction

Three different $H$ layouts for the same circuit:

| Reduction | Used by |
|---|---|
| `LibsnarkReduction` | arkworks native setup |
| `CircomReduction` | snarkjs modern `.zkey` |
| top-$N$ coefficients of $A\cdot B$ on the $g$-domain | websnark / snarkjs-0.1.x |

## How groth16py replicates each

```mermaid
flowchart TD
  subgraph core["groth16py (Rust, arkworks)"]
    direction TB
    enc["encoding adapters<br/>(Montgomery ↔ standard, ∞, Fp2)"]
    c2["circom-2 crates → .r1cs/.wasm"]
    c1["boa: circom@0.0.35 + circom-1 witness"]
    prov["provers: Libsnark / Circom / websnark g=7·g=5 NTT"]
    ver["pairing verify + Solidity emitter"]
  end
  c2 --> wasmi["wasmi (witness)"]
  c1 --> prov
  wasmi --> prov
  enc --> prov
  prov --> ver
```

| To replicate | How | API |
|---|---|---|
| circom-2 compile + witness | circom compiler crates → `.wasm` → [`wasmi`](https://github.com/wasmi-labs/wasmi) | `setup_circom`, `prove` |
| **circom-1 compile** | the real `circom@0.0.35` run in [`boa`](https://github.com/boa-dev/boa) — output is **wire-identical** | `compile_legacy` |
| **circom-1 witness** | the `eval`-able templates run in `boa` | `prove_legacy` |
| modern `.zkey` proving | `CircomReduction` | `import_zkey` + `prove` |
| websnark / snarkjs-0.1.x proving | manual **g=7/g=5 NTT** prover, domain auto-detected | `import_websnark_pk` / `import_snarkjs_pk` + `prove_legacy` |
| key encodings | encoding adapters | the importers |
| verifier | pure-arkworks pairing + both Solidity ABIs | `Verifier`, `to_solidity` |

The one place groth16py breaks its "composition, not reimplementation" rule is legacy proving — no maintained crate reproduces websnark's $g=7$ construction, so it is written from scratch (see the [Rust guide](rust.md)). Everywhere else, a capability maps to an existing arkworks or circom crate, and this project is glue.
