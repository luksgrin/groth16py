# Vendored circom-1 compiler

These files are the **legacy circom-1 compiler**, run verbatim inside a pure-Rust JS engine
(boa) by [`../../circom1_compile.rs`](../../circom1_compile.rs) so `compile_legacy(...)` can
recompile circom-1 circuits with byte-identical wire order to the original toolchain — no Node.

| File | Source | Version | License |
|------|--------|---------|---------|
| `compiler.js`, `exec.js`, `gencode.js`, `genOptCode.js`, `lcalgebra.js` | [`circom`](https://www.npmjs.com/package/circom) `src/` | 0.0.35 | GPL-3.0 |
| `jaz.js` | `circom` `parser/jaz.js` (jison-generated) | 0.0.35 | GPL-3.0 |
| `big-integer.js` | [`big-integer`](https://www.npmjs.com/package/big-integer) `BigInteger.js` | 1.6.36 | Unlicense (public domain) |

They are unmodified upstream sources. circom 0.0.35 is GPL-3.0, matching this crate's license.
`genOptCode.js` is included for completeness but is not required by the compile path. The
CommonJS `require`, `fs`/`path`/`assert`/`console` shims, and the file-reading host live in
`circom1_compile_harness.js` + `circom1_compile.rs`.
