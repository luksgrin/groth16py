"""Type stubs for the compiled `groth16py._groth16py` extension (§4, §10)."""

from typing import Literal, Sequence

__version__: str

CurveId = Literal["bn254", "bls12-381"]

SUPPORTED_CURVES: tuple[str, ...]
"""The supported curve ids: `("bn254", "bls12-381")`."""

def scalar_field(curve: str = "bn254") -> int:
    """The scalar-field modulus `r` of `curve`: public inputs and signals must be `< r`.
    Raises `ValueError` for an unknown curve id."""

class EncodingError(Exception): ...
class VerificationError(Exception): ...
class SetupError(Exception): ...
class WitnessError(Exception): ...

class VerifyingKey:
    """Groth16 verifying key (snarkjs `verification_key.json` shape, §5) on a known curve."""

    @staticmethod
    def from_snarkjs(json_str: str) -> "VerifyingKey":
        """Parse snarkjs VK JSON. The `"curve"` field selects the curve: `"bn128"`/`"bn254"`/
        absent -> BN254, `"bls12381"` -> BLS12-381."""
    @staticmethod
    def from_snarkjs_file(path: str) -> "VerifyingKey": ...
    @property
    def n_public(self) -> int: ...
    @property
    def curve(self) -> CurveId:
        """`"bn254"` or `"bls12-381"`."""
    def to_solidity(
        self,
        pragma: str = "^0.8.29",
        contract_name: str = "Verifier",
        style: str | None = None,
    ) -> str:
        """Emit a Solidity verifier (BN254 only; raises `ValueError` "not implemented for
        bls12-381" on a BLS12-381 key). `style` is "snarkjs" (canonical, default) or "bytes"
        (websnark/tornado `verifyProof(bytes, uint256[N])`)."""
    def to_vyper(
        self,
        pragma: str = "~=0.4.0",
        contract_name: str = "Verifier",
        style: str | None = None,
    ) -> str:
        """Emit a Vyper verifier (Vyper 0.4.x).

        BN254: `style` is "snarkjs" (canonical `verifyProof(a, b, c, input)`, default) or
        "bytes" (`verifyProof(Bytes[256], input)`), on the alt_bn128 precompiles.

        BLS12-381: the only style is "bytes" (the default): `verifyProof(proof: Bytes[512],
        input: uint256[N]) -> bool` on the EIP-2537 precompiles (G1MSM 0x0c, PAIRING_CHECK
        0x0f). Malformed input (wrong length, input >= r, bad point encodings / off-curve /
        out-of-subgroup points) reverts; a well-formed invalid proof returns False.

        `contract_name` is used only in the header comment (a Vyper module is named by its file)."""
    def save(self, path: str) -> None:
        """Serialize this VK (curve tag + arkworks CanonicalSerialize); round-trips with `load`."""
    @staticmethod
    def load(path: str) -> "VerifyingKey":
        """Load a VK written by `save` (untagged files from groth16py 0.2.x load as BN254)."""
    def to_json(self) -> str:
        """Export as a snarkjs `verification_key.json` string (inverse of `from_snarkjs`);
        `"curve"` is `"bn128"` or `"bls12381"`."""

class Verifier:
    """Prepared verifier over a `VerifyingKey` — WASM-free (§9.1, §10)."""

    def __init__(self, vk: VerifyingKey) -> None: ...
    @property
    def curve(self) -> CurveId: ...
    def verify(self, proof: bytes, public_inputs: Sequence[int]) -> bool:
        """Verify an Ethereum-encoded proof: 256 bytes on BN254 (EIP-197 words), 512 bytes on
        BLS12-381 (`A || B || C`, EIP-2537 encoding). Malformed proofs raise `EncodingError`;
        public inputs `>= r` raise `EncodingError`; a wrong input count raises
        `VerificationError`."""
    def verify_snarkjs(self, proof_json: str, public_json: str) -> bool: ...

class ProvingKey:
    """Opaque Groth16 proving key, carrying the R1CS/matrices (and optionally the `.wasm`)
    for proving (§8)."""

    @property
    def curve(self) -> CurveId:
        """`"bn254"` or `"bls12-381"`."""

    @property
    def zkey_exportable(self) -> bool:
        """Whether `export_zkey` can write this key for snarkjs / rapidsnark / groth16-zorch:
        `True` for keys from `setup` / `setup_circom` made by groth16py >= 0.4 and for
        `import_zkey` keys; `False` for native keys saved by groth16py < 0.4 (their H query is
        in arkworks' libsnark QAP basis, not the circom basis those provers use) and for legacy
        websnark/snarkjs-0.1.x keys."""

    def save(self, path: str) -> None:
        """Serialize this proving key (CRS + `.wasm` + constraints) to a file, to reuse it in
        a later process without recompiling/re-importing (§8 B1). Native-feature build only."""
    @staticmethod
    def load(path: str) -> "ProvingKey":
        """Load a proving key written by `save` (0.2.x files load as BN254). Native-feature
        build only."""

def setup(r1cs_path: str, curve: str = "bn254") -> tuple[ProvingKey, VerifyingKey]:
    """Native single-party setup from a circom `.r1cs` — UNSAFE for production funds
    (§8, §14). Pure Rust, no wasmer. `curve` must match the prime the `.r1cs` was compiled
    for (`circom --prime bn128|bls12381`), else `ValueError`.

    Since 0.4 the parameters are generated in the snarkjs/circom QAP basis, so the key can be
    written with `export_zkey` and proven by snarkjs, rapidsnark or groth16-zorch."""

def setup_circom(
    circom_path: str, link_libraries: list[str] = ..., curve: str = "bn254"
) -> tuple[ProvingKey, VerifyingKey]:
    """Compile a `.circom` source in-process (circom compiler crates) to `.r1cs` + `.wasm`
    over `curve`'s scalar field (`"bn254"` -> `--prime bn128`, `"bls12-381"` -> `--prime
    bls12381`), then run single-party setup on that curve. The returned `ProvingKey` carries
    the `.wasm`, so `prove(pk, inputs)` needs nothing else. `link_libraries` are `-l` include
    dirs (e.g. circomlib — whose hash/curve gadgets are BN254-only). UNSAFE for production
    funds (§8, §14).

    Only present in a `native`-feature build (bundled in the published wheels)."""

def import_zkey(
    zkey_path: str,
    circom_path: str | None = ...,
    link_libraries: list[str] = ...,
    curve: str = "bn254",
) -> tuple[ProvingKey, VerifyingKey]:
    """Import a snarkjs Groth16 ceremony `.zkey` — the production path (§8). Proving with the
    returned key yields proofs that verify under the ceremony VK (no toxic waste). Pass
    `circom_path` to also compile the circuit so `prove(pk, inputs)` works in-process;
    otherwise use `prove_wtns`. The circuit must match the one the zkey was generated from.
    BN254 only (`curve` other than "bn254" raises `ValueError`).

    Only present in a `native`-feature build (bundled in the published wheels)."""

def import_websnark_pk(
    bin_path: str, vk_json_path: str, circuit_json_path: str, curve: str = "bn254"
) -> tuple[ProvingKey, VerifyingKey]:
    """Import the DEPLOYED websnark binary proving key (`withdraw_proving_key.bin`, Montgomery
    form) + its VK JSON + the circuit JSON (for the setup-independent constraint matrices).

    Proofs from this key (via `prove_wtns` with a legacy-order witness) **verify against the
    already-deployed verifier, no redeploy** — the Tornado Mode-A path (validated on-chain).
    Proving uses websnark's g=7 FFT domain. BN254 only (`curve` must be "bn254").

    Only present in a `native`-feature build."""

def import_snarkjs_pk(
    pk_json_path: str, vk_json_path: str, curve: str = "bn254"
) -> tuple[ProvingKey, VerifyingKey]:
    """Import a legacy snarkjs 0.1.x `"groth"` proving key JSON + its VK JSON. Proving
    auto-detects the CRS's FFT domain (snarkjs g=5 vs websnark g=7), so proofs verify under
    the imported key's own VK; prove via `prove_wtns` with a legacy-order witness.

    NOTE: a snarkjs `groth` proving-key JSON is self-consistent with its *own* VK. Tornado's
    committed `withdraw_proving_key.json` is an orphaned setup (different from the deployed
    verifier, and a `groth` PK JSON carries no `vk_gamma_2`/`IC` to rebuild a full VK) — to
    target the deployed verifier, use `import_websnark_pk` with the deployed `.bin`.
    BN254 only (`curve` must be "bn254").

    Only present in a `native`-feature build."""

def prove_wtns(pk: ProvingKey, wtns_path: str) -> bytes:
    """Prove from a precomputed `.wtns` witness (snarkjs/circom format); returns the
    Ethereum `bytes` proof blob (§6b, §9) for the key's curve (256 bytes BN254, 512 bytes
    BLS12-381). The `.wtns` prime must match the key's curve. Pure Rust — the witness may come
    from any tool. Always available."""

def compile_legacy(
    circom_path: str,
    link_libraries: list[str] = ...,
    out: str | None = ...,
    curve: str = "bn254",
) -> str:
    """Compile a legacy **circom-1** circuit (`signal private input`, no `pragma`) in-process,
    pure Rust — by running the actual `circom@0.0.35` compiler under a bundled JS engine (boa),
    no Node. The output (the `withdraw.json` shape) is **wire-identical** to the original
    circom-1 compiler, so a recompiled circuit stays compatible with the deployed legacy
    keys/verifier (no redeploy). Returns the compiled-circuit JSON; also writes it to `out` if
    given. `link_libraries` are include search dirs (e.g. `groth16py.circomlib_path(1)`);
    includes are resolved relative to the source and then searched in those dirs. BN254 only
    (circom-1 has no `--prime`; `curve` must be "bn254").

    Only present in a `native`-feature build."""

def prove_legacy(
    pk: ProvingKey, circuit_json_path: str, inputs: dict[str, object]
) -> bytes:
    """Generate a witness for a legacy **circom-1** circuit in-process (pure Rust, via a
    bundled JS engine — no Node) and prove against a legacy CRS; returns the Ethereum `bytes`
    proof blob (§6b, §9.2). `circuit_json_path` is the compiled circom-1 circuit (e.g.
    Tornado's `withdraw.json`); `inputs` maps each named input signal to an int or nested
    lists of ints. With `import_websnark_pk`/`import_snarkjs_pk`, this is the fully Node-free
    Tornado Mode-A path. BN254 only (a BLS12-381 key raises `ValueError`).

    Only present in a `native`-feature build."""

def generate_witness(pk: ProvingKey, inputs: dict[str, object], wtns_path: str) -> list[int]:
    """Compute the witness in-process (the circuit's `.wasm` under wasmi, as `prove` does),
    check it against the circuit's constraints, and write it to `wtns_path` as a standard
    snarkjs/circom `.wtns` (version 2, the key's scalar-field prime in the header; BN254 or
    BLS12-381). Returns the public signals (outputs, then public inputs) — what an external
    prover writes to `public.json`.

    With `export_zkey`, this produces the inputs of `snarkjs groth16 prove`, rapidsnark's
    `prover` and `groth16-zorch circom prove`. Requires a key carrying the `.wasm`
    (`setup_circom`, or `import_zkey` with `circom_path`), else `WitnessError`; inputs that do
    not satisfy the circuit raise `WitnessError`.

    Only present in a `native`-feature build (bundled in the published wheels)."""

def export_zkey(pk: ProvingKey, zkey_path: str) -> None:
    """Write `pk` as a snarkjs Groth16 `.zkey` (all sections a prover reads, including the
    coefficients and H-query sections), for proving with snarkjs, rapidsnark or groth16-zorch
    from a `.wtns` written by `generate_witness`.

    Works for keys from `setup` / `setup_circom` made by groth16py >= 0.4 (BN254 and BLS12-381;
    rapidsnark and groth16-zorch prove BN254 only) and for `import_zkey` keys, whose re-export
    reproduces the imported file. Raises `SetupError` when `pk.zkey_exportable` is `False`
    (native keys saved by groth16py < 0.4, legacy websnark/snarkjs-0.1.x keys)."""

def snarkjs_to_calldata(
    proof_json: str, public_json: str, curve: str | None = None
) -> tuple[bytes, list[int]]:
    """Convert a snarkjs-format proof (`proof.json` text) and public signals (`public.json`
    text) — as written by snarkjs, rapidsnark or groth16-zorch — into `(proof_bytes,
    public_inputs)`: the Ethereum calldata groth16py's verifiers take (256 bytes on BN254, 512
    on BLS12-381), for `Verifier.verify` or a `style="bytes"` verifier's `verifyProof`.

    `curve` defaults to the JSON's `"curve"` field (`"bn128"` / `"bls12381"`), else BN254; if
    both are given and disagree, `ValueError`. Off-curve / out-of-subgroup points, public
    inputs `>= r` and non-Groth16 proofs raise `EncodingError`."""

def calldata_to_snarkjs(
    proof: bytes, public_inputs: Sequence[int], curve: str = "bn254"
) -> tuple[str, str]:
    """The reverse of `snarkjs_to_calldata`: an Ethereum proof blob (as returned by `prove`)
    and integer public inputs -> `(proof_json, public_json)` strings in snarkjs format, accepted
    by `snarkjs groth16 verify`, `groth16-zorch circom verify` and `Verifier.verify_snarkjs`.
    Malformed proofs or inputs `>= r` raise `EncodingError`."""

def prove(pk: ProvingKey, inputs: dict[str, object]) -> bytes:
    """Generate the witness in-process by running the circuit's `.wasm` under wasmi (pure
    Rust, no wasmer), then prove; returns the Ethereum `bytes` proof blob (§6b, §9) on the
    key's curve: 256 bytes on BN254, 512 bytes on BLS12-381 (`A (G1, 128) || B (G2, 256) ||
    C (G1, 128)`, EIP-2537 encoding). `inputs` maps each circom input signal to an int or a
    (possibly nested) list of ints. Requires a `ProvingKey` from `setup_circom`.

    Only present in a `native`-feature build (bundled in the published wheels)."""
