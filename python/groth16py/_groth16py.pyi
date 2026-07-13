"""Type stubs for the compiled `groth16py._groth16py` extension (§4, §10)."""

from typing import Sequence

__version__: str

class EncodingError(Exception): ...
class VerificationError(Exception): ...
class SetupError(Exception): ...
class WitnessError(Exception): ...

class VerifyingKey:
    """BN254 Groth16 verifying key (snarkjs `verification_key.json` shape, §5)."""

    @staticmethod
    def from_snarkjs(json_str: str) -> "VerifyingKey": ...
    @staticmethod
    def from_snarkjs_file(path: str) -> "VerifyingKey": ...
    @property
    def n_public(self) -> int: ...
    def to_solidity(
        self,
        pragma: str = "^0.8.29",
        contract_name: str = "Verifier",
        style: str = "snarkjs",
    ) -> str:
        """Emit a Solidity verifier. `style` is "snarkjs" (canonical, default) or
        "bytes" (websnark/tornado `verifyProof(bytes, uint256[N])`)."""
    def to_vyper(
        self,
        pragma: str = "~=0.4.0",
        contract_name: str = "Verifier",
        style: str = "snarkjs",
    ) -> str:
        """Emit a Vyper verifier (Vyper 0.4.x). `style` is "snarkjs" (canonical
        `verifyProof(a, b, c, input)`, default) or "bytes" (`verifyProof(Bytes[256], input)`).
        `contract_name` is used only in the header comment (a Vyper module is named by its file)."""
    def save(self, path: str) -> None:
        """Serialize this VK to a file (arkworks CanonicalSerialize); round-trips with `load`."""
    @staticmethod
    def load(path: str) -> "VerifyingKey":
        """Load a VK written by `save`."""
    def to_json(self) -> str:
        """Export as a snarkjs `verification_key.json` string (inverse of `from_snarkjs`)."""

class Verifier:
    """Prepared verifier over a `VerifyingKey` — WASM-free (§9.1, §10)."""

    def __init__(self, vk: VerifyingKey) -> None: ...
    def verify(self, proof: bytes, public_inputs: Sequence[int]) -> bool: ...
    def verify_snarkjs(self, proof_json: str, public_json: str) -> bool: ...

class ProvingKey:
    """Opaque Groth16 proving key, carrying the R1CS/matrices (and optionally the `.wasm`)
    for proving (§8)."""

    def save(self, path: str) -> None:
        """Serialize this proving key (CRS + `.wasm` + constraints) to a file, to reuse it in
        a later process without recompiling/re-importing (§8 B1). Native-feature build only."""
    @staticmethod
    def load(path: str) -> "ProvingKey":
        """Load a proving key written by `save`. Native-feature build only."""

def setup(r1cs_path: str) -> tuple[ProvingKey, VerifyingKey]:
    """Native single-party setup from a circom `.r1cs` — UNSAFE for production funds
    (§8, §14). Pure Rust, no wasmer."""

def setup_circom(
    circom_path: str, link_libraries: list[str] = ...
) -> tuple[ProvingKey, VerifyingKey]:
    """Compile a `.circom` source in-process (circom compiler crates) to `.r1cs` + `.wasm`,
    then run single-party setup. The returned `ProvingKey` carries the `.wasm`, so
    `prove(pk, inputs)` needs nothing else. `link_libraries` are `-l` include dirs (e.g.
    circomlib). UNSAFE for production funds (§8, §14).

    Only present in a `native`-feature build (bundled in the published wheels)."""

def import_zkey(
    zkey_path: str, circom_path: str | None = ..., link_libraries: list[str] = ...
) -> tuple[ProvingKey, VerifyingKey]:
    """Import a snarkjs Groth16 ceremony `.zkey` — the production path (§8). Proving with the
    returned key yields proofs that verify under the ceremony VK (no toxic waste). Pass
    `circom_path` to also compile the circuit so `prove(pk, inputs)` works in-process;
    otherwise use `prove_wtns`. The circuit must match the one the zkey was generated from.

    Only present in a `native`-feature build (bundled in the published wheels)."""

def import_websnark_pk(
    bin_path: str, vk_json_path: str, circuit_json_path: str
) -> tuple[ProvingKey, VerifyingKey]:
    """Import the DEPLOYED websnark binary proving key (`withdraw_proving_key.bin`, Montgomery
    form) + its VK JSON + the circuit JSON (for the setup-independent constraint matrices).

    Proofs from this key (via `prove_wtns` with a legacy-order witness) **verify against the
    already-deployed verifier, no redeploy** — the Tornado Mode-A path (validated on-chain).
    Proving uses websnark's g=7 FFT domain.

    Only present in a `native`-feature build."""

def import_snarkjs_pk(
    pk_json_path: str, vk_json_path: str
) -> tuple[ProvingKey, VerifyingKey]:
    """Import a legacy snarkjs 0.1.x `"groth"` proving key JSON + its VK JSON. Proving
    auto-detects the CRS's FFT domain (snarkjs g=5 vs websnark g=7), so proofs verify under
    the imported key's own VK; prove via `prove_wtns` with a legacy-order witness.

    NOTE: a snarkjs `groth` proving-key JSON is self-consistent with its *own* VK. Tornado's
    committed `withdraw_proving_key.json` is an orphaned setup (different from the deployed
    verifier, and a `groth` PK JSON carries no `vk_gamma_2`/`IC` to rebuild a full VK) — to
    target the deployed verifier, use `import_websnark_pk` with the deployed `.bin`.

    Only present in a `native`-feature build."""

def prove_wtns(pk: ProvingKey, wtns_path: str) -> bytes:
    """Prove from a precomputed `.wtns` witness (snarkjs/circom format); returns the
    Ethereum `bytes` proof blob (§6b, §9). Pure Rust — the witness may come from any tool.
    Always available."""

def compile_legacy(
    circom_path: str, link_libraries: list[str] = ..., out: str | None = ...
) -> str:
    """Compile a legacy **circom-1** circuit (`signal private input`, no `pragma`) in-process,
    pure Rust — by running the actual `circom@0.0.35` compiler under a bundled JS engine (boa),
    no Node. The output (the `withdraw.json` shape) is **wire-identical** to the original
    circom-1 compiler, so a recompiled circuit stays compatible with the deployed legacy
    keys/verifier (no redeploy). Returns the compiled-circuit JSON; also writes it to `out` if
    given. `link_libraries` are include search dirs (e.g. `groth16py.circomlib_path(1)`);
    includes are resolved relative to the source and then searched in those dirs.

    Only present in a `native`-feature build."""

def prove_legacy(
    pk: ProvingKey, circuit_json_path: str, inputs: dict[str, object]
) -> bytes:
    """Generate a witness for a legacy **circom-1** circuit in-process (pure Rust, via a
    bundled JS engine — no Node) and prove against a legacy CRS; returns the Ethereum `bytes`
    proof blob (§6b, §9.2). `circuit_json_path` is the compiled circom-1 circuit (e.g.
    Tornado's `withdraw.json`); `inputs` maps each named input signal to an int or nested
    lists of ints. With `import_websnark_pk`/`import_snarkjs_pk`, this is the fully Node-free
    Tornado Mode-A path.

    Only present in a `native`-feature build."""

def prove(pk: ProvingKey, inputs: dict[str, object]) -> bytes:
    """Generate the witness in-process by running the circuit's `.wasm` under wasmi (pure
    Rust, no wasmer), then prove; returns the Ethereum `bytes` proof blob (§6b, §9).
    `inputs` maps each circom input signal to an int or a (possibly nested) list of ints.
    Requires a `ProvingKey` from `setup_circom`.

    Only present in a `native`-feature build (bundled in the published wheels)."""
