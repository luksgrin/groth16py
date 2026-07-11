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

class Verifier:
    """Prepared verifier over a `VerifyingKey` — WASM-free (§9.1, §10)."""

    def __init__(self, vk: VerifyingKey) -> None: ...
    def verify(self, proof: bytes, public_inputs: Sequence[int]) -> bool: ...
    def verify_snarkjs(self, proof_json: str, public_json: str) -> bool: ...

class ProvingKey:
    """Opaque Groth16 proving key, carrying the R1CS for proving (§8)."""

def setup(r1cs_path: str) -> tuple[ProvingKey, VerifyingKey]:
    """Native single-party setup from a circom `.r1cs` — UNSAFE for production funds
    (§8, §14). Pure Rust, no wasmer."""

def prove_wtns(pk: ProvingKey, wtns_path: str) -> bytes:
    """Prove from a precomputed `.wtns` witness (snarkjs/circom format); returns the
    Ethereum `bytes` proof blob (§6b, §9). Pure Rust — the witness may come from any tool.
    Always available."""

def prove(
    pk: ProvingKey,
    graph_path: str,
    inputs: dict[str, object],
) -> bytes:
    """Generate the witness in-process from a circom-witnesscalc graph + inputs, then prove;
    returns the Ethereum `bytes` proof blob (§6b, §9). Pure Rust (graph-based), no wasmer.

    Bundled in the published wheels (the `native` feature). Absent only from a bespoke build
    made without that feature (e.g. a protoc-free source build)."""
