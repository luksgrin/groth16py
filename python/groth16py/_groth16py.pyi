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
        self, pragma: str = "^0.8.29", contract_name: str = "Verifier"
    ) -> str: ...

class Verifier:
    """Prepared verifier over a `VerifyingKey` — WASM-free (§9.1, §10)."""

    def __init__(self, vk: VerifyingKey) -> None: ...
    def verify(self, proof: bytes, public_inputs: Sequence[int]) -> bool: ...
    def verify_snarkjs(self, proof_json: str, public_json: str) -> bool: ...

class ProvingKey:
    """Opaque Groth16 proving key (§8)."""

def setup(r1cs_path: str) -> tuple[ProvingKey, VerifyingKey]:
    """Native single-party setup — UNSAFE for production funds (§8, §14)."""

def prove(
    pk: ProvingKey,
    wasm_path: str,
    r1cs_path: str,
    inputs: dict[str, object],
) -> bytes:
    """Witness + prove; returns the Ethereum `bytes` proof blob (§6b, §9)."""
