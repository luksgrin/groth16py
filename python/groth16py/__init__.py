"""groth16py — arkworks-backed BN254 Groth16 for Python (no Node.js).

Full lifecycle: setup, witness generation, prove, verify, and Solidity verifier
export. The heavy crypto lives in the compiled Rust extension (`_groth16py`); this
module just re-exports it. See the package README / spec for details.
"""

from ._groth16py import (  # noqa: F401
    EncodingError,
    ProvingKey,
    SetupError,
    VerificationError,
    Verifier,
    VerifyingKey,
    WitnessError,
    __version__,
    prove,
    setup,
)

__all__ = [
    "VerifyingKey",
    "Verifier",
    "ProvingKey",
    "setup",
    "prove",
    "EncodingError",
    "VerificationError",
    "SetupError",
    "WitnessError",
    "__version__",
]
