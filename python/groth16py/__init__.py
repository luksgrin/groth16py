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
    prove_wtns,
    setup,
)

__all__ = [
    "VerifyingKey",
    "Verifier",
    "ProvingKey",
    "setup",
    "prove_wtns",
    "EncodingError",
    "VerificationError",
    "SetupError",
    "WitnessError",
    "__version__",
]

# In-process circom compilation + witness generation (`setup_circom` and
# `prove(pk, inputs)`) are present when the extension is built with the `native` feature
# (circom compiler crates + wasmi). Bundled in the published wheels.
try:  # pragma: no cover
    from ._groth16py import (  # noqa: F401
        compile_legacy,
        import_snarkjs_pk,
        import_websnark_pk,
        import_zkey,
        prove,
        prove_legacy,
        setup_circom,
    )

    __all__ += [
        "setup_circom",
        "import_zkey",
        "import_snarkjs_pk",
        "import_websnark_pk",
        "prove",
        "prove_legacy",
        "compile_legacy",
    ]
except ImportError:  # pragma: no cover
    pass
