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
    "circomlib_path",
    "circuit_path",
    "EncodingError",
    "VerificationError",
    "SetupError",
    "WitnessError",
    "__version__",
]

import os as _os

_VENDOR = _os.path.join(_os.path.dirname(__file__), "_vendor")


def circomlib_path(version: int = 1) -> str:
    """Filesystem path to the vendored circomlib `circuits/` for a circom generation, to pass as
    a `link_libraries` include dir. `version=1` is the legacy circom-1 circomlib (for
    `compile_legacy`); `version=2` is circom-2 circomlib (for `setup_circom`). Both are vendored
    in the wheel, so no npm/Node is needed."""
    if version == 1:
        return _os.path.join(_VENDOR, "circomlib1", "circuits")
    if version == 2:
        return _os.path.join(_VENDOR, "circomlib2", "circuits")
    raise ValueError(f"no vendored circomlib for circom version {version}")


def circuit_path(name: str = "withdraw", version: int = 1) -> str:
    """Filesystem path to a vendored circuit source. `version=1` is the legacy circom-1 Tornado
    source (compile with `compile_legacy(circuit_path(name), [circomlib_path(1)])`); `version=2`
    is the circom-2 port (`setup_circom(circuit_path(name, 2), [circomlib_path(2)])`)."""
    if version in (1, 2):
        return _os.path.join(_VENDOR, f"circuits{version}", f"{name}.circom")
    raise ValueError(f"no vendored circom-{version} source for {name!r}")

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
