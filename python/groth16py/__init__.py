"""groth16py — arkworks-backed Groth16 for Python (no Node.js), over BLS12-381 and BN254.

Full lifecycle: setup, witness generation, prove, verify, and Solidity/Vyper verifier
export. Since 0.4 it also writes the snarkjs `.zkey` / `.wtns` files and converts snarkjs proof
JSON to calldata, so an external prover (snarkjs, rapidsnark, or groth16-zorch on a GPU) can do
the proving step. The curve is a parameter (`curve="bn254"` default, or `curve="bls12-381"`) of every
function that creates keys; keys remember their curve (`.curve`) and everything else
dispatches on it. BLS12-381 is recommended for new deployments; BN254 is kept for
compatibility with existing ones. The heavy crypto lives in the compiled Rust extension
(`_groth16py`); this module just re-exports it. See the package README for details.
"""

from ._groth16py import (  # noqa: F401
    SUPPORTED_CURVES,
    EncodingError,
    ProvingKey,
    SetupError,
    VerificationError,
    Verifier,
    VerifyingKey,
    WitnessError,
    __version__,
    calldata_to_snarkjs,
    export_zkey,
    prove_wtns,
    scalar_field,
    setup,
    snarkjs_to_calldata,
)

__all__ = [
    "VerifyingKey",
    "Verifier",
    "ProvingKey",
    "setup",
    "prove_wtns",
    "export_zkey",
    "snarkjs_to_calldata",
    "calldata_to_snarkjs",
    "scalar_field",
    "SUPPORTED_CURVES",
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
    in the wheel, so no npm/Node is needed.

    NOTE: circomlib's hash/curve gadgets (MiMC, Poseidon, Pedersen, BabyJubJub, EdDSA, and the
    `compconstant`/`aliascheck`/`sign` range checks) hard-code BN254 constants. They compile
    under `curve="bls12-381"` but are NOT sound/meaningful there; use them with BN254 only."""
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
        generate_witness,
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
        "generate_witness",
        "prove_legacy",
        "compile_legacy",
    ]
except ImportError:  # pragma: no cover
    pass
