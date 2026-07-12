# Publishing

`groth16py` publishes to **PyPI** as self-contained wheels. It is **not** on crates.io.

```mermaid
flowchart LR
  subgraph now["Published"]
    py["groth16py → PyPI<br/>(abi3 wheels, all platforms)"]
  end
  subgraph blocked["Blocked"]
    crate["the crate → crates.io"]
  end
  git["circom compiler crates<br/>(git rev, not on crates.io)"] --> crate
```

## The crates.io blocker

The `native` feature depends on the **circom compiler crates by git revision** (they aren't published on crates.io). **crates.io forbids git dependencies**, so the crate cannot be published there. Depend on it by git instead (see the [Rust guide](rust.md)). The Python extension is a `cdylib` — it goes to PyPI, not crates.io.

## PyPI — live

Installable now:

```bash
pip install groth16py
```

The wheel compiles the git dependencies **at build time** and bundles the result (plus the vendored circomlibs and circuit sources), so the installed wheel is self-contained — no git, no Node, no npm. `abi3` (stable ABI, `py39`) means one wheel per platform covers all Python ≥ 3.9.

### Local build

```bash
maturin build --release
# → target/wheels/groth16py-0.1.0-cp39-abi3-<platform>.whl
```

### Release workflow

[`.github/workflows/wheels.yml`](https://github.com/luksgrin/groth16py/blob/main/.github/workflows/wheels.yml) builds abi3 wheels for Linux (manylinux x86_64 + aarch64), macOS (universal2), and Windows with [`PyO3/maturin-action`](https://github.com/PyO3/maturin-action), plus an sdist, then publishes via **[Trusted Publishing (OIDC)](https://docs.pypi.org/trusted-publishers/)** — no API token.

**One-time setup**

1. On PyPI, register a Trusted Publisher for this repository, workflow **`wheels.yml`**, environment **`pypi`**.
2. Create a GitHub Actions environment named `pypi` (optionally gated to `v*` tags).

**Cutting a release**

1. Bump `version` in `Cargo.toml` **and** `pyproject.toml` (keep them in lockstep).
2. Push to `main` and let [`ci.yml`](https://github.com/luksgrin/groth16py/blob/main/.github/workflows/ci.yml) go green.
3. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.

The tag push triggers `wheels.yml`; the `publish` job fires on a `v*` tag (or a manual run with the `publish` input) and uploads to PyPI. A `workflow_dispatch` run with `publish=false` builds the matrix **without** publishing — do this once before your first tag to check every platform, **especially Windows**.

!!! tip "PyPI rejects re-uploads"
    A given version can be uploaded only once. Bump both `version` fields before tagging the next release, and tag `vX.Y.Z` to match.

## Documentation

[`.github/workflows/docs.yml`](https://github.com/luksgrin/groth16py/blob/main/.github/workflows/docs.yml) builds this MkDocs site plus the rustdoc API (nested under `/api`) and deploys to **GitHub Pages**. Enable Pages (Settings → Pages → Source: *GitHub Actions*) and run the workflow.

## Versioning

Keep `Cargo.toml` and `pyproject.toml` in lockstep, and tag releases `vMAJOR.MINOR.PATCH`.
