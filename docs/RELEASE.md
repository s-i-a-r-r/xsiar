# Build and release checklist

The main branch contains XSIAR 0.8.0. The version number identifies the code under review. The [existing production channel](https://github.com/s-i-a-r-r/xsiar/releases/tag/v0.7.0) is separate. A green push alone never publishes packages.

## Reproduce development checks

Use an isolated Python 3.12 environment, the pinned Rust toolchain, the workspace lock and a clean checkout. Install platform build tools and Node.js if testing the JavaScript example.

```sh
python -m pip install -r requirements.lock
python -m pip install --require-hashes -r desktop.lock
python -m pip install . --no-deps --no-build-isolation
python -m pytest -q
python tools/differential.py
python tools/desktop_check.py
python tools/node_check.py
python -m build --no-isolation
python tools/package_desktop.py
```

The last command freezes the installed package and runs an offline smoke test. Its output is an unsigned application archive with a separate checksum. The host controls the trustworthiness of both. Run the command from a graphical session or set QT_QPA_PLATFORM to offscreen for testing. Source packages contain the Python and Rust library. Use the full repository for release automation and project checks.

## Release prerequisites

1. Check the exact commit across the [Python and Rust matrix](https://github.com/s-i-a-r-r/xsiar/actions/workflows/reference.yml), [wheels](https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml), [desktop](https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml) and [rebuild](https://github.com/s-i-a-r-r/xsiar/actions/workflows/rebuild.yml). Run the scheduled suites separately. Inspect warnings.
2. Complete the [dependency review](../supply-chain/README.md), real device matrix, checked formal model, security review and independent audit package. Check the combiner, key schedule, signatures, framing, commitment, padding, key bundles and transitions. Reconcile all changes in the changelog.
3. Resolve cross-host digest discrepancies. Set SOURCE_DATE_EPOCH from the exact commit. The Linux comparison uses two isolated directories and validates RECORD before normalizing local CycloneDX references. Repeatability on one machine does not show independent reproducibility.
4. Review permissions, branch protection, two-factor authentication and environment approval rules. Provision platform identities, sign and verify native executables and the release tag. Generate and check SBOMs, provenance and signatures for the actual final artifacts. Do not distribute unsigned test archives as stable installers.
5. Confirm the package, CLI, desktop and documentation agree on the intended version. Only after these checks pass, create the signed release tag at main. Configure trusted publishing for s-i-a-r-r/xsiar, release.yml and the corresponding environment at each registry.
6. The [publication workflow](../.github/workflows/release.yml) is manual. It rejects development versions, an unmatched tag, missing formal or audit documentation and unresolved Cargo Vet criteria. The gates are necessary but cannot attest to the contents of a human review. Require reviewers on the publishing environments. Check TestPyPI first.
7. On a real release, verify all five wheels, source archive, checksums, publisher attestations and clean installs from the target index. Publish native builds only after platform-specific validation. Retain old reader versions and immutable tags for migration.

Current gaps are listed in [validation](VALIDATION.md). No release approval is implied by this checklist.

## Distribution checks

The wheel job checks target tags, metadata, packaged Python and desktop files, the native extension, the CycloneDX inventory and every RECORD digest against the checkout. The source job checks the source metadata, Cargo lock, application entry points and PyPI description. A separate read-only job checks the entire stable set before the publishing job receives an identity token. The publisher downloads the products again and checks the six files against SHA256SUMS before uploading. These checks establish internal consistency. Independent signing, reproducible builds, trusted builders and human review remain separate requirements.

For local checks, use `python tools/distribution.py wheelhouse wheel` with a single supported wheel or `python tools/distribution.py source-only source` with a single source archive. The release mode requires a stable version and the full matrix. Development builds fail this mode by design.
