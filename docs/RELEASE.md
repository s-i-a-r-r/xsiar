# Build and release checklist

There are separate Python and native distributions. A green build alone never publishes packages.

## Portable PyPI edition

The [Python package](../portable/README.md) contains one universal Python wheel and one corresponding source distribution. It uses the protocol implementation shared with XCQE and cryptography 51.0.1. The XSIAR native extension, Cargo files and Rust sources are excluded at build time. There is no runtime fallback. This edition does not provide the custom native core’s memory-erasure behavior. Its direct backend can still use native components of its own.

Run `python -m pip install -r requirements.lock`, then `python tools/portable.py build public` from the repository root. Inspect the [workflow](../.github/workflows/portable.yml). It tests the installed wheel across three operating systems and Python 3.11 to 3.13, checks the source distribution and desktop, and exchanges data with the separate native package. It checks exact source contents and dependency pins, rebuilds the wheel and compares bytes. Python dependency and license checks apply to the portable package. The native package remains subject to the full workspace gate.

Only publish the two files from the reviewed run. Verify the commit, run ID, checksums, license, CI results and package contents. Use the existing PyPI trusted publisher and check the resulting artifact metadata with `python tools/index_check.py pypi SHA256SUMS --portable`. Keep native and portable builds isolated. The next native release must use its own unused version.

## Native XSIAR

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

## Native release prerequisites

1. Check the exact commit across the [Python and Rust matrix](https://github.com/s-i-a-r-r/xsiar/actions/workflows/reference.yml), [wheels](https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml), [desktop](https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml) and [rebuild](https://github.com/s-i-a-r-r/xsiar/actions/workflows/rebuild.yml). Run the scheduled suites separately. Inspect warnings.
2. Complete the [dependency review](../supply-chain/README.md), real device matrix, [full symbolic checks](FORMAL.md), internal security review and evidence package. Independent external review is recommended and optional. Disclose the actual audit status. Check the combiner, key schedule, signatures, framing, commitment, padding, key bundles and transitions. Reconcile all changes in the changelog.
3. Resolve cross-host digest discrepancies. Set SOURCE_DATE_EPOCH from the exact commit. The Linux comparison uses two isolated directories and validates RECORD before normalizing local CycloneDX references. Repeatability on one machine does not show independent reproducibility.
4. Review permissions, branch protection, two-factor authentication and environment approval rules. Provision platform identities, sign and verify native executables and the release tag. Generate and check SBOMs, provenance and signatures for the actual final artifacts. Do not distribute unsigned test archives as stable installers.
5. Confirm the package, CLI, desktop and documentation agree on the intended version. Only after these checks pass, create the signed release tag at main. Configure trusted publishing for s-i-a-r-r/xsiar, release.yml and the corresponding environment at each registry.
6. The [publication workflow](../.github/workflows/release.yml) is manual. It rejects development versions, an unmatched tag, missing formal or audit documentation and unresolved Cargo Vet criteria. The gates are necessary but cannot attest to the contents of a human review. Require reviewers on the publishing environments. Check TestPyPI first.
7. On a real release, verify all five wheels, source archive, checksums, publisher attestations and clean installs from the target index. Publish native builds only after platform-specific validation. Retain old reader versions and immutable tags for migration.

Current gaps are listed in [validation](VALIDATION.md). No release approval is implied by this checklist.

## Reading the badges

The [License workflow](https://github.com/s-i-a-r-r/xsiar/actions/workflows/license.yml) checks the Apache-2.0 text, Python and Cargo declarations, workspace inheritance and the permitted Rust dependency licenses. This is a software policy check. It does not certify legal compliance or review third-party code.

The [Release packages workflow](https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml) checks both XCQE packages and runs the same inventory validation used by the publisher on five real platform wheels and one source archive. It checks the package license text and metadata, verifies SHA-256 sums and signs provenance on main. Desktop packaging checks the bundled XSIAR license when launching its smoke test. Passing these checks does not approve a release, create a tag or publish to PyPI. See the [open items](STATUS.md).

## Distribution checks

The wheel job checks target tags, exact runtime dependencies and optional extras, Python requirements, packaged Python and desktop files, the native extension, the CycloneDX inventory and every RECORD digest against the checkout. The source job checks the source metadata, Cargo lock, application entry points and PyPI description. A separate read-only job checks the entire stable set before the publishing job receives an identity token. The publisher downloads the products again. From inside dist it regenerates a sorted list of digests and compares the entire manifest byte for byte before checking each file. The same shell step runs in the ordinary package workflow without publication access.

A separate job with read-only permissions compares file counts, names, yanked status, digests and reported publisher identity with the expected upload. This checks the index response over HTTPS. It does not independently validate Sigstore signatures. If confirmation fails, inspect the registry before retrying. The upload may already have succeeded. Retry the read-only check with `python tools/index_check.py pypi SHA256SUMS` from the tagged checkout using the reviewed manifest. Use `testpypi` for the staging index. These checks establish internal consistency. Independent signing, reproducible builds, trusted builders and human review remain separate requirements.

For local checks, use `python tools/distribution.py wheelhouse wheel` with a single supported wheel or `python tools/distribution.py source-only source` with a single source archive. The release mode requires a stable version and the full matrix. Development builds fail this mode by design.

## Signed build provenance

On pushes to main, the desktop and Python workflows sign the digests of their build products with Sigstore through GitHub Actions. Each signing job runs on a fresh runner, with no checkout and no execution of downloaded code. It checks the expected inventory and verifies each signed digest against the repository and source commit. Obtain the artifact and its matching provenance from the **same successful run**. Extract the outer Actions zip before checking the contents.

For a Windows build, take the full commit ID from the expected main revision, then run the following in a shell with the GitHub CLI installed. The package workflow uses `packages.sigstore.json` and `wheels.yml`. For other desktop archives substitute the corresponding filename. Verify the archive before extracting or launching anything.

```sh
gh attestation verify XSIAR-Windows-x64.zip --repo s-i-a-r-r/xsiar \
  --bundle desktop.sigstore.json --source-digest "$EXPECTED_COMMIT" \
  --signer-workflow s-i-a-r-r/xsiar/.github/workflows/desktop.yml
```

Reject any mismatch, missing bundle or failed verification. The signed subjects include the four archives, their checksum files and the four executable digests. Verify the full archive because the launcher depends on additional files. The package workflow covers the native source archive, five native wheels and the separate XCQE wheel and source distribution. Each workflow also supplies a checksum inventory. The source of a build and its approval for release are separate facts. A GitHub signature does not grant Windows Authenticode trust, Apple Developer ID or notarization.
