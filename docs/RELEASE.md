# Publishing XSIAR 0.4.0rc2

[GitHub release](https://github.com/s-i-a-r-r/xsiar/releases/tag/v0.4.0rc2) · [Validation record](VALIDATION.md) · [Workflow](../.github/workflows/release.yml)

## Verify the download

Use the complete ZIP for desktop installation. For Python, use the wheel or source archive. The ZIP and launchers are separate GitHub assets. Download SHA256SUMS.txt from the same release and compare the relevant files. These hashes detect a changed download. They do not sign the application.

| Package | SHA-256 |
| --- | --- |
| xsiar-0.4.0rc2-py3-none-any.whl | `a8feb7b5f2234c82f896e4f487a1183357c3837147186cc531c3ced798f7128c` |
| xsiar-0.4.0rc2.tar.gz | `06eaacd305f81393850824920d68d50ffb1addd63ea505bc93a91566471ef840` |

## Release controls

GitHub Actions built and tested these packages from commit `f0f8e60e99c48831345620e77933b830183f4944`. The registry workflow retrieves those exact assets, verifies the pinned hashes and compares package contents with the original source. It tests an isolated wheel install before passing the two files to a separate publishing job. Only that job can request an OIDC token.

For a new PyPI project, configure a [pending Trusted Publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/). The project and repository are `xsiar`, the owner is `s-i-a-r-r`, the workflow is `release.yml` and the GitHub environment is `pypi`. TestPyPI is optional and uses its own account and `testpypi` environment. Restrict both environments to reviewed main commits and set approval rules where available. Keep tokens and recovery credentials outside the repository.

The first upload is restricted to the reviewed release and the designated main commit. Subsequent uploads require manual dispatch from main. Select only the intended registry. The confirmation job compares published hashes, installs the pinned public wheel into a fresh environment and runs the recovery demo.

## Future versions

Review and merge changes on a branch. Before issuing a new version, update the version references, run the Python and desktop checks and review the security record. Replace the candidate-specific release conditions and pins with the new reviewed version, source commit and archive hashes. Preserve old tags and uploaded files. A failed verification requires investigation before retrying. Never reuse an uploaded filename for different bytes.

For a local build, install the development extras and run `python -m build`, `python tools/check_release.py` and `python -m twine check --strict dist/*`. With Go 1.27.5 available, run `python tools/build_desktop.py`. Each launcher embeds the selected wheel. The Windows icons use github.com/akavel/rsrc version 0.10.2.
