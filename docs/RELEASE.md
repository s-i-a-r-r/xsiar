# Release XSIAR 0.4.0rc2

The [project repository](https://github.com/s-i-a-r-r/xsiar) contains the public source. The Python distribution and import name are both `xsiar`. Registry publication is a separate step.

The ZIP is a release asset. Extract it before importing source. Commit the contents of the xsiar folder, including .github. Leave dist and release out of the source tree on GitHub. Those directories contain the prebuilt distributions and desktop files. Never upload a source ZIP to PyPI.

For a fresh desktop build, first run `python -m build` in a clean tree. Put Go 1.27.5 on PATH and run `python tools/build_desktop.py`. The Windows build uses the Go module github.com/akavel/rsrc at version 0.10.2 to embed the icon. Each launcher embeds the resulting wheel and launcher/runtime.lock. Rebuild and rerun the native checks after any change. Verify code signing and notarization before a public production rollout.

## Restore the prepared Git repository

The full handoff ZIP includes `release/xsiar.bundle`. From inside the extracted `xsiar` directory, the following commands restore a separate checkout including the local candidate tag. This is optional if you prefer importing a new history. The bundle includes earlier commits. Review those commits before making history public.

```bash
git clone -b main release/xsiar.bundle ../xsiar-checkout
cd ../xsiar-checkout
git fsck --full
git diff --exit-code v0.4.0rc2 HEAD
git remote remove origin
```

The local bundle is for offline review. Its history differs from the public repository. For contributions and releases, use a clean clone of the public repository. Never force-push the bundle over main.

## Prepare a release

Create a branch in a fresh clone, review the diff and open a pull request. Enable private vulnerability reporting, protected release tags and review rules. Check all three operating systems, five Python versions and six native launchers. Resolve failing runs before tagging.

## Local verification

From a clean checkout, activate a new Python virtual environment.

```bash
python -m pip install ".[dev,lab,ssh,gui,capture]"
python -m unittest discover -s tests -v
python tools/quantum_check.py
python -m build
python -m twine check --strict dist/*
python tools/check_release.py
```

Confirm both distribution hashes. Install the wheel in a second clean environment, run `xsiar demo`, check archived samples and follow the steps in [VALIDATION.md](VALIDATION.md). Check the README, PYPI.md and any published guide against the candidate.

## GitHub candidate

On main, Checks calls the desktop workflow and waits for all six native targets. The 0.4.0rc2 GitHub prerelease is authorized by the exact main commit title `Publish XSIAR 0.4.0rc2 on GitHub`. The job runs after the full matrix, dependency audit and distribution checks pass. It can only create a new prerelease for this version. It never replaces a tag or publishes to a package registry. A failed check leaves this release unpublished.

## Trusted publishing

Configure the following two distinct publisher records using [TestPyPI](https://test.pypi.org/manage/account/publishing/) and [PyPI](https://pypi.org/manage/account/publishing/). If the name already exists in your account, use its project settings. If owned by another publisher, stop and choose a different distribution name.

| Registry | Project | Owner | Repository | Workflow | GitHub environment |
| --- | --- | --- | --- | --- | --- |
| TestPyPI | xsiar | s-i-a-r-r | xsiar | release.yml | testpypi |
| PyPI | xsiar | s-i-a-r-r | xsiar | release.yml | pypi |

Create and restrict both GitHub environments to reviewed version tags. Configure required reviewers for the production environment where supported. An environment name alone does not create a manual approval rule. No API token belongs in the repository.

## Build once and promote

After testing, choose a **fresh version** and create the matching tag. Commands below use the current version. Do not reuse an uploaded filename.

```bash
git tag -a v0.4.0rc2 -m "XSIAR desktop release candidate"
git push origin v0.4.0rc2
```

Tagging alone publishes nothing. Choose one path per version in **Actions → Publish a reviewed tag**.

- **testpypi** runs a rehearsal only. Reserve a separate version for rehearsals. A later rebuild may have different hashes, so avoid using a rehearsal version for production.
- **staged-release** publishes to TestPyPI and checks that both remote hashes match the wheel and source package from the same build. It then requests the production environment. Without environment approval controls this can automatically publish to PyPI. Select this path only for an authorized public release.

Both paths run the test matrix, SSH integration, advisory checks and six desktop startup checks before the first registry upload. The desktop job builds from the exact wheel prepared for upload, checks its bytes inside each executable and verifies the launcher hashes on the target runners. Hosted checks exercise Qt offscreen. A passing result cannot verify physical biometric prompts or OS signing.

For the second path, the GitHub CLI command is `gh workflow run release.yml --ref v0.4.0rc2 -f target=staged-release`. Review the exact tag, checks and artifacts. During the approval pause, test the uploaded build in a new environment.

```bash
python -m pip install "cryptography>=51.0.1" "bcrypt>=4.1"
python -m pip install --no-deps --index-url https://test.pypi.org/simple/ xsiar==0.4.0rc2
python -m pip check
xsiar demo
```

If an upload fails or hashes disagree, do not bypass validation. Check the registry and use a fresh tag and version for changed artifacts. Approve production only after the checks pass. Verify the live package from PyPI. The final job creates a GitHub prerelease draft with the verified packages, six launchers and SHA256SUMS.txt. Review the draft and publish it separately. An error drafting a GitHub release cannot undo a completed PyPI upload. Never upload locally rebuilt binaries under that tag.

[Packaging guide](https://packaging.python.org/en/latest/tutorials/packaging-projects/) · [PyPI trusted publishing](https://docs.pypi.org/trusted-publishers/using-a-publisher/)
