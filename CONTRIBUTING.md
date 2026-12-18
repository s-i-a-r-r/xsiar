# Contributing

Work with synthetic data only. Report sensitive findings via the [security policy](SECURITY.md). Contributions are under Apache-2.0.

## A first contribution

Try the [desktop guide](START-HERE.md) with disposable files. If a step surprised you, [describe the step](https://github.com/s-i-a-r-r/xsiar/issues/new?template=usability.yml) and what you expected. A clearer error message, a keyboard accessibility fix or a small regression test makes a useful first pull request. Check [existing issues](https://github.com/s-i-a-r-r/xsiar/issues) first.

## Developer setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,lab,ssh,gui,capture]"
python tools/check_release.py --docs-only
ruff check .
ruff format --check .
python -m coverage run -m unittest discover -s tests -v
QT_QPA_PLATFORM=offscreen python -m coverage run -a tools/desktop_check.py
QT_QPA_PLATFORM=offscreen python -m coverage run -a tools/desktop_flows.py
python tools/armour_check.py
python examples/gradual.py
python -m coverage report -m
python examples/roundtrip.py
python tools/quantum_check.py
python tools/ssh_format_check.py
python tools/openssh_check.py
```

For the browser test, install the optional tools and a test browser. No personal passkey or biometric data is needed.

```bash
python -m pip install -e ".[browser-test]"
python -m playwright install --only-shell chromium
python tools/browser_check.py
```

If a compatible Chromium executable is already installed, set `CHROMIUM_PATH` to its absolute path instead of downloading a browser. Tests open an isolated browser profile with a virtual credential.

## Making a change

Use a small branch and describe your threat model. Add a failing test before fixing a bug. Exercise rejection paths and confirm no plaintext appears after failure. Changes to a wire format need a new version marker, documented compatibility and explicit old-reader behavior. Avoid unsupported claims about security strength.

Run tests from an installed wheel as well as an editable checkout. Never commit key material, secrets, browser tokens, sample customer files, build directories or screenshots containing private information.

## Maintain compatibility

Keep `project.version` in `pyproject.toml` distinct from `tool.xsiar.published-version` during development. Only development builds may differ. Set both to the reviewed version when preparing a release. Update README.md, PYPI.md, docs/RELEASE.md, docs/VALIDATION.md and CHANGELOG.md together. Leave historical fixture names and their contents unchanged. Generate future public vectors from the last released writer before changing a format. Verify the old and new readers using the same message.

Rebuild from a clean source tree and run `python tools/check_release.py`. The script checks release metadata, wheel and source contents and prints their SHA-256 hashes. Update the command examples when user-facing commands change.
