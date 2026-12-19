# Contributing

Use Python 3.11 to 3.13 in an isolated environment. Install the toolchain in rust-toolchain.toml with rustup. Install requirements.lock and build with `python -m pip install . --no-deps --no-build-isolation`. Run tests against the installed wheel. Keep the source directory off PYTHONPATH so the interpreter finds the compiled extension.

Run `python -m pytest`, `python tools/differential.py`, `ruff check src tests tools`, `ruff format --check src tests tools`, `mypy --strict src`, `bandit -r src`, `pip-audit -r requirements.lock --no-deps --disable-pip`, `cargo test --workspace --locked` and `cargo clippy --locked --workspace --all-targets -- -D warnings`. Install Playwright Chromium for the virtual authenticator check in tools/browser_check.py. Use `python tools/seed.py` to generate disposable corpora before running the Rust parser fuzz targets.

Review dependency changes separately and record a reason. Use public synthetic fixtures only. Keep the Python reference available for cross-language comparisons. A wire change requires an updated specification, vectors and independent review before deployment.
