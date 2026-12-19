# Contributing

Use Python 3.11 to 3.13 in an isolated environment. Install requirements.lock, then install the project with --no-deps --no-build-isolation. Run pytest, ruff check, ruff format --check, mypy --strict src, bandit -r src, pip-audit and the browser test in tools. Review dependency changes separately and record a reason. Use public synthetic fixtures only. Keep the reference implementation available for cross-language comparisons. A wire-format change requires an updated specification, vectors and independent review before deployment.
