# Contributing

Thanks for your interest. This is a personal learning project, but issues and pull requests are welcome.

## Development setup

```bash
python3.12 -m venv .venv           # Python 3.12
source .venv/bin/activate
pip install -r requirements-dev.txt
```

## Before opening a pull request

Run the same checks CI runs, and make sure they pass:

```bash
ruff check .                       # linting
python -m pytest -q                # test suite (SQLite)
pip-audit -r requirements.txt      # dependency vulnerability scan
```

- Add or update tests for any behaviour you change. Security-relevant code (authentication, access
  control, rate limiting, lockout) should keep its attacker-behaviour tests.
- Keep changes focused and reviewable; one logical change per pull request.
- Do not commit secrets. A gitleaks secret scan runs in CI; `.gitleaks.toml` only allowlists the
  auth test suite's deliberate attacker-simulation JWT fixtures.

## Commit style

Short, imperative subject lines (e.g. "Add lockout reset on successful login"). Explain the *why* in
the body when it is not obvious.
