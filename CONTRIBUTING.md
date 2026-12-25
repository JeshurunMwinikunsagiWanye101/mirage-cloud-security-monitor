# Contributing

1. Branch from `main`; add tests (especially a rule test) for new checks.
2. Run `python -m pytest -q` and `ruff check src tests scripts`.
3. Run `python scripts/run_demo.py`; commit only genuine generated evidence.
4. Synthetic configuration data only — no real cloud accounts, credentials, or ARNs from production.
