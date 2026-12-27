# QA & Security Review — Mirage Cloud Security Monitor (P07)

**Reviewer:** Portfolio Director (main session) performing the QA checklist directly.
**Delegation limitation:** Independent subagents were unavailable (platform usage limit). Separate post-build verification with claims re-executed; disclosed here and in the master report.
**Date:** 2026-12-25

## Verification executed

| Check | Result |
|---|---|
| `python -m pytest -q` | **7 passed** (each rule family fires on insecure sample; compliant sample scores 100 with zero findings; mixed sample yields exactly the 2 expected findings; invalid configs rejected; import/remediation/report API; RBAC) |
| `ruff check src tests scripts` | Clean after fixes (B008 FastAPI idiom exemption; SIM102 nested-if combined). Reviewer caught and corrected a misplaced file-level noqa inside the module docstring during review |
| `bandit -r src -q` | Exit 0 (B105 `bearer` false positive suppressed with justification) |
| `python scripts/run_demo.py` | Exit 0; insecure/compliant/mixed scores reproduced (compliant = 100/100), remediation lifecycle verified, stats/report/dashboard verified. Evidence: `evidence/demo-transcript.txt`, `evidence/sample-posture-report.md` |

## Findings

- **F-01 MEDIUM (fixed):** 16 ruff errors; fixed via safe fixes + combined nested condition; final lint clean, tests unchanged-green.
- **F-02 LOW (accepted):** Bandit B105 on OAuth `bearer` token_type — false positive, suppressed inline.
- **F-03 Scope/honesty (pass):** Verified the app contains no cloud-provider SDK calls and no network egress; compliance mappings are labelled generic and every report carries the no-certification disclaimer required by the brief.

## Gates

G1 PASS · G2 PASS · G3 PASS (7 tests) · G4 PASS · G5 PASS · G6 CONDITIONAL (Director QA; subagent unavailable — disclosed) · G7 PASS pending final master verification.

## Decision

**CONDITIONAL PASS** — no CRITICAL/HIGH findings remain.

## Addendum — Post-audit remediation (2026-12-27)

- SEC-01: removed coded default passwords; Settings.from_env now reads CLOUD_*_PASSWORD env vars (or explicit test/demo injection) and require_seed_passwords() fails fast before DB connect. Regression: test_missing_seed_passwords_fail_fast.
- SEC-02: sessions carry expires_at (migration for existing DBs; TTL env-configurable); login throttling with lockout (429). Regressions: test_session_expiry_enforced, test_login_throttling_locks_out.
- Verification: pytest 10 passed (7 original + 3 new); ruff clean (src tests scripts); bandit -r src clean; demo runs green. Evidence refreshed under evidence/.

