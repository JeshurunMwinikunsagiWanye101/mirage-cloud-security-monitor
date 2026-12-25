# Design — Cloud Security Posture and Compliance Monitor (P07)

## Problem
Cloud misconfigurations (public storage, open admin ports, wildcard IAM, disabled logging) are a leading breach cause, yet they hide inside infrastructure code. This tool evaluates synthetic Terraform-JSON-style configurations offline with transparent policy-as-code rules, scores posture, tracks remediation, and reports with compliance-family mapping.

## Intended users
Cloud security analysts and platform engineers reviewing configurations before/right after deployment.

## Functional requirements
1. Import synthetic configuration documents (`{"resources": [...]}`) via API; size-bounded, schema-validated.
2. Rule engine covering: public S3/block-public-access, storage encryption, public databases, internet-open security groups (admin ports CRITICAL), IAM wildcards, missing MFA, disabled logging, KMS rotation, missing ownership tags.
3. Severity classification + weighted posture score (100 − deductions, floor 0).
4. Findings management with OPEN → REMEDIATED → VERIFIED lifecycle; remediation guidance + generic CIS-style family mapping per finding.
5. Assessment history, dashboard/statistics, Markdown posture reports.
6. RBAC + audit trail; three synthetic sample configs (insecure / compliant / mixed).

## Non-functional requirements
Fully offline/synthetic (no cloud provider calls, no credentials needed); local SQLite; PBKDF2 auth; parameterized SQL; HTML escaping.

## Dependencies
Python 3.11, FastAPI, Uvicorn, Pydantic, SQLite (stdlib); pytest/httpx for tests.

## Acceptance criteria
- `python scripts/run_demo.py` imports all 3 samples with expected scores (insecure ≪ compliant = 100).
- Each rule has a failing and passing test case; `python -m pytest -q` passes.
