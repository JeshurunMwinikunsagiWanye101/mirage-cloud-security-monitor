# Mirage Cloud Security Posture and Compliance Monitor

[![CI](https://github.com/JeshurunMwinikunsagiWanye101/mirage-cloud-security-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/JeshurunMwinikunsagiWanye101/mirage-cloud-security-monitor/actions/workflows/ci.yml)

**Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security**

Status: **Complete — tested locally (see Testing)**

## Overview
An offline, policy-as-code cloud posture monitor: import synthetic Terraform-JSON-style configurations, evaluate them against transparent security rules (public exposure, encryption, IAM, logging…), get a weighted posture score and remediation-ready findings, track fixes to verified, and export reports.

## Problem
Cloud misconfiguration hides in code that nobody re-reads. Deterministic, reviewable rules over infrastructure documents catch the classic failures before they become breaches.

## Features
- Rule engine with 10 rule families (S3 public access, storage encryption, public DBs, internet-open SGs with CRITICAL admin ports, IAM wildcards, missing MFA, disabled logging, KMS rotation, missing tags).
- Weighted posture scoring (100-point) with severity breakdown.
- Findings lifecycle OPEN → REMEDIATED → VERIFIED with remediation guidance and generic CIS-style mapping.
- Assessment history, dashboard/statistics, Markdown posture reports; RBAC + audit trail.
- Three synthetic samples: insecure (all rules fire), compliant (score 100), mixed.

## Technology stack
Python 3.11 · FastAPI · Uvicorn · Pydantic · SQLite · pytest/httpx

## Architecture
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/DESIGN.md](docs/DESIGN.md).

## Installation & configuration
```powershell
python -m pip install -r requirements.txt
$env:PYTHONPATH="src"
python -m uvicorn cloud_monitor.app:create_app --factory --host 127.0.0.1 --port 8000
```
See [docs/SETUP.md](docs/SETUP.md), [.env.example](.env.example).

## Usage — reproducible demonstration
```powershell
python scripts/run_demo.py
```
Evidence: [evidence/demo-transcript.txt](evidence/demo-transcript.txt) · [evidence/sample-posture-report.md](evidence/sample-posture-report.md)

### Screenshot — posture dashboard (synthetic imports)

![Cloud Security Monitor dashboard — posture scores 0 (insecure), 89 (mixed) and 100 (compliant) for the three synthetic imports](docs/screenshots/dashboard.png)

*Genuine capture from the running application after importing the bundled synthetic configurations.*

## Testing
`python -m pytest -q` — results in `evidence/test-results.txt` (regenerated at final verification).

## Security considerations
Fully offline/synthetic; no provider contact and no compliance certification claim. See [docs/SECURITY.md](docs/SECURITY.md).

## Skills demonstrated
Cloud configuration security · policy-as-code rule engineering · IAM review · encryption/logging checks · posture scoring · remediation tracking · secure API development

## Limitations & future improvements
See [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## License & contributions
MIT — see [LICENSE](LICENSE) and [CONTRIBUTING.md](CONTRIBUTING.md).
