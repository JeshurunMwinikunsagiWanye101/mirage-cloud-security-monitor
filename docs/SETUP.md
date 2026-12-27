# Setup — Cloud Security Monitor (P07)

```powershell
python -m pip install -r requirements.txt
$env:PYTHONPATH="src"
python -m uvicorn cloud_monitor.app:create_app --factory --host 127.0.0.1 --port 8000
```

Demo accounts: see `.env.example` (override outside a lab).

## Demonstration
```powershell
python scripts/run_demo.py
```
Imports `data/insecure.json`, `data/compliant.json`, `data/mixed.json`; writes `evidence/demo-transcript.txt` and `evidence/sample-posture-report.md`.

## Tests
```powershell
python -m pytest -q
```

## Import format
```json
{"name": "example", "config": {"resources": [{"type": "aws_s3_bucket", "name": "data", "attrs": {"block_public_acls": true, "server_side_encryption": "aws:kms", "tags": {"owner": "platform"}}}]}}
```

## First-run credentials (audit remediation, SEC-01/SEC-02)

There are no default passwords. Before starting the server, set CLOUD_ADMIN_PASSWORD, CLOUD_ANALYST_PASSWORD and CLOUD_VIEWER_PASSWORD in your shell environment (see .env.example for placeholders + optional CLOUD_SESSION_TTL_SECONDS / CLOUD_LOGIN_MAX_ATTEMPTS / CLOUD_LOGIN_LOCKOUT_SECONDS). The app fails fast with a clear message if they are missing. Sessions expire after the TTL (default 8h); repeated failed logins trigger a temporary lockout (429). Tests/demos inject isolated lab passwords explicitly via Settings(seed_passwords=...) against temporary databases only.

