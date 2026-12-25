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
