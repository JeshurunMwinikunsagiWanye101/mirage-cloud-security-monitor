"""Reproducible demonstration (TestClient, isolated DB, synthetic configs).

Imports the three bundled synthetic configs, prints posture scores and
finding severities, walks one finding through remediation, and exports a
report. Writes evidence/demo-transcript.txt + evidence/sample-posture-report.md.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient

from cloud_monitor.app import create_app
from cloud_monitor.config import Settings


def main() -> int:
    evidence = ROOT / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    lines: list[str] = ["Mirage Cloud Security Monitor — demonstration (synthetic offline configs)", ""]

    def log(text: str) -> None:
        lines.append(text)
        print(text)

    with tempfile.TemporaryDirectory() as tmp:
        settings = Settings.from_env(root=ROOT, db_path=Path(tmp) / "demo.db", seed_passwords={"admin": "MirageAdmin!2026", "analyst": "MirageAnalyst!2026", "viewer": "MirageViewer!2026"})
        fastapi_app = create_app(settings)
        client = TestClient(fastapi_app)
        login = client.post("/api/auth/login", json={"username": "analyst",
                                                     "password": "MirageAnalyst!2026"})
        assert login.status_code == 200, login.text
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        log("LOGIN analyst -> HTTP 200")

        first_assessment = None
        for fname in ("insecure.json", "compliant.json", "mixed.json"):
            config = json.loads((ROOT / "data" / fname).read_text(encoding="utf-8"))
            resp = client.post("/api/assessments/import", headers=headers, json={
                "name": f"Synthetic import — {fname}", "source_name": fname, "config": config})
            assert resp.status_code == 201, resp.text
            body = resp.json()
            assessment = body["assessment"]
            if first_assessment is None:
                first_assessment = assessment["id"]
            log(f"IMPORT {fname}: score={assessment['posture_score']}/100 "
                f"findings={body['finding_count']} by_severity={json.dumps(body['by_severity'])}")

        detail = client.get(f"/api/assessments/{first_assessment}", headers=headers).json()
        finding_id = detail["findings"][0]["id"]
        for status in ("REMEDIATED", "VERIFIED"):
            r = client.post(f"/api/findings/{finding_id}/transition",
                            json={"status": status}, headers=headers)
            assert r.status_code == 200, r.text
        log(f"REMEDIATION finding #{finding_id} -> REMEDIATED -> VERIFIED")

        stats = client.get("/api/stats", headers=headers)
        log(f"STATS {json.dumps(stats.json())}")

        report = client.get(f"/api/assessments/{first_assessment}/report", headers=headers)
        assert report.status_code == 200
        (evidence / "sample-posture-report.md").write_text(report.text, encoding="utf-8")
        log(f"REPORT written: evidence/sample-posture-report.md ({len(report.text)} chars)")

        dash = client.get("/")
        log(f"DASHBOARD GET / -> HTTP {dash.status_code} contains_table={'<table' in dash.text}")

        client.close()
        fastapi_app.state.connection.close()

    (evidence / "demo-transcript.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nTranscript saved: {evidence / 'demo-transcript.txt'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
