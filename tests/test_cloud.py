"""Tests: rule engine per control + import API + remediation lifecycle + RBAC."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cloud_monitor.app import create_app
from cloud_monitor.config import Settings
from cloud_monitor.domain import DomainError, evaluate_config


def load(name: str) -> dict:
    return json.loads((ROOT / "data" / name).read_text(encoding="utf-8"))


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(Settings.from_env(root=ROOT, db_path=tmp_path / "t.db", seed_passwords={"admin": "MirageAdmin!2026", "analyst": "MirageAnalyst!2026", "viewer": "MirageViewer!2026"})))


def auth(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.fixture()
def analyst(client: TestClient) -> dict[str, str]:
    return auth(client, "analyst", "MirageAnalyst!2026")


# -------------------------------------------------------------------- domain

def test_insecure_config_fires_all_rule_families() -> None:
    result = evaluate_config(load("insecure.json"))
    rule_ids = {f["rule_id"] for f in result["findings"]}
    assert {"S3_PUBLIC", "DB_PUBLIC", "SG_OPEN_INGRESS", "IAM_WILDCARD",
            "IAM_NO_MFA", "LOGGING_DISABLED", "KMS_NO_ROTATION"} <= rule_ids
    sg = next(f for f in result["findings"] if f["rule_id"] == "SG_OPEN_INGRESS")
    assert sg["severity"] == "CRITICAL"  # port 22 open to the world
    assert result["posture_score"] < 50


def test_compliant_config_is_clean() -> None:
    result = evaluate_config(load("compliant.json"))
    assert result["findings"] == []
    assert result["posture_score"] == 100


def test_mixed_config_only_expected_findings() -> None:
    result = evaluate_config(load("mixed.json"))
    rule_ids = sorted(f["rule_id"] for f in result["findings"])
    assert rule_ids == ["MISSING_TAGS", "SG_OPEN_INGRESS"]


def test_invalid_configs_rejected() -> None:
    with pytest.raises(DomainError):
        evaluate_config({})
    with pytest.raises(DomainError):
        evaluate_config({"resources": "nope"})
    with pytest.raises(DomainError):
        evaluate_config({"resources": [{"no_type": 1}]})


# ----------------------------------------------------------------------- api

def test_import_and_remediation_lifecycle(client: TestClient, analyst: dict[str, str]) -> None:
    resp = client.post("/api/assessments/import", headers=analyst, json={
        "name": "insecure import", "source_name": "insecure.json", "config": load("insecure.json")})
    assert resp.status_code == 201
    assessment_id = resp.json()["assessment"]["id"]
    assert resp.json()["finding_count"] >= 7

    detail = client.get(f"/api/assessments/{assessment_id}", headers=analyst).json()
    fid = detail["findings"][0]["id"]
    assert client.post(f"/api/findings/{fid}/transition", headers=analyst,
                       json={"status": "VERIFIED"}).status_code == 422  # must remediate first
    assert client.post(f"/api/findings/{fid}/transition", headers=analyst,
                       json={"status": "REMEDIATED"}).status_code == 200
    assert client.post(f"/api/findings/{fid}/transition", headers=analyst,
                       json={"status": "VERIFIED"}).status_code == 200

    report = client.get(f"/api/assessments/{assessment_id}/report", headers=analyst)
    assert report.status_code == 200 and "does not prove" in report.text
    stats = client.get("/api/stats", headers=analyst)
    assert stats.json()["assessments"] == 1


def test_import_validation_and_rbac(client: TestClient, analyst: dict[str, str]) -> None:
    bad = client.post("/api/assessments/import", headers=analyst, json={
        "name": "bad", "config": {"resources": []}})
    assert bad.status_code == 422
    viewer = auth(client, "viewer", "MirageViewer!2026")
    assert client.post("/api/assessments/import", headers=viewer, json={
        "name": "x", "config": load("compliant.json")}).status_code == 403
    assert client.post("/api/auth/login", json={"username": "analyst", "password": "nope"}).status_code == 401


def test_dashboard(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200 and "Cloud Security Posture" in resp.text


# --- Audit remediation regression tests (SEC-01 credentials / SEC-02 sessions) ---

def _remediation_passwords() -> dict[str, str]:
    return {"admin": "MirageAdmin!2026", "analyst": "MirageAnalyst!2026", "viewer": "MirageViewer!2026"}


def test_missing_seed_passwords_fail_fast(tmp_path, monkeypatch) -> None:
    for role in ("ADMIN", "ANALYST", "VIEWER"):
        monkeypatch.delenv(f"CLOUD_{role}_PASSWORD", raising=False)
    settings = Settings.from_env(root=ROOT, db_path=tmp_path / "nocreds.db")
    with pytest.raises(RuntimeError, match="Missing required environment"):
        settings.require_seed_passwords()
    with pytest.raises(RuntimeError, match="Missing required environment"):
        create_app(settings)


def test_session_expiry_enforced(tmp_path) -> None:
    settings = Settings.from_env(root=ROOT, db_path=tmp_path / "expiry.db",
                                 seed_passwords=_remediation_passwords())
    app = create_app(settings)
    client = TestClient(app)
    login = client.post("/api/auth/login", json={"username": "analyst", "password": "MirageAnalyst!2026"})
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert client.get("/api/assessments", headers=headers).status_code == 200
    app.state.connection.execute(
        "UPDATE sessions SET expires_at = '2000-01-01T00:00:00Z'")
    app.state.connection.commit()
    assert client.get("/api/assessments", headers=headers).status_code == 401


def test_login_throttling_locks_out(tmp_path) -> None:
    import time as _time

    settings = Settings.from_env(root=ROOT, db_path=tmp_path / "throttle.db",
                                 seed_passwords=_remediation_passwords(),
                                 login_max_attempts=3, login_lockout_seconds=1)
    client = TestClient(create_app(settings))
    for _ in range(3):
        resp = client.post("/api/auth/login", json={"username": "analyst", "password": "wrong-password"})
        assert resp.status_code == 401
    locked = client.post("/api/auth/login", json={"username": "analyst", "password": "MirageAnalyst!2026"})
    assert locked.status_code == 429
    _time.sleep(1.2)
    ok = client.post("/api/auth/login", json={"username": "analyst", "password": "MirageAnalyst!2026"})
    assert ok.status_code == 200
