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
    return TestClient(create_app(Settings.from_env(root=ROOT, db_path=tmp_path / "t.db")))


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
