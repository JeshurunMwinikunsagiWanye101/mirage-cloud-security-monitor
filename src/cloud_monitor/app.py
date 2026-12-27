"""FastAPI application: cloud posture assessments over synthetic configs.

Only offline configuration documents supplied by the caller are evaluated.
This tool never contacts a cloud provider and makes no compliance claim.
"""

# ruff: noqa: B008  # FastAPI Depends() in parameter defaults is the framework idiom

from __future__ import annotations

import html
import json
import time
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from .config import Settings
from .db import audit, connect, expiry_timestamp, utc_now
from .domain import DomainError, evaluate_config, validate_finding_transition
from .security import new_session_token, seed_users, token_digest, verify_password

WRITE_ROLES = {"admin", "analyst"}


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class ImportIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    source_name: str = Field(default="", max_length=200)
    config: dict[str, Any] = Field(default_factory=dict)


class TransitionIn(BaseModel):
    status: str = Field(min_length=1, max_length=32)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    seed_passwords = settings.require_seed_passwords()  # fail fast before opening the DB
    conn = connect(settings.db_path)
    seed_users(conn, seed_passwords)
    app = FastAPI(title="Mirage Cloud Security Posture Monitor")
    app.state.connection = conn

    def current_user(request: Request) -> dict[str, Any]:
        header = request.headers.get("Authorization", "")
        if not header.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Missing bearer token")
        row = conn.execute(
            "SELECT u.username, u.role FROM sessions s JOIN users u ON u.username = s.username "
            "WHERE s.token_digest = ? AND s.expires_at > ?", (token_digest(header[7:].strip()), utc_now())).fetchone()
        if row is None:
            raise HTTPException(status_code=401, detail="Invalid or expired session")
        return dict(row)

    def require_write(user: dict[str, Any]) -> None:
        if user["role"] not in WRITE_ROLES:
            raise HTTPException(status_code=403, detail="Role may not modify assessments")

    def get_assessment(assessment_id: int) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Assessment not found")
        return dict(row)

    _login_failures: dict[str, tuple[int, float]] = {}

    def _login_locked(username: str) -> bool:
        _count, locked_until = _login_failures.get(username, (0, 0.0))
        return locked_until > time.monotonic()

    def _record_failed_login(username: str) -> None:
        count, _locked_until = _login_failures.get(username, (0, 0.0))
        count += 1
        locked_until = time.monotonic() + settings.login_lockout_seconds if count >= settings.login_max_attempts else 0.0
        _login_failures[username] = (count, locked_until)

    @app.post("/api/auth/login")
    def login(payload: LoginIn) -> dict[str, Any]:
        if _login_locked(payload.username):
            raise HTTPException(status_code=429, detail="Too many failed login attempts; try again later")
        row = conn.execute("SELECT username, role, password_hash FROM users WHERE username = ?",
                           (payload.username,)).fetchone()
        if row is None or not verify_password(payload.password, row["password_hash"]):
            _record_failed_login(payload.username)
            raise HTTPException(status_code=401, detail="Invalid username or password")
        _login_failures.pop(payload.username, None)
        token = new_session_token()
        conn.execute("INSERT INTO sessions(token_digest, username, created_at, expires_at) VALUES (?, ?, ?, ?)",
                     (token_digest(token), row["username"], utc_now(), expiry_timestamp(settings.session_ttl_seconds)))
        conn.commit()
        audit(conn, row["username"], "LOGIN", "user", row["username"])
        return {"access_token": token, "token_type": "bearer",  # nosec B105
                "user": {"username": row["username"], "role": row["role"]}}

    @app.post("/api/assessments/import", status_code=201)
    def import_assessment(payload: ImportIn,
                          user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        try:
            serialized = json.dumps(payload.config)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail="config is not JSON-serialisable") from exc
        if len(serialized.encode()) > settings.max_config_bytes:
            raise HTTPException(status_code=413, detail="Configuration exceeds size limit")
        try:
            result = evaluate_config(payload.config)
        except DomainError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        cur = conn.execute(
            "INSERT INTO assessments(name, source_name, posture_score, resource_count, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (payload.name, payload.source_name, result["posture_score"],
             result["resource_count"], utc_now()))
        conn.commit()
        assessment_id = int(cur.lastrowid)
        for finding in result["findings"]:
            conn.execute(
                "INSERT INTO findings(assessment_id, rule_id, title, severity, resource,"
                " recommendation, compliance, status, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)",
                (assessment_id, finding["rule_id"], finding["title"], finding["severity"],
                 finding["resource"], finding["recommendation"], finding["compliance"], utc_now()))
        conn.commit()
        audit(conn, user["username"], "ASSESSMENT_IMPORTED", f"assessment:{assessment_id}",
              f"score={result['posture_score']} findings={result['finding_count']}")
        return {"assessment": get_assessment(assessment_id),
                "by_severity": result["by_severity"], "finding_count": result["finding_count"]}

    @app.get("/api/assessments")
    def list_assessments(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        rows = conn.execute("SELECT * FROM assessments ORDER BY id DESC").fetchall()
        return {"assessments": [dict(r) for r in rows], "count": len(rows)}

    @app.get("/api/assessments/{assessment_id}")
    def assessment_detail(assessment_id: int,
                          user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        assessment = get_assessment(assessment_id)
        findings = [dict(r) for r in conn.execute(
            "SELECT * FROM findings WHERE assessment_id = ? ORDER BY id", (assessment_id,)).fetchall()]
        return {"assessment": assessment, "findings": findings}

    @app.post("/api/findings/{finding_id}/transition")
    def transition_finding(finding_id: int, payload: TransitionIn,
                           user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Finding not found")
        try:
            validate_finding_transition(row["status"], payload.status)
        except DomainError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        conn.execute("UPDATE findings SET status = ? WHERE id = ?", (payload.status, finding_id))
        conn.commit()
        audit(conn, user["username"], "FINDING_TRANSITION", f"finding:{finding_id}",
              f"{row['status']}->{payload.status}")
        updated = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return dict(updated) if updated else {}

    @app.get("/api/stats")
    def stats(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        by_severity = {r["severity"]: r["n"] for r in conn.execute(
            "SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity").fetchall()}
        scores = [r["posture_score"] for r in conn.execute(
            "SELECT posture_score FROM assessments").fetchall()]
        return {
            "assessments": conn.execute("SELECT COUNT(*) FROM assessments").fetchone()[0],
            "findings": conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
            "average_posture_score": round(sum(scores) / len(scores), 1) if scores else None,
            "by_severity": by_severity,
            "note": "Synthetic offline evaluation only; not a provider compliance certification.",
        }

    @app.get("/api/assessments/{assessment_id}/report", response_class=PlainTextResponse)
    def assessment_report(assessment_id: int,
                          user: dict[str, Any] = Depends(current_user)) -> str:
        detail = assessment_detail(assessment_id, user)
        a = detail["assessment"]
        lines = [
            f"# Cloud Security Posture Report — {a['name']}",
            "",
            f"- Source: {a['source_name'] or '(inline JSON)'} | Resources evaluated: {a['resource_count']}",
            f"- Posture score: {a['posture_score']}/100 | Created: {a['created_at']}",
            "", "## Findings (offline synthetic evaluation)",
        ]
        for f in detail["findings"]:
            lines.append(f"- [{f['severity']}] {f['rule_id']}: {f['title']} "
                         f"({f['resource']}, status={f['status']})")
            lines.append(f"  Remediation: {f['recommendation']} | Mapping: {f['compliance']}")
        if not detail["findings"]:
            lines.append("- (none — all evaluated rules passed)")
        lines.append("")
        lines.append("Disclaimer: synthetic offline rules only; this report does not prove "
                     "compliance with any cloud provider's requirements.")
        return "\n".join(lines) + "\n"

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        rows = conn.execute("SELECT id, name, posture_score, resource_count FROM assessments ORDER BY id DESC").fetchall()
        body = "".join(
            "<tr>" + "".join(f"<td>{html.escape(str(r[k]))}</td>"
                             for k in ("id", "name", "resource_count", "posture_score")) + "</tr>"
            for r in rows) or "<tr><td colspan='4'>No assessments yet — import a synthetic config via the API.</td></tr>"
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>Mirage Cloud Security Monitor</title></head><body>"
            "<h1>Mirage — Cloud Security Posture &amp; Compliance Monitor</h1>"
            f"<p>Assessments: <strong>{len(rows)}</strong> (synthetic offline configs only).</p>"
            "<table border='1' cellspacing='0' cellpadding='4'>"
            "<tr><th>ID</th><th>Name</th><th>Resources</th><th>Posture score</th></tr>"
            + body + "</table></body></html>"
        )

    return app
