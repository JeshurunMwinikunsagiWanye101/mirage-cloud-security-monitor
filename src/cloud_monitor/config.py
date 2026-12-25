"""Environment-based configuration (safe local defaults, no real secrets)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    root: Path
    db_path: Path
    seed_password_admin: str
    seed_password_analyst: str
    seed_password_viewer: str
    max_config_bytes: int

    @classmethod
    def from_env(cls, *, root: Path | None = None, db_path: Path | None = None) -> Settings:
        base = Path(root or PROJECT_ROOT).resolve()
        return cls(
            root=base,
            db_path=Path(db_path or os.environ.get("CLOUD_DB_PATH", base / "data" / "cloud.db")).resolve(),
            seed_password_admin=os.environ.get("CLOUD_ADMIN_PASSWORD", "MirageAdmin!2026"),
            seed_password_analyst=os.environ.get("CLOUD_ANALYST_PASSWORD", "MirageAnalyst!2026"),
            seed_password_viewer=os.environ.get("CLOUD_VIEWER_PASSWORD", "MirageViewer!2026"),
            max_config_bytes=int(os.environ.get("CLOUD_MAX_CONFIG_BYTES", str(2 * 1024 * 1024))),
        )
