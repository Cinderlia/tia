"""Database backup and restore for a target, driven by ``targets.yaml``.

The sweep mutates the application (it writes forms, logs in and out), so every
run starts with a dump that can be restored later - by a human, or by TIA
before its own write pass. Config lives on the target:

    db:
      host: 127.0.0.1
      port: 3306
      user: Phoenix
      password: Phoenix
      name: Phoenix

``container`` is optional: when set, ``docker exec`` runs the client inside
that container (the container's mysql client talks to ``host`` as usual).
"""

from __future__ import annotations

import hashlib
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class DbConfig:
    host: str
    port: int
    user: str
    password: str
    name: str
    container: str = ""


def from_target(target: Any) -> DbConfig | None:
    """The database of *target*, or None when the target declares none."""

    raw = getattr(target, "db", None)
    if not isinstance(raw, dict) or not raw.get("name"):
        return None
    return DbConfig(
        host=str(raw.get("host") or "127.0.0.1"),
        port=int(raw.get("port") or 3306),
        user=str(raw.get("user") or ""),
        password=str(raw.get("password") or ""),
        name=str(raw["name"]),
        container=str(raw.get("container") or ""),
    )


def _client(db: DbConfig, argv: list[str]) -> list[str]:
    if db.container:
        return ["docker", "exec", "-i", "-e", f"MYSQL_PWD={db.password}", db.container, *argv]
    return argv


def _env(db: DbConfig) -> dict[str, str]:
    return {"MYSQL_PWD": db.password}


def backup(db: DbConfig, dest: Path) -> dict[str, Any]:
    """Dump *db* into *dest*; returns what was written."""

    dest.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = dest / f"{db.name}-{stamp}.sql"
    argv = _client(
        db,
        [
            "mysqldump",
            "-h",
            db.host,
            "-P",
            str(db.port),
            "-u",
            db.user,
            "--single-transaction",
            "--skip-lock-tables",
            "--databases",
            db.name,
        ],
    )
    with path.open("wb") as out:
        completed = subprocess.run(argv, stdout=out, stderr=subprocess.PIPE, env=_env(db))
    if completed.returncode != 0:
        path.unlink(missing_ok=True)
        raise RuntimeError(
            f"mysqldump failed ({completed.returncode}): {completed.stderr.decode()[-400:]}"
        )
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"path": str(path), "sha256": digest, "bytes": path.stat().st_size, "database": db.name}


def restore(db: DbConfig, path: Path) -> None:
    """Load *path* back into *db*."""

    argv = _client(db, ["mysql", "-h", db.host, "-P", str(db.port), "-u", db.user, db.name])
    with path.open("rb") as source:
        completed = subprocess.run(argv, stdin=source, stderr=subprocess.PIPE, env=_env(db))
    if completed.returncode != 0:
        raise RuntimeError(
            f"mysql restore failed ({completed.returncode}): {completed.stderr.decode()[-400:]}"
        )
