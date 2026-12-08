"""Adapter for the ``sqlquery`` PHP extension (observation probe).

The extension is loaded into the target PHP runtime. Every request that carries
the ``X-TIA-Probe: <probe_id>`` header reads ``<base>/<probe_id>/spec.json`` and,
when that request actually executes one of the configured file/line targets,
writes ``<base>/<probe_id>/result-<pid>-<request_time>.json``.

This adapter owns the file contract of that channel:

* ``<base>/<probe_id>/spec.json`` — targets of one arm, written by TIA
* ``<base>/<probe_id>/result-*.json`` — one result per matching request
* ``<base>/<probe_id>`` — removed by disarm/cleanup

The base directory defaults to ``/tmp/tia-probes`` and can be overridden with
``TIA_PROBE_BASE``. Nothing here starts or reconfigures the extension itself.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import secrets
import shutil
from pathlib import Path
from typing import Any

PROBE_BASE = "tia-probes"
DEFAULT_BASE = Path("/tmp") / PROBE_BASE
SPEC_NAME = "spec.json"
RESULT_PREFIX = "result-"
MAX_TARGETS = 16
MAX_RESULTS = 64
PROBE_ID_LEN = 12
PROBE_ID_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"

logger = logging.getLogger(__name__)


class ProbeConfigError(ValueError):
    """Raised when a probe id or a spec cannot be used."""


def default_base_dir() -> Path:
    override = os.environ.get("TIA_PROBE_BASE")
    if override:
        return Path(override)
    return Path("/tmp") / PROBE_BASE


def roll_probe_id() -> str:
    return "".join(secrets.choice(PROBE_ID_ALPHABET) for _ in range(PROBE_ID_LEN))


def valid_probe_id(probe_id: str) -> bool:
    if len(probe_id) != PROBE_ID_LEN:
        return False
    return all(char in PROBE_ID_ALPHABET for char in probe_id)


class SqlProbeAdapter:
    """File-level client of the ``sqlquery`` extension."""

    def __init__(self, base_dir: str | Path | None = None) -> None:
        self.base = Path(base_dir) if base_dir is not None else default_base_dir()

    def probe_dir(self, probe_id: str) -> Path:
        if not valid_probe_id(probe_id):
            raise ProbeConfigError(
                f"invalid probe id: {probe_id!r}",
            )
        return self.base / probe_id

    def spec_path(self, probe_id: str) -> Path:
        return self.probe_dir(probe_id) / SPEC_NAME

    def arm(
        self,
        probe_id: str,
        case_id: str,
        targets: list[Any],
        created_at: str = "",
    ) -> Path:
        """Create the probe directory and write its spec.

        The directory must not exist: an id is rolled once and never reused, so
        a collision means the caller must roll again.
        """

        if not targets:
            raise ProbeConfigError("at least one target is required")
        if len(targets) > MAX_TARGETS:
            raise ProbeConfigError(f"at most {MAX_TARGETS} targets are supported")
        cleaned: list[dict[str, Any]] = []
        for item in targets:
            if isinstance(item, dict):
                file_name = str(item.get("file") or "")
                line = int(item.get("line") or 0)
                extra = {key: value for key, value in item.items() if key not in {"file", "line"}}
            else:
                file_name, line = item
                extra = {}
            if line <= 0:
                raise ProbeConfigError("line must be a positive integer")
            cleaned.append({"file": file_name, "line": line, **extra})

        directory = self.probe_dir(probe_id)
        self.base.mkdir(parents=True, exist_ok=True)
        try:
            directory.mkdir(mode=0o755)
        except FileExistsError as exc:
            raise ProbeConfigError(f"probe id already in use: {probe_id}") from exc
        # The extension runs as the web server user and must create the result
        # file inside this directory.
        with contextlib.suppress(OSError):
            directory.chmod(0o777)
        spec = {
            "probe_id": probe_id,
            "case_id": case_id,
            "targets": cleaned,
            "created_at": created_at,
        }
        path = directory / SPEC_NAME
        path.write_text(json.dumps(spec, ensure_ascii=False), encoding="utf-8")
        with contextlib.suppress(OSError):
            path.chmod(0o644)
        return path

    def disarm(self, probe_id: str) -> bool:
        try:
            directory = self.probe_dir(probe_id)
        except ProbeConfigError:
            return False
        existed = directory.exists()
        shutil.rmtree(directory, ignore_errors=True)
        return existed

    def read_results(
        self, probe_id: str, since: float = 0.0, limit: int = MAX_RESULTS
    ) -> list[dict[str, Any]]:
        """Every result of this probe inside the arm window, oldest first.

        One arm may send several requests (a form page, then the submit), so
        every result is kept.  The window drops files of an older arm, the
        ``(pid, request_time)`` pair removes a file seen twice, and the order
        follows the requests, not the directory listing.
        """

        try:
            directory = self.probe_dir(probe_id)
        except ProbeConfigError:
            return []
        try:
            paths = sorted(directory.glob(f"{RESULT_PREFIX}*.json"))
        except OSError:
            return []
        results: list[dict[str, Any]] = []
        seen: set[tuple[int, float]] = set()
        for path in paths:
            try:
                parsed = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(parsed, dict):
                continue
            try:
                stamp = float(parsed.get("request_time") or 0.0)
            except (TypeError, ValueError):
                stamp = 0.0
            if stamp and stamp < since:
                continue
            try:
                pid = int(parsed.get("pid") or 0)
            except (TypeError, ValueError):
                pid = 0
            key = (pid, stamp)
            if key in seen:
                continue
            seen.add(key)
            results.append(parsed)
        results.sort(key=lambda item: (float(item.get("request_time") or 0.0),
                                       int(item.get("pid") or 0)))
        if limit > 0 and len(results) > limit:
            logger.warning(
                "probe %s produced %d results, keeping the first %d",
                probe_id,
                len(results),
                limit,
            )
            results = results[:limit]
        return results

    def read_spec(self, probe_id: str) -> dict[str, Any] | None:
        try:
            raw = self.spec_path(probe_id).read_text(encoding="utf-8")
        except (OSError, ProbeConfigError):
            return None
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None

    def cleanup_case(self, case_id: str) -> int:
        """Remove every probe directory whose spec belongs to ``case_id``."""

        if not self.base.is_dir():
            return 0
        removed = 0
        for directory in self.base.iterdir():
            if not directory.is_dir():
                continue
            try:
                parsed = json.loads((directory / SPEC_NAME).read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(parsed, dict) and str(parsed.get("case_id") or "") == case_id:
                shutil.rmtree(directory, ignore_errors=True)
                removed += 1
        return removed
