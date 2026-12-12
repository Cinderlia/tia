"""Adapter for the tia_flow runtime flow probe.

The extension (``impl/probe-php/flow-tracer``) is armed by a request header and
reads a plain-text config from a per-request directory.  It writes one line per
place the request's tag appears: an internal call argument, an internal return
value, a user-function return or an echo.  This module owns that contract: it
creates the directory and config, reads the produced log and removes the
directory again.  No other module touches those paths.
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_PROBE_BASE = Path("/tmp/tia-flows")
PROBE_HEADER = "X-TIA-Flow"
PROBE_ID_LEN = 12
DEFAULT_MAX_VALUE = 400
SUMMARY_PATTERN = re.compile(
    r"#summary opcodes=(?P<opcodes>\d+) calls=(?P<calls>\d+) "
    r"echoes=(?P<echoes>\d+) hits=(?P<hits>\d+)"
)


@dataclass(frozen=True)
class FlowConfig:
    """What one flow request should look for."""

    tag: str
    verbose: bool = False
    max_value: int = DEFAULT_MAX_VALUE

    def to_text(self) -> str:
        return (
            f"tag={self.tag}\n"
            f"verbose={1 if self.verbose else 0}\n"
            f"max_value={self.max_value}\n"
        )


@dataclass(frozen=True)
class FlowSnapshot:
    """The merged log of one probe id."""

    probe_id: str
    text: str
    files: tuple[str, ...]
    summary: dict[str, int]


class FlowProbeAdapter:
    """The file contract of the flow probe: config in, log out."""

    def __init__(self, probe_base: Path | str | None = None) -> None:
        self.probe_base = Path(
            probe_base or os.environ.get("TIA_FLOW_BASE") or DEFAULT_PROBE_BASE
        )

    @staticmethod
    def normalize_probe_id(candidate: str) -> str:
        probe_id = (candidate or "").strip()
        if len(probe_id) != PROBE_ID_LEN or not all(
            ch.islower() or ch.isdigit() for ch in probe_id
        ):
            raise ValueError(f"probe id must be {PROBE_ID_LEN} lowercase letters/digits")
        return probe_id

    def probe_dir(self, probe_id: str) -> Path:
        return self.probe_base / self.normalize_probe_id(probe_id)

    def arm_probe(self, probe_id: str, config: FlowConfig) -> dict[str, Any]:
        directory = self.probe_dir(probe_id)
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o777)
        self.probe_base.mkdir(parents=True, exist_ok=True)
        self.probe_base.chmod(0o777)
        path = directory / "config.txt"
        path.write_text(config.to_text(), encoding="utf-8")
        return {"probe_id": probe_id, "dir": str(directory), "config": path.read_text()}

    def read_probe(self, probe_id: str) -> FlowSnapshot:
        directory = self.probe_dir(probe_id)
        files = sorted(directory.glob("flow-*.log")) if directory.is_dir() else []
        if not files:
            raise FileNotFoundError(
                f"no flow log for probe {probe_id}; is tia_flow loaded in the target runtime?"
            )
        text = "".join(path.read_text(errors="replace") for path in files)
        summary: dict[str, int] = {}
        match = SUMMARY_PATTERN.search(text)
        if match is not None:
            summary = {key: int(value) for key, value in match.groupdict().items()}
        return FlowSnapshot(
            probe_id=probe_id,
            text=text,
            files=tuple(str(path) for path in files),
            summary=summary,
        )

    def disarm_probe(self, probe_id: str) -> None:
        directory = self.probe_base / self.normalize_probe_id(probe_id)
        if directory.is_dir():
            shutil.rmtree(directory, ignore_errors=True)

    cleanup_probe = disarm_probe
