"""Source/sink classification for one executed PHP line.

The tables come from the merged Zipper taint specs in
``impl/config/sinksource/php.json``; the six slice chains live next to them in
``chains.json``.  Zipper decides source and sink from the CPG (call name,
receiver code, argument indices, callee type).  Here only the executed line's
source text is available, so the classifier mirrors that matching as closely as
text allows and records how a hit was made:

* ``receiver`` - ``$wpdb->query(`` with an exactly matching receiver
* ``receiver_suffix`` - ``$this->wpdb->query(`` against the ``$wpdb`` spec
* ``type_name`` - a spec that names only a type (``PDO::query``): the method
  name matched but the type cannot be resolved from the text
* ``function`` / ``global`` / ``construct`` - plain call, superglobal read, or
  a language construct such as ``echo``

Usage::

    python -m tia.cap.sink_source --code 'echo $_GET["q"];'
    python -m tia.cap.sink_source --file /app/wordpress/wp-includes/post.php:4995
"""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONFIG_DIR = Path("impl/config/sinksource")
CONSTRUCT_NAMES = frozenset(
    {"echo", "print", "exit", "die", "include", "include_once", "require", "require_once"}
)
AMBIGUOUS_SQL_EXECUTORS = frozenset(
    {"query", "execute", "exec", "prepare", "fetch", "fetchall"}
)
SQL_TEXT = re.compile(r"\b(?:select|insert|update|delete|replace)\b", re.IGNORECASE)
GLOBAL_READ = re.compile(
    r"\$(?P<name>_GET|_POST|_REQUEST|_COOKIE|_FILES|_SERVER|_SESSION|_ENV"
    r"|HTTP_GET_VARS|HTTP_POST_VARS|HTTP_COOKIE_VARS|HTTP_SERVER_VARS)\s*\["
)
KEY_LITERAL = re.compile(r"\[\s*(?P<quote>['\"])(?P<key>[^'\"]+)(?P=quote)\s*\]")
METHOD_CALL = re.compile(
    r"(?P<recv>\$[A-Za-z_][\w$]*(?:->\w+)*|[A-Za-z_\\][\w\\]*)"
    r"\s*(?:->|::)\s*(?P<name>[A-Za-z_]\w*)\s*\("
)
FUNCTION_CALL = re.compile(
    r"(?<!->)(?<!::)(?<![\w$])(?P<name>[A-Za-z_\\][\w\\]*)\s*\("
)
CONSTRUCT_USE = re.compile(r"(?<![\w$>:])(?P<name>" + "|".join(sorted(CONSTRUCT_NAMES)) + r")\b")


def repo_root() -> Path:
    """The checkout root (impl/..)."""
    return Path(__file__).resolve().parents[4]


@dataclass(frozen=True)
class SourceHit:
    kind: str  # global | function | method | sql_query
    name: str
    receiver: str = ""
    matched_by: str = ""
    args: tuple[int, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": self.kind,
            "name": self.name,
            "matched_by": self.matched_by,
        }
        if self.receiver:
            out["receiver"] = self.receiver
        if self.args:
            out["args"] = list(self.args)
        return out


@dataclass(frozen=True)
class SinkHit:
    sink_class: str
    kind: str  # function | method
    name: str
    receiver: str = ""
    matched_by: str = ""
    args: tuple[int, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "class": self.sink_class,
            "kind": self.kind,
            "name": self.name,
            "matched_by": self.matched_by,
        }
        if self.receiver:
            out["receiver"] = self.receiver
        if self.args:
            out["args"] = list(self.args)
        return out


@dataclass
class LineClassification:
    code: str = ""
    sources: list[SourceHit] = field(default_factory=list)
    sinks: dict[str, list[SinkHit]] = field(default_factory=dict)
    sanitizers: list[str] = field(default_factory=list)

    @property
    def is_source(self) -> bool:
        return bool(self.sources)

    @property
    def is_sink(self) -> bool:
        return bool(self.sinks)

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "sources": [s.as_dict() for s in self.sources],
            "sinks": {k: [h.as_dict() for h in v] for k, v in self.sinks.items()},
            "sanitizers": self.sanitizers,
        }


def strip_comment(code: str) -> str:
    """Drop a trailing ``//`` or ``#`` comment without touching quoted text."""
    quote: str | None = None
    i = 0
    while i < len(code):
        ch = code[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#" or (ch == "/" and code.startswith("//", i)):
            return code[:i]
        i += 1
    return code


def _args(spec: dict[str, Any]) -> tuple[int, ...]:
    raw = spec.get("args")
    if not raw:
        return ()
    return tuple(int(x) for x in raw)


def _receiver_matches(receiver: str, expected: str) -> str:
    if receiver == expected:
        return "receiver"
    if receiver.endswith("->" + expected) or expected.endswith("->" + receiver):
        return "receiver_suffix"
    return ""


class SinkSource:
    """The merged source/sink/sanitizer tables plus the slice chains."""

    def __init__(self, php: dict[str, Any], chains: dict[str, Any], root: Path) -> None:
        self.php = php
        self.chains = chains
        self.root = root
        sources = php["sources"]
        self.globals: dict[str, dict[str, Any]] = {
            g["name"]: g for g in sources.get("globals") or []
        }
        self.functions: dict[str, dict[str, Any]] = {
            f["name"].lower(): f for f in sources.get("functions") or []
        }
        self.methods: list[dict[str, Any]] = list(sources.get("methods") or [])
        sql = sources.get("sql_queries") or {}
        self.sql_functions: dict[str, dict[str, Any]] = {
            f["name"].lower(): f for f in sql.get("functions") or []
        }
        self.sql_methods: list[dict[str, Any]] = list(sql.get("methods") or [])
        self.sinks: dict[str, dict[str, list[dict[str, Any]]]] = {}
        for kind, table in (php.get("sinks") or {}).get("classes", {}).items():
            self.sinks[kind] = {
                "functions": list(table.get("functions") or []),
                "methods": list(table.get("methods") or []),
            }
        self.sanitizers: dict[str, dict[str, Any]] = dict(php.get("sanitizers") or {})
        self._sanitizer_names = self._collect_sanitizers()

    @classmethod
    def load(cls, root: Path | None = None) -> SinkSource:
        base = root or repo_root()
        config = base / CONFIG_DIR
        php = json.loads((config / "php.json").read_text(encoding="utf-8"))
        chains = json.loads((config / "chains.json").read_text(encoding="utf-8"))
        return cls(php, chains, base)

    # -- config helpers -------------------------------------------------
    def _collect_sanitizers(self) -> set[str]:
        out: set[str] = set()

        def walk(node: Any) -> None:
            if isinstance(node, dict):
                for key, value in node.items():
                    if key in ("functions", "methods"):
                        continue
                    if key and not isinstance(value, (dict, list)):
                        out.add(key.lower())
                    walk(value)

        for framework in self.sanitizers.values():
            walk(framework)
        return out

    def chain(self, name: str) -> dict[str, Any] | None:
        for chain in self.chains.get("chains") or []:
            if chain.get("name") == name:
                return dict(chain)
        return None

    def sink_classes_for(self, roles: Iterable[str]) -> list[str]:
        mapping = self.chains.get("sink_classes") or {}
        out: list[str] = []
        for role in roles:
            for kind in mapping.get(role) or []:
                if kind not in out:
                    out.append(kind)
        return out

    # -- classification -------------------------------------------------
    def classify_code(self, code: str) -> LineClassification:
        text = strip_comment(code).strip()
        if text.startswith("<?php"):
            text = text[5:].strip()
        out = LineClassification(code=text)
        if not text:
            return out
        out.sources.extend(self._global_sources(text))
        method_calls = [(m.group("recv"), m.group("name")) for m in METHOD_CALL.finditer(text)]
        function_calls = [m.group("name") for m in FUNCTION_CALL.finditer(text)]
        out.sources.extend(self._method_sources(text, method_calls))
        out.sources.extend(self._function_sources(function_calls))
        out.sources.extend(self._sql_sources(text, method_calls, function_calls))
        out.sinks = self._sink_hits(text, method_calls, function_calls)
        out.sources = _dedupe_sources(out.sources)
        out.sanitizers = sorted({n for n in self._sanitizer_names if re.search(r"\b" + re.escape(n) + r"\s*\(", text, re.IGNORECASE)})
        return out

    def classify_line(self, path: str, line: int) -> LineClassification:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for index, text in enumerate(fh, 1):
                    if index == line:
                        return self.classify_code(text)
        except OSError:
            return LineClassification()
        return LineClassification()

    def _global_sources(self, text: str) -> list[SourceHit]:
        out: list[SourceHit] = []
        for match in GLOBAL_READ.finditer(text):
            name = match.group("name")
            spec = self.globals.get(name)
            if spec is None:
                continue
            allow = {str(k).lower() for k in spec.get("allow_keys") or []}
            if allow:
                key_match = KEY_LITERAL.match(text, match.end() - 1)
                if key_match and key_match.group("key").lower() not in allow:
                    continue
            out.append(SourceHit(kind="global", name="$" + name, matched_by="global"))
        return out

    def _method_sources(self, text: str, calls: list[tuple[str, str]]) -> list[SourceHit]:
        out: list[SourceHit] = []
        for receiver, name in calls:
            for spec in self.methods:
                if str(spec.get("methodName") or "").lower() != name.lower():
                    continue
                expected = spec.get("receiverName")
                if expected:
                    by = _receiver_matches(receiver, str(expected))
                    if by:
                        out.append(SourceHit(kind="method", name=name, receiver=receiver, matched_by=by, args=_args(spec)))
                    continue
                if spec.get("typeName"):
                    out.append(SourceHit(kind="method", name=name, receiver=receiver, matched_by="type_name", args=_args(spec)))
                    continue
                out.append(SourceHit(kind="method", name=name, receiver=receiver, matched_by="name_only", args=_args(spec)))
        return out

    def _function_sources(self, calls: list[str]) -> list[SourceHit]:
        out: list[SourceHit] = []
        for name in calls:
            spec = self.functions.get(name.lower())
            if spec is None:
                continue
            out.append(SourceHit(kind="function", name=name, matched_by="function", args=_args(spec)))
        return out

    def _sql_sources(
        self,
        text: str,
        method_calls: list[tuple[str, str]],
        function_calls: list[str],
    ) -> list[SourceHit]:
        out: list[SourceHit] = []
        for name in function_calls:
            spec = self.sql_functions.get(name.lower())
            if spec is None:
                continue
            if name.lower() in AMBIGUOUS_SQL_EXECUTORS and not SQL_TEXT.search(text):
                continue
            out.append(SourceHit(kind="sql_query", name=name, matched_by="function", args=_args(spec)))
        for receiver, name in method_calls:
            for spec in self.sql_methods:
                if str(spec.get("methodName") or "").lower() != name.lower():
                    continue
                expected = spec.get("receiverName")
                by = ""
                if expected:
                    by = _receiver_matches(receiver, str(expected))
                elif spec.get("typeName"):
                    by = "type_name"
                else:
                    by = "name_only"
                if not by:
                    continue
                if name.lower() in AMBIGUOUS_SQL_EXECUTORS and not SQL_TEXT.search(text):
                    continue
                out.append(SourceHit(kind="sql_query", name=name, receiver=receiver, matched_by=by, args=_args(spec)))
        return out

    def _sink_hits(
        self,
        text: str,
        method_calls: list[tuple[str, str]],
        function_calls: list[str],
    ) -> dict[str, list[SinkHit]]:
        out: dict[str, list[SinkHit]] = {}
        for sink_class, table in self.sinks.items():
            hits: list[SinkHit] = []
            for name in function_calls:
                spec = next(
                    (s for s in table["functions"] if str(s.get("name") or "").lower() == name.lower()),
                    None,
                )
                if spec is not None:
                    hits.append(SinkHit(sink_class, "function", name, matched_by="function", args=_args(spec)))
            for construct in CONSTRUCT_USE.finditer(text):
                name = construct.group("name")
                spec = next(
                    (s for s in table["functions"] if str(s.get("name") or "").lower() == name.lower()),
                    None,
                )
                if spec is not None:
                    hits.append(SinkHit(sink_class, "function", name, matched_by="construct", args=_args(spec)))
            for receiver, name in method_calls:
                for spec in table["methods"]:
                    if str(spec.get("methodName") or "").lower() != name.lower():
                        continue
                    expected = spec.get("receiverName")
                    by = ""
                    if expected:
                        by = _receiver_matches(receiver, str(expected))
                    elif spec.get("typeName"):
                        by = "type_name"
                    else:
                        by = "name_only"
                    if by:
                        hits.append(SinkHit(sink_class, "method", name, receiver=receiver, matched_by=by, args=_args(spec)))
            if hits:
                out[sink_class] = _dedupe_sinks(hits)
        return out


def _dedupe_sources(hits: list[SourceHit]) -> list[SourceHit]:
    seen: dict[tuple[str, str, str], SourceHit] = {}
    for hit in hits:
        seen.setdefault((hit.kind, hit.name.lower(), hit.receiver), hit)
    return list(seen.values())


def _dedupe_sinks(hits: list[SinkHit]) -> list[SinkHit]:
    seen: dict[tuple[str, str, str], SinkHit] = {}
    for hit in hits:
        seen.setdefault((hit.kind, hit.name.lower(), hit.receiver), hit)
    return list(seen.values())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Classify one executed PHP line.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--code", help="PHP line text")
    group.add_argument("--file", help="path:line to read from disk")
    parser.add_argument("--root", type=Path, help="checkout root (default: repo)")
    args = parser.parse_args(argv)
    table = SinkSource.load(args.root)
    if args.code:
        result = table.classify_code(args.code)
    else:
        path, _, line = args.file.rpartition(":")
        result = table.classify_line(path, int(line))
    print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
