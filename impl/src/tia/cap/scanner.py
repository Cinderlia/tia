"""Noir + Katana entry points for the scanner prepass.

Everything reusable is written under ``artifacts/<target>/`` so a later stage can
pick the scan up instead of re-running the tools:

    artifacts/accounts/*.yaml      account configuration (gitignored)
    artifacts/<target>/noir.json   endpoint scan
    artifacts/<target>/seeds.txt   crawl seeds taken from the noir endpoints
    artifacts/<target>/crawl.jsonl raw katana records
    artifacts/<target>/manifest.json   deduplicated pages/forms
    artifacts/<target>/summary.json    counters for the report

Usage::

    python -m tia.cap.scanner noir --target bWAPP
    python -m tia.cap.scanner crawl --target bWAPP --depth 3
    python -m tia.cap.scanner all --depth 3
"""

from __future__ import annotations

import argparse
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from tia.ad.login import login
from tia.cap.crawl import cookie_header
from tia.cap.crawl_manifest import build_manifest, load_records
from tia.inf.accounts import load_accounts

CHUNK = 20


def repo_root() -> Path:
    """The checkout root (impl/..)."""
    return Path(__file__).resolve().parents[4]
DROP = (
    "login.php",
    "logout",
    "reset",
    "setup",
    "install",
    "security_level_set",
    "training_install",
    "phpinfo",
    ".css",
    ".js",
    ".ico",
    ".png",
    ".jpg",
    "ws_soap",
)
SESSION_KILLERS = "logout|reset\\.php|security_level_set|setup\\.php|install"


@dataclass
class Target:
    name: str
    base_url: str
    source: str
    path_prefix: str = "/"
    accounts: str = ""
    account: str = ""
    exclude: str = ""
    depth: int = 3
    db: dict[str, Any] | None = None


def artifacts_root() -> Path:
    """The gitignored scratch root shared by the tools."""
    return repo_root() / "artifacts"


def target_dir(name: str) -> Path:
    path = artifacts_root() / name
    path.mkdir(parents=True, exist_ok=True)
    return path


def load_targets(path: Path | None = None) -> dict[str, Target]:
    config = path or (repo_root() / "impl" / "config" / "targets.yaml")
    document = yaml.safe_load(config.read_text(encoding="utf-8")) or {}
    targets: dict[str, Target] = {}
    for item in document.get("targets") or []:
        target = Target(
            name=item["name"],
            base_url=item["base_url"],
            source=item["source"],
            path_prefix=item.get("path_prefix") or "/",
            accounts=item.get("accounts") or "",
            account=item.get("account") or "",
            depth=int(item.get("depth") or 3),
            db=item.get("db"),
        )
        targets[target.name] = target
    return targets


def noir_scan(target: Target, *, binary: str = "noir") -> Path:
    """Scan *target.source* and write the endpoint JSON into the artifacts dir."""
    out = target_dir(target.name) / "noir.json"
    command = [
        binary,
        "-b",
        target.source,
        "-u",
        target.base_url,
        "-f",
        "json",
        "-o",
        str(out),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=900)
    if not out.exists():
        raise RuntimeError(f"noir failed for {target.name}: {completed.stderr.strip()[:300]}")
    return out


def noir_endpoints(noir_path: Path, target: Target) -> list[str]:
    """Absolute GET seeds for the crawl, taken from the noir endpoint list."""
    document = json.loads(noir_path.read_text(encoding="utf-8"))
    seeds: list[str] = []
    for entry in document.get("endpoints") or []:
        url = entry.get("url") or ""
        if not url:
            continue
        if url.startswith("/"):
            url = target.base_url.rstrip("/") + url
        elif url.startswith("http://127.0.0.1"):
            url = url.replace("http://127.0.0.1", target.base_url.rstrip("/"))
        if target.path_prefix not in url:
            continue
        if any(token in url for token in DROP):
            continue
        if url not in seeds:
            seeds.append(url)
    return seeds


def _account(target: Target) -> Any | None:
    if not target.accounts or not target.account:
        return None
    accounts_path = Path(target.accounts)
    if not accounts_path.is_absolute():
        accounts_path = repo_root() / accounts_path
    for account in load_accounts(accounts_path):
        if account.label == target.account:
            return account
    raise RuntimeError(f"account {target.account!r} not in {target.accounts}")


def katana_crawl(
    target: Target,
    *,
    depth: int | None = None,
    binary: str = "katana",
    keep_raw: bool = False,
    from_noir: bool = True,
) -> dict[str, Any]:
    """Crawl the target, re-logging in every chunk, and write the manifest.

    With ``from_noir=False`` the crawl starts from the base URL alone and lets
    katana follow the site's own links."""
    workdir = target_dir(target.name)
    if from_noir:
        noir_path = workdir / "noir.json"
        if not noir_path.exists():
            noir_scan(target)
        seeds = noir_endpoints(noir_path, target)
    else:
        seeds = [target.base_url]
    (workdir / "seeds.txt").write_text("\n".join(seeds), encoding="utf-8")

    account = _account(target)
    crawl_path = workdir / "crawl.jsonl"
    crawl_path.write_text("", encoding="utf-8")
    level = int(depth or target.depth)
    for start in range(0, len(seeds), CHUNK):
        chunk = seeds[start:start + CHUNK]
        header = cookie_header(login(account).cookies) if account is not None else ""
        part = workdir / "crawl.part"
        command = [
            binary,
            "-d",
            str(level),
            "-fx",
            "-jsonl",
            "-silent",
            "-nc",
            "-c",
            "5",
            "-ct",
            "45s",
            "-timeout",
            "10",
            "-fr",
            SESSION_KILLERS,
            "-o",
            str(part),
        ]
        if header:
            command += ["-H", "Cookie: " + header]
        for seed in chunk:
            command += ["-u", seed]
        subprocess.run(command, capture_output=True, text=True, timeout=900)
        if part.exists():
            with crawl_path.open("a", encoding="utf-8") as handle:
                handle.write(part.read_text(encoding="utf-8"))
            part.unlink()

    manifest = build_manifest(
        load_records(crawl_path),
        path_prefix=target.path_prefix,
        session=target.name,
    )
    manifest["records"] = len(load_records(crawl_path))
    (workdir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    summary = {
        "target": target.name,
        "seeds": len(seeds),
        "records": manifest["records"],
        "pages": len(manifest["pages"]),
        "forms": len(manifest["forms"]),
        "volatile": manifest.get("volatile") or [],
        "depth": level,
    }
    (workdir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if not keep_raw:
        crawl_path.unlink(missing_ok=True)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["noir", "crawl", "all"])
    parser.add_argument("--target", default="", help="target name; empty means every target")
    parser.add_argument("--targets", type=Path, help="targets yaml (default impl/config/targets.yaml)")
    parser.add_argument("--depth", type=int, help="crawl depth (default from the target)")
    parser.add_argument("--keep-raw", action="store_true", help="keep katana's raw jsonl records")
    parser.add_argument("--no-seeds", action="store_true", help="ignore noir seeds, start from the base URL")
    args = parser.parse_args(argv)

    targets = load_targets(args.targets)
    selected = [targets[args.target]] if args.target else list(targets.values())
    if args.target and args.target not in targets:
        parser.error(f"unknown target {args.target!r}")
    for target in selected:
        if args.action in {"noir", "all"}:
            noir_scan(target)
        summary = (
            katana_crawl(
                target,
                depth=args.depth,
                keep_raw=args.keep_raw,
                from_noir=not args.no_seeds,
            )
            if args.action != "noir"
            else None
        )
        if summary:
            print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
