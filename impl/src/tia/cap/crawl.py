"""Crawl an application with katana, using the TIA login module first.

The login stage is :func:`tia.ad.login.login`; it discovers the login form,
fills it with the account credentials (hidden CSRF fields included) and returns
the cookie jar.  The jar is turned into a Cookie header for katana, so a crawl
never asks for credentials on the command line.

Usage::

    python -m tia.cap.crawl --base-url http://host/app/ \
        --accounts /tmp/app-accounts.yaml --account admin \
        --out /tmp/crawl.jsonl --manifest /tmp/manifest.json
"""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from typing import Any

from tia.ad.login import login
from tia.cap.crawl_manifest import build_manifest, load_records, summarize
from tia.inf.accounts import Account, load_accounts


class CrawlError(RuntimeError):
    """The login or the crawl failed before a manifest could be built."""


def cookie_header(cookies: dict[str, str]) -> str:
    """Render a cookie jar as a header value."""
    return "; ".join(f"{name}={value}" for name, value in cookies.items() if name)


def login_cookies(account: Account) -> dict[str, str]:
    """Log in with the TIA login module and return the cookie jar."""
    result = login(account)
    if not result.ok:
        raise CrawlError(f"login failed for {account.label}: {result.reason or result.status}")
    return result.cookies


def run_katana(
    url: str,
    *,
    output: Path,
    depth: int = 2,
    cookies: str = "",
    binary: str = "katana",
    timeout: float = 300.0,
) -> None:
    """Run katana over *url* and write its JSONL records to *output*."""
    command = [
        binary,
        "-u",
        url,
        "-d",
        str(depth),
        "-fx",
        "-ob",
        "-jsonl",
        "-duc",
        "-nc",
        "-silent",
        "-c",
        "20",
        "-timeout",
        "15",
        "-o",
        str(output),
    ]
    if cookies:
        command += ["-H", f"Cookie: {cookies}"]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    if completed.returncode != 0 and not output.exists():
        raise CrawlError(f"katana failed: {completed.stderr.strip()[:300]}")


def crawl_app(
    *,
    base_url: str,
    account: Account | None = None,
    depth: int = 2,
    output: Path,
    manifest_path: Path,
    path_prefix: str = "",
    session: str = "",
    binary: str = "katana",
) -> dict[str, Any]:
    """Log in (optional), crawl *base_url*, and return the deduplicated manifest."""
    cookies = cookie_header(login_cookies(account)) if account is not None else ""
    run_katana(
        base_url,
        output=output,
        depth=depth,
        cookies=cookies,
        binary=binary,
    )
    records = load_records(output)
    manifest = build_manifest(
        records,
        path_prefix=path_prefix,
        session=session or (account.label if account is not None else "anonymous"),
    )
    manifest["records"] = len(records)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--accounts", type=Path, help="accounts yaml")
    parser.add_argument("--account", default="", help="account label to log in with")
    parser.add_argument("--depth", type=int, default=2)
    parser.add_argument("--out", type=Path, required=True, help="katana JSONL output")
    parser.add_argument("--manifest", type=Path, required=True, help="manifest output")
    parser.add_argument("--path-prefix", default="", help="only keep paths under this prefix")
    parser.add_argument("--session", default="")
    args = parser.parse_args(argv)

    account: Account | None = None
    if args.account:
        if args.accounts is None:
            parser.error("--account needs --accounts")
        account = next(
            (item for item in load_accounts(args.accounts) if item.label == args.account),
            None,
        )
        if account is None:
            parser.error(f"account {args.account!r} not found in {args.accounts}")

    manifest = crawl_app(
        base_url=args.base_url,
        account=account,
        depth=args.depth,
        output=args.out,
        manifest_path=args.manifest,
        path_prefix=args.path_prefix,
        session=args.session,
    )
    print(
        f"records={manifest.get('records', '?')} session={manifest.get('session')} "
        f"prefix={manifest.get('path_prefix') or '-'} {summarize(manifest)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
