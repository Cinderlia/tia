#!/usr/bin/env python3
"""noir-prober: replay noir endpoints and keep the ones that look like real pages.

Input : a noir JSON report (top-level "endpoints" list).
Output: the same JSON shape, but "endpoints" only contains passing entries.
        Every kept entry gets an extra "response" object (status / content-type /
        body length / elapsed / filter reason). No HTML body is stored.

The page-quality / status-code heuristics are ported from Witcher's
base/helpers/request_crawler/param_minimizer.js (quickPrecheck / visit), which
is the filter used by the initial_url pipeline.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlparse, urlunparse

import requests

# ---------------------------------------------------------------------------
# Thresholds (same values as param_minimizer.js)
# ---------------------------------------------------------------------------
FAST_MIN_NORMAL_BODY_BYTES = 320
FAST_MIN_5XX_BODY_BYTES = 700
FAST_MIN_TEXT_RATIO = 0.18
STRUCTURE_SNIPPET_BYTES = 8192
BODY_READ_CAP = 4 * 1024 * 1024

STATIC_EXTS = {
    "js", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp",
    "woff", "woff2", "ttf", "eot", "otf", "pdf", "zip", "gz", "tgz", "bz2",
    "7z", "rar", "tar", "mp3", "mp4", "avi", "mov", "mkv", "webm",
}

ERROR_MARKERS = [
    "xdebug-error", "call stack", "warning:", "notice:", "fatal error",
    "parse error", "uncaught", "stack trace", "traceback",
    "simplexml_load_string", "trying to get property", "on line <i>",
    "xe-warning", "xe-notice", "xe-fatal-error",
]

BUSINESS_5XX_MARKERS = [
    "sql", "mysql", "query", "select", "insert", "warning:", "fatal error",
    "stack trace", "line ", "file ", "/var/www", "exception", "backtrace",
    "debug", "sqlstate", "pdoexception", "database error", "db error",
    "uncaught", "call stack", "traceback", "stacktrace", "undefined index",
    "undefined variable", "notice:", "parse error", "syntax error",
    "permission denied", "not found in", "at line", "on line",
]

STRUCTURAL_MARKERS = [
    "<main", "<form", "<table", "<section", "<article", "<nav", "<header",
    "<footer", "<div",
]

KEPT_REASONS = ("candidate", "5xx-valuable", "error-page", "timeout-live")

LOGIN_PATH_RE = re.compile(r"(login|logon|signin|sign-in|sign_in|auth)", re.I)

COMMON_HEADERS = {
    "User-Agent": "Mozilla/5.0 (noir-prober; endpoint validation)",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Connection": "close",
}

_thread_local = threading.local()


def new_session() -> requests.Session:
    sess = requests.Session()
    sess.headers.update(COMMON_HEADERS)
    return sess


def get_session() -> requests.Session:
    sess = getattr(_thread_local, "session", None)
    if sess is None:
        sess = new_session()
        _thread_local.session = sess
    return sess


def is_login_location(location: str) -> bool:
    if not location:
        return False
    try:
        path = urlparse(location).path or location
    except Exception:
        path = location
    return bool(LOGIN_PATH_RE.search(path))


def parse_cookie_string(raw: str) -> dict:
    """Accept 'a=1; b=2' and/or Netscape cookie-jar lines."""
    cookies = {}
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line or (line.startswith("#") and "\t" not in line):
            continue
        if "\t" in line:
            fields = line.split("\t")
            if len(fields) >= 7:
                cookies[fields[-2].strip()] = fields[-1].strip()
            continue
        for part in line.split(";"):
            part = part.strip()
            if not part or "=" not in part:
                continue
            name, value = part.split("=", 1)
            name = name.strip()
            if name:
                cookies[name] = value.strip()
    return cookies



# ---------------------------------------------------------------------------
# HTML quality heuristics (ported from param_minimizer.js)
# ---------------------------------------------------------------------------
def get_html_quality_signals(snippet: str) -> dict:
    raw = snippet or ""
    s = raw.lower()
    has_doc_type = "<!doctype html" in s
    has_html_open = "<html" in s
    has_html_close = "</html>" in s
    has_head_open = "<head" in s
    has_head_close = "</head>" in s
    has_body_open = "<body" in s
    has_body_close = "</body>" in s

    structural_count = sum(1 for m in STRUCTURAL_MARKERS if m in s)

    text_only = re.sub(r"<script[\s\S]*?</script>", " ", s)
    text_only = re.sub(r"<style[\s\S]*?</style>", " ", text_only)
    text_only = re.sub(r"<[^>]+>", " ", text_only)
    text_only = re.sub(r"\s+", " ", text_only).strip()

    text_ratio = (len(text_only) / len(raw)) if raw else 0.0
    complete_html = (
        has_html_open and has_html_close and has_head_open
        and has_head_close and has_body_open and has_body_close
    )
    semicomplete_html = (
        has_html_open and has_body_open and has_body_close
        and structural_count >= 2
    )
    return {
        "complete_html": complete_html,
        "semicomplete_html": semicomplete_html,
        "structural_count": structural_count,
        "text_length": len(text_only),
        "text_ratio": round(text_ratio, 4),
        "has_doctype": has_doc_type,
        "has_frameset": "<frameset" in s,
    }


def has_clear_html_structure(snippet: str) -> bool:
    q = get_html_quality_signals(snippet)
    if q["has_frameset"]:
        return True
    if q["complete_html"]:
        return q["structural_count"] >= 1 or q["text_length"] >= 120
    return (
        q["semicomplete_html"]
        and q["text_length"] >= 120
        and q["text_ratio"] >= FAST_MIN_TEXT_RATIO
    )


def has_valuable_error_page(snippet: str) -> bool:
    s = (snippet or "").lower()
    hits = sum(1 for m in ERROR_MARKERS if m in s)
    has_error_table = "<table" in s and ("xdebug-error" in s or "call stack" in s)
    return hits >= 2 or has_error_table


def has_valuable_5xx_signals(snippet: str) -> dict:
    text = (snippet or "")[:STRUCTURE_SNIPPET_BYTES]
    lower = text.lower()
    hits = [kw for kw in BUSINESS_5XX_MARKERS if kw in lower]
    quality = get_html_quality_signals(text)
    has_business = len(hits) > 0
    has_structured_html = quality["complete_html"] and quality["text_length"] >= 160
    enough_body = len(text.strip()) >= FAST_MIN_5XX_BODY_BYTES
    ok = (
        enough_body
        and has_clear_html_structure(text)
        and (has_business or has_structured_html or has_valuable_error_page(text))
    )
    return {"ok": ok, "hit_count": len(hits), "enough_body": enough_body}


def should_static_skip(url: str) -> tuple[bool, str]:
    """Optional pre-filter: drop obvious non-page URLs without a request."""
    try:
        u = urlparse(url)
        pathname = (u.path or "").lower()
        href = url.lower()
        ext = (re.search(r"\.([a-z0-9]+)$", pathname) or [None, ""])[1]
        if any(x in pathname for x in ("/3rdparty/", "/vendor/", "/node_modules/", "/tests/", "/test/")):
            return True, "thirdparty-or-test"
        if ("/src/" in pathname or "/lib/" in pathname) and pathname.endswith(".php") and not pathname.endswith("/index.php"):
            return True, "source-tree-php"
        if ext in STATIC_EXTS:
            return True, "static-ext:" + ext
        if re.search(r"/(logout|signout|logoff)(/|$)|[?&](logout|signout|logoff)=", href):
            return True, "logout"
        if re.search(r"/(help|docs|documentation|manual|faq|support)(/|$)", pathname):
            return True, "help"
        if re.search(r"/(download|exports?|attachment|attachments|file-download|dl)(/|$)", pathname):
            return True, "download-endpoint"
        keys = [
            pair.split("=", 1)[0].lower()
            for pair in (u.query.split("&") if u.query else [])
        ]
        if keys:
            lang_keys = {"lang", "language", "locale", "i18n", "setlang", "setlanguage"}
            if all(k in lang_keys for k in keys):
                return True, "lang-switch"
            paging_keys = {"page", "p", "offset", "start", "limit", "per_page", "perpage", "pagesize", "ipp"}
            if all(k in paging_keys for k in keys):
                return True, "pure-pagination"
            if any(k in {"download", "export", "attachment", "file", "filename"} for k in keys):
                return True, "download-query"
    except Exception:
        pass
    return False, "-"


# ---------------------------------------------------------------------------
# Request building from a noir endpoint entry
# ---------------------------------------------------------------------------
def normalize_param_value(value, default: str) -> str:
    """noir writes PHP literal empty strings as "''"; unwrap quotes and default blanks."""
    if value is None:
        return default
    v = str(value).strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        v = v[1:-1]
    return v if v != "" else default


def build_request(ep: dict, default_param_value: str) -> dict:
    url = ep.get("url") or ""
    method = (ep.get("method") or "GET").upper()
    params = {"query": {}, "form": {}, "header": {}, "cookie": {}}

    for p in ep.get("params") or []:
        name = p.get("name")
        if not name:
            continue
        value = normalize_param_value(p.get("value"), default_param_value)
        ptype = (p.get("param_type") or "query").lower()
        if ptype not in params:
            ptype = "query"
        params[ptype][name] = value

    headers = dict(params["header"])
    # Unset header params are meaningless; give known headers their usual values.
    host = urlparse(url).netloc
    for k, v in list(headers.items()):
        if v != "":
            continue
        lk = k.lower()
        if lk == "x-requested-with":
            headers[k] = "XMLHttpRequest"
        elif lk == "host":
            headers[k] = host
        else:
            headers[k] = "1"

    query = params["query"]
    if method in ("GET", "HEAD", "DELETE", "OPTIONS") and params["form"]:
        # Form params on a non-body method have to travel in the query string.
        query = {**params["form"], **query}

    parsed = urlparse(url)
    existing = parsed.query
    if query:
        from urllib.parse import urlencode
        extra = urlencode(query, doseq=True)
        final_query = existing + "&" + extra if existing else extra
        url = urlunparse(parsed._replace(query=final_query))

    return {
        "url": url,
        "method": method,
        "data": params["form"] if method in ("POST", "PUT", "PATCH") else None,
        "headers": headers,
        "cookies": params["cookie"],
    }


def parse_charset(content_type: str) -> str:
    m = re.search(r"charset=([^\s;]+)", content_type or "", re.I)
    if m:
        return m.group(1).strip("\"'")
    return "utf-8"


# ---------------------------------------------------------------------------
# One request + verdict
# ---------------------------------------------------------------------------
def fetch_once(req: dict, args, cookies: dict | None, fresh: bool = False) -> dict:
    """Send one request and return the raw observation (no verdict).

    The body is streamed with a hard wall-clock budget (--max-time).  If the
    server is slow / the page is huge we keep whatever arrived: the status line
    plus partial body is enough to decide whether the route is alive, so a
    timeout never turns a live endpoint into a rejection by itself.
    """
    obs = {
        "ok": False,
        "status": 0,
        "content_type": "",
        "body_bytes": 0,
        "elapsed_ms": 0,
        "location": "",
        "text": "",
        "error": "",
        "read_error": "",
        "timed_out": False,
        "truncated": False,
    }
    t0 = time.time()
    sess = new_session() if fresh else get_session()
    resp = None
    try:
        resp = sess.request(
            method=req["method"],
            url=req["url"],
            data=req["data"],
            headers=req["headers"],
            cookies=cookies or None,
            timeout=(args.connect_timeout, args.timeout),
            allow_redirects=False,
            stream=True,
        )
        status = resp.status_code
        content_type = resp.headers.get("Content-Type", "")
        location = resp.headers.get("Location", "") if 300 <= status < 400 else ""

        body = bytearray()
        try:
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                body.extend(chunk)
                if len(body) >= BODY_READ_CAP:
                    obs["truncated"] = True
                    break
                if time.time() - t0 > args.max_time:
                    obs["timed_out"] = True
                    obs["truncated"] = True
                    break
        except requests.exceptions.Timeout:
            # Headers already arrived, so the route exists; keep the partial body.
            obs["timed_out"] = True
            obs["truncated"] = True
        except requests.RequestException as exc:
            # Headers already arrived, so the route is live.  Even if not a single
            # body byte made it through, keep the status and let classify() apply
            # the timeout tolerance instead of turning this into probe-failed.
            obs["truncated"] = True
            if "timed out" in str(exc).lower():
                obs["timed_out"] = True
            obs["read_error"] = f"{type(exc).__name__}: {exc}"[:300]

        charset = parse_charset(content_type)
        try:
            text = bytes(body).decode(charset, errors="replace")
        except LookupError:
            text = bytes(body).decode("utf-8", errors="replace")

        obs.update(
            ok=True,
            status=status,
            content_type=content_type,
            body_bytes=len(body),
            location=location,
            text=text,
        )
    except requests.exceptions.Timeout as exc:
        obs["timed_out"] = True
        obs["error"] = f"{type(exc).__name__}: {exc}"[:300]
    except requests.RequestException as exc:
        obs["error"] = f"{type(exc).__name__}: {exc}"[:300]
    finally:
        if resp is not None:
            resp.close()
        if fresh:
            sess.close()
    obs["elapsed_ms"] = int((time.time() - t0) * 1000)
    return obs


def probe(endpoint: dict, args) -> dict:
    t0 = time.time()
    req = build_request(endpoint, args.param_value)
    result = {
        "url": req["url"],
        "method": req["method"],
        "ok": False,
        "status": 0,
        "content_type": "",
        "body_bytes": 0,
        "elapsed_ms": 0,
        "reason": "",
        "redirect_location": "",
        "error": "",
        "timed_out": False,
        "truncated": False,
    }

    if args.static_skip:
        skip, why = should_static_skip(endpoint.get("url") or "")
        if skip:
            result.update(reason="static-skip:" + why, elapsed_ms=int((time.time() - t0) * 1000))
            return result

    auth_cookies = getattr(args, "cookies", None) or {}
    obs = fetch_once(req, args, auth_cookies)
    result["timed_out"] = obs["timed_out"]
    result["truncated"] = obs["truncated"]
    if obs["error"] and obs["status"] == 0:
        result["reason"] = "probe-failed"
        result["error"] = obs["error"]
    else:
        if obs["error"] and obs["timed_out"]:
            # Body read timed out but headers/partial body arrived: keep them.
            result["error"] = obs["error"]
        result.update(
            ok=True,
            status=obs["status"],
            content_type=obs["content_type"],
            body_bytes=obs["body_bytes"],
            redirect_location=obs["location"],
        )
        reason = classify(
            obs["status"], obs["content_type"], obs["body_bytes"], obs["text"],
            keep_error_pages=getattr(args, "keep_error_pages", False),
            timed_out=obs["timed_out"],
            truncated=obs["truncated"],
        )
        if reason == "redirect" and is_login_location(obs["location"]):
            reason = "login-required"
        result["reason"] = reason

        if reason in KEPT_REASONS and auth_cookies and getattr(args, "auth_probe", True):
            # Control request without cookies: did this page need the session?
            ctrl = fetch_once(req, args, None, fresh=True)
            ctrl_login = ctrl["status"] in (401, 403) or (
                ctrl["ok"] and 300 <= ctrl["status"] < 400
                and is_login_location(ctrl["location"])
            )
            if ctrl_login:
                result["auth"] = {
                    "login_required": True,
                    "cookie_names": sorted(auth_cookies),
                    "cookie_ok": True,
                }
        elif reason == "login-required" and auth_cookies:
            # Still redirected to the login page even with the supplied cookies.
            result["auth"] = {
                "login_required": True,
                "cookie_names": sorted(auth_cookies),
                "cookie_ok": False,
            }

    result["elapsed_ms"] = int((time.time() - t0) * 1000)
    return result



def classify(status: int, content_type: str, body_bytes: int, text: str,
             keep_error_pages: bool = False, timed_out: bool = False,
             truncated: bool = False) -> str:
    """Port of quickPrecheck(): return a kept reason or a rejection reason.

    Kept reasons: "candidate", "5xx-valuable", "error-page", "timeout-live".
    """
    ct = (content_type or "").lower()
    if status == 0:
        return "network-error"
    if 300 <= status < 400:
        return "redirect"
    if 400 <= status < 500:
        return "4xx"
    if 500 <= status < 600:
        return "5xx-valuable" if has_valuable_5xx_signals(text)["ok"] else "5xx-no-signal"
    if any(x in ct for x in ("application/json", "javascript", "text/css")) \
            or ct.startswith("image/") or ct.startswith("font/"):
        return "non-html"
    if not (("text/html" in ct) or ("text/plain" in ct) or ct == ""):
        return "non-interactive-ct"

    html_ish = "html" in ct or ct == ""
    incomplete = timed_out or truncated

    def partial_fallback(reason: str) -> str:
        """A timeout / body-cap cut is not evidence that the route is dead."""
        if incomplete and html_ish and 200 <= status < 300:
            return "timeout-live" if timed_out else "candidate"
        return reason

    trimmed = text.strip()
    if not trimmed:
        return partial_fallback("empty-body")
    if 0 < len(trimmed) < FAST_MIN_NORMAL_BODY_BYTES:
        return partial_fallback("short-body")

    valuable_error = has_valuable_error_page(text)
    if not has_clear_html_structure(text):
        # A page-sized body that is only a PHP/Xdebug diagnostic still proves the
        # route executed (common when the app runs on a newer PHP than it expects).
        if keep_error_pages and valuable_error and len(trimmed) >= FAST_MIN_NORMAL_BODY_BYTES:
            return "error-page"
        return partial_fallback("no-clear-html-structure")

    quality = get_html_quality_signals(text)
    if quality["text_ratio"] > 0 and quality["text_ratio"] < FAST_MIN_TEXT_RATIO:
        if not valuable_error:
            # Modern app pages (WordPress admin, page builders) ship hundreds of
            # KB of inline CSS/JS around a small amount of text.  A complete,
            # structurally rich document with real text is still a page.
            rich_document = (
                quality["complete_html"]
                and quality["structural_count"] >= 3
                and quality["text_length"] >= 800
            )
            if not rich_document:
                return partial_fallback("low-text-density")
    return "candidate"


# ---------------------------------------------------------------------------
# Main pipeline
# ---------------------------------------------------------------------------
def load_report(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        obj = json.load(f)
    if not isinstance(obj, dict) or not isinstance(obj.get("endpoints"), list):
        raise SystemExit(f"{path}: expected an object with an 'endpoints' list")
    return obj


def _param_bucket(param_type: str, method: str) -> str:
    """Where a param goes: GET/URL, POST body, header or cookie."""
    ptype = (param_type or "query").lower()
    if ptype in ("header", "cookie"):
        return ptype
    if ptype in ("form", "json", "file") and method in ("POST", "PUT", "PATCH"):
        return "post"
    return "get"


def merge_kept(items: list) -> list:
    """Merge kept (endpoint, result) pairs that share the same URL.

    All methods of one URL become a single entry with `methods`, params split
    into get/post (plus header/cookie when present), `response` keyed by
    method so GET and POST statuses stay distinct, and one endpoint-level
    `login_required` flag.
    """
    groups = {}
    order = []
    for ep, res in items:
        url = ep.get("url") or ""
        group = groups.get(url)
        if group is None:
            group = {
                "first": ep, "eps": [], "methods": [], "responses": {},
                "login_required": False,
                "buckets": {"get": [], "post": [], "header": [], "cookie": []},
                "seen": set(),
            }
            groups[url] = group
            order.append(url)
        method = (ep.get("method") or res.get("method") or "GET").upper()
        if method not in group["methods"]:
            group["methods"].append(method)
        if method not in group["responses"]:
            group["responses"][method] = {"status": res.get("status", 0)}
            if (res.get("auth") or {}).get("login_required"):
                group["login_required"] = True
        group["eps"].append(ep)
        for param in ep.get("params") or []:
            name = param.get("name")
            if not name:
                continue
            ptype = (param.get("param_type") or "query").lower()
            bucket = _param_bucket(ptype, method)
            value = param.get("value")
            key = (bucket, name, str(value))
            if key in group["seen"]:
                continue
            group["seen"].add(key)
            out_param = {"name": name, "value": value}
            if param.get("tags"):
                out_param["tags"] = param["tags"]
            if ptype not in ("query", "form"):
                out_param["param_type"] = ptype
            group["buckets"][bucket].append(out_param)

    merged = []
    for url in order:
        group = groups[url]
        out = {}
        for key, value in copy.deepcopy(group["first"]).items():
            if key == "method":
                out["methods"] = group["methods"]
            elif key == "params":
                out["params"] = {
                    bucket: group["buckets"][bucket]
                    for bucket in ("get", "post", "header", "cookie")
                    if group["buckets"][bucket]
                }
            else:
                out[key] = value
        if "methods" not in out:
            out["methods"] = group["methods"]
        for key in ("callees", "tags"):
            values = []
            for ep in group["eps"]:
                for value in ep.get(key) or []:
                    if value not in values:
                        values.append(value)
            if values:
                out[key] = values
        out["response"] = {m: dict(group["responses"][m]) for m in group["methods"]}
        if group["login_required"]:
            out["login_required"] = True
        merged.append(out)
    return merged


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Replay noir endpoints and keep live, page-like ones.")
    p.add_argument("input", help="noir JSON report, e.g. test/phoenix.json")
    p.add_argument("-o", "--output-dir", default="output", help="output directory (default: output)")
    p.add_argument("--workers", type=int, default=8, help="parallel requests (default: 8)")
    p.add_argument("--timeout", type=float, default=15.0, help="per-read timeout seconds (default: 15)")
    p.add_argument("--max-time", type=float, default=60.0,
                   help="wall-clock budget per request; on expiry the partial response is kept (default: 60)")
    p.add_argument("--connect-timeout", type=float, default=5.0, help="connect timeout seconds")
    p.add_argument("--param-value", default="", help="fallback value for empty query/form params")
    p.add_argument("--static-skip", action="store_true", help="also drop static/asset/logout URLs without requesting")
    p.add_argument("--keep-error-pages", action=argparse.BooleanOptionalAction, default=False,
                   help="keep HTTP 200 pages that are only a PHP/Xdebug diagnostic (result 'error-page'; default: reject)")
    p.add_argument("--cookie", default="",
                   help='cookie string sent with every request, e.g. "PHPSESSID=...; ceid=..."')
    p.add_argument("--cookie-file", default="",
                   help="file with cookies: 'a=1; b=2' lines or a Netscape cookie jar")
    p.add_argument("--auth-probe", action=argparse.BooleanOptionalAction, default=True,
                   help="for kept endpoints, re-request without cookies to detect login requirement (default: on)")
    p.add_argument("--limit", type=int, default=0, help="only probe the first N endpoints (0 = all)")
    p.add_argument("--dry-run", action="store_true", help="print built requests without sending them")
    args = p.parse_args(argv)

    cookie_text = ""
    cookie_source = ""
    if args.cookie_file:
        cookie_text = Path(args.cookie_file).read_text(encoding="utf-8", errors="replace")
        cookie_source = args.cookie_file
    if args.cookie:
        cookie_text = (cookie_text + "\n" + args.cookie) if cookie_text else args.cookie
        cookie_source = cookie_source or "--cookie"
    args.cookies = parse_cookie_string(cookie_text) if cookie_text else {}
    args.cookie_source = cookie_source

    in_path = Path(args.input)
    out_dir = Path(args.output_dir)
    report = load_report(in_path)
    endpoints = report["endpoints"]
    if args.limit > 0:
        endpoints = endpoints[: args.limit]

    if args.dry_run:
        for ep in endpoints:
            built = build_request(ep, args.param_value)
            if args.cookies:
                built["cookies"] = {**built["cookies"], **args.cookies}
            print(json.dumps(built, ensure_ascii=False))
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)

    results = [None] * len(endpoints)
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {pool.submit(probe, ep, args): i for i, ep in enumerate(endpoints)}
        done = 0
        for fut in as_completed(futures):
            i = futures[fut]
            try:
                results[i] = fut.result()
            except Exception as exc:  # never lose an endpoint to a worker crash
                results[i] = {
                    "url": endpoints[i].get("url", ""),
                    "method": endpoints[i].get("method", ""),
                    "ok": False, "status": 0, "content_type": "", "body_bytes": 0,
                    "elapsed_ms": 0, "reason": "worker-error",
                    "redirect_location": "", "error": f"{type(exc).__name__}: {exc}"[:300],
                    "timed_out": False, "truncated": False,
                }
            done += 1
            if done % 10 == 0 or done == len(endpoints):
                print(f"  probed {done}/{len(endpoints)}", flush=True)

    kept_raw = []
    rejected_by_reason = {}
    for ep, res in zip(endpoints, results):
        if res["reason"] in KEPT_REASONS:
            kept_raw.append((ep, res))
        else:
            reason = res["reason"]
            rejected_by_reason[reason] = rejected_by_reason.get(reason, 0) + 1

    kept = merge_kept(kept_raw)

    # Output keeps the input shape: same top-level keys, filtered endpoint list.
    out_obj = {}
    for key, value in report.items():
        out_obj[key] = kept if key == "endpoints" else copy.deepcopy(value)
    if args.cookies:
        # One copy of the cookie set for the whole run, not per endpoint.
        out_obj["cookies"] = dict(args.cookies)

    out_file = out_dir / in_path.name
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(out_obj, f, ensure_ascii=False, indent=2)

    login_required_kept = sum(
        1 for _, res in kept_raw if (res.get("auth") or {}).get("login_required")
    )
    summary = {
        "input": str(in_path),
        "output": str(out_file),
        "total": len(endpoints),
        "kept_requests": len(kept_raw),
        "kept_endpoints": len(kept),
        "rejected": len(endpoints) - len(kept_raw),
        "rejected_by_reason": dict(sorted(rejected_by_reason.items())),
        "keep_error_pages": bool(args.keep_error_pages),
        "timed_out": sum(1 for r in results if r.get("timed_out")),
        "truncated": sum(1 for r in results if r.get("truncated")),
        "kept_login_required": login_required_kept,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print(f"\nkept {len(kept)} endpoints ({len(kept_raw)} requests) -> {out_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
