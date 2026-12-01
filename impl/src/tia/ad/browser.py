"""Browser-side execution confirmation.

This mirrors the trigger check used by dbfuzz (Spider-Scents, USENIX Security 2024):
the payload carries a JavaScript beacon (``xss("tag")``) and a small bootstrap script,
installed before any page script runs, collects beacon calls in ``window.__tia_xss``.
After the page has loaded we read that array and also record ``dialog`` events, which
catches the classic ``alert(1)`` payloads. Execution is evidence, not a verdict: the
callers still decide what an ``executed`` result means.

The browser is optional. ``tia-agent browser-install`` downloads Chrome for Testing;
``TIA_CHROME`` points at a locally installed browser instead. When neither is present
the executor reports ``BROWSER_UNAVAILABLE`` and callers fall back to static analysis.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from tia.ad.login import LoginResult
from tia.inf import browser_setup
from tia.inf.accounts import Account

#: Installed before every document.  ``xss("tag")`` is the beacon a payload can
#: call on purpose (dbfuzz style); the wrappers below record the JavaScript entry
#: points a silent payload goes through -- ``<script>fetch(...)</script>`` executes
#: without a dialog, so the call itself is the evidence.  ``__tia_ready`` is set
#: after the document loaded, so only calls made afterwards belong to the payload.
BEACON_SCRIPT = """
window.__tia_xss = [];
window.__tia_exec = [];
window.__tia_ready = 0;
window.xss = function (value) { window.__tia_xss.push(String(value)); };

(function () {
  function mark(kind, detail) {
    try {
      window.__tia_exec.push({
        kind: String(kind),
        detail: String(detail == null ? '' : detail).slice(0, 300),
        at: Math.round(performance.now())
      });
    } catch (e) { /* evidence is best effort */ }
  }
  if (window.fetch) {
    var realFetch = window.fetch;
    window.fetch = function (input) {
      mark('fetch', input && input.url ? input.url : input);
      return realFetch.apply(this, arguments);
    };
  }
  if (window.XMLHttpRequest) {
    var realOpen = window.XMLHttpRequest.prototype.open;
    window.XMLHttpRequest.prototype.open = function (method, url) {
      mark('xhr', String(method) + ' ' + String(url));
      return realOpen.apply(this, arguments);
    };
  }
  if (navigator.sendBeacon) {
    var realBeacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function (url) {
      mark('sendBeacon', url);
      return realBeacon.apply(this, arguments);
    };
  }
  if (window.WebSocket) {
    var realWS = window.WebSocket;
    window.WebSocket = function (url) {
      mark('websocket', url);
      return new realWS(url, arguments[1]);
    };
    window.WebSocket.prototype = realWS.prototype;
  }
  if (window.Worker) {
    var realWorker = window.Worker;
    window.Worker = function (url) {
      mark('worker', url);
      return new realWorker(url);
    };
    window.Worker.prototype = realWorker.prototype;
  }
  if (window.open) {
    var realOpenWindow = window.open;
    window.open = function (url) {
      mark('window.open', url);
      return realOpenWindow.apply(this, arguments);
    };
  }
  var realEval = window.eval;
  window.eval = function (source) {
    var text = String(source == null ? '' : source);
    /* page.evaluate serialises our own probes through eval; they are not payloads */
    if (text.indexOf('__tia_') < 0) {
      mark('eval', text);
    }
    return realEval(source);
  };
})();
"""

#: Builds and submits a POST form on the already loaded page, then navigates.
_SUBMIT_FORM = """
(spec) => {
  const form = document.createElement('form');
  form.method = 'POST';
  form.action = spec.action || window.location.href;
  for (const [name, value] of Object.entries(spec.fields || {})) {
    const input = document.createElement('input');
    input.type = 'hidden';
    input.name = name;
    input.value = value;
    form.appendChild(input);
  }
  document.body.appendChild(form);
  form.submit();
}
"""

_MAX_SIGNALS = 20
_MAX_BEACONS = 50
_MAX_HOOKS = 50


class BrowserUnavailable(RuntimeError):
    """Raised when Playwright or a Chrome binary is missing."""


@dataclass
class ExecutionResult:
    executed: bool
    beacons: list[str] = field(default_factory=list)
    hooks: list[dict[str, str]] = field(default_factory=list)
    dialogs: list[dict[str, str]] = field(default_factory=list)
    console: list[str] = field(default_factory=list)
    page_errors: list[str] = field(default_factory=list)
    final_url: str = ""
    duration_ms: int = 0
    screenshot_sha256: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "executed": self.executed,
            "beacons": self.beacons,
            "hooks": self.hooks,
            "dialogs": self.dialogs,
            "console": self.console,
            "page_errors": self.page_errors,
            "final_url": self.final_url,
            "duration_ms": self.duration_ms,
            "screenshot_sha256": self.screenshot_sha256,
            "error": self.error,
        }


def _hook_belongs_to_payload(
    *,
    kind: str,
    detail: str,
    at: int,
    ready_at: int,
    page_host: str,
    tag: str,
) -> bool:
    """Tell a payload's JavaScript call apart from the page's own traffic.

    A payload runs while the document loads, so "after load" alone misses it.
    A call counts when it targets another host (egress), carries the tag, or
    happens after the load event.
    """
    if kind == "eval" and detail.startswith("() =>"):
        return False
    if tag and tag in detail:
        return True
    if at >= ready_at:
        return True
    netloc = urlsplit(detail.split(" ", 1)[-1]).netloc
    return bool(netloc) and netloc != page_host


def _headless() -> bool:
    """Headless unless the operator explicitly asks for a visible window."""
    if os.environ.get("TIA_BROWSER_HEADED", "") == "1":
        # A GUI environment is required for a headed run; without DISPLAY fall back.
        return not bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return True


class BrowserExecutor:
    """Run one page in Chrome and report whether the beacon fired."""

    def __init__(
        self,
        *,
        chrome: str | None = None,
        timeout_ms: int = 15_000,
        wait_ms: int = 600,
        headless: bool | None = None,
    ) -> None:
        self.chrome = chrome or os.environ.get("TIA_CHROME", "").strip() or None
        self.timeout_ms = timeout_ms
        self.wait_ms = wait_ms
        self.headless = _headless() if headless is None else headless

    def _binary(self) -> str:
        binary = self.chrome or browser_setup.chrome_binary()
        if binary is None:
            raise BrowserUnavailable(
                "no Chrome found; run `tia-agent browser-install` or set TIA_CHROME"
            )
        return str(binary)

    async def run(
        self,
        url: str,
        *,
        cookies: dict[str, str] | None = None,
        method: str = "GET",
        fields: dict[str, str] | None = None,
        action: str | None = None,
        tag: str = "",
    ) -> ExecutionResult:
        started = time.monotonic()
        try:
            from playwright.async_api import async_playwright
        except ImportError as exc:  # pragma: no cover - optional dependency
            return ExecutionResult(
                executed=False, error=f"BROWSER_UNAVAILABLE: {exc}"
            )

        try:
            binary = self._binary()
        except BrowserUnavailable as exc:
            return ExecutionResult(executed=False, error=f"BROWSER_UNAVAILABLE: {exc}")
        beacons: list[str] = []
        hooks: list[dict[str, str]] = []
        dialogs: list[dict[str, str]] = []
        console: list[str] = []
        page_errors: list[str] = []
        final_url = url
        screenshot_sha256: str | None = None

        try:
            async with async_playwright() as playwright:
                browser = await playwright.chromium.launch(
                    executable_path=binary,
                    headless=self.headless,
                    args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
                )
                try:
                    context = await browser.new_context()
                    if cookies:
                        await context.add_cookies(
                            [{"name": name, "value": value, "url": url} for name, value in cookies.items()]
                        )
                    page = await context.new_page()
                    await page.add_init_script(BEACON_SCRIPT)

                    async def on_dialog(dialog: Any) -> None:
                        if len(dialogs) < _MAX_SIGNALS:
                            dialogs.append({"type": dialog.type, "message": dialog.message})
                        await dialog.dismiss()

                    page.on("dialog", on_dialog)
                    page.on("console", lambda msg: console.append(f"{msg.type}: {msg.text}") if len(console) < _MAX_SIGNALS else None)
                    page.on("pageerror", lambda exc: page_errors.append(str(exc)) if len(page_errors) < _MAX_SIGNALS else None)

                    await page.goto(url, wait_until="load", timeout=self.timeout_ms)
                    await page.evaluate(
                        "() => { window.__tia_ready = Math.round(performance.now()); }"
                    )
                    if method.upper() == "POST" and fields:
                        await page.evaluate(
                            _SUBMIT_FORM, {"action": action or url, "fields": fields}
                        )
                        with contextlib.suppress(Exception):
                            await page.wait_for_load_state("load", timeout=self.timeout_ms)
                    await page.wait_for_timeout(self.wait_ms)
                    final_url = page.url
                    raw = await page.evaluate("() => window.__tia_xss || []")
                    if isinstance(raw, list):
                        beacons = [str(item) for item in raw[:_MAX_BEACONS]]
                    ready_at = await page.evaluate("() => window.__tia_ready || 0")
                    raw_hooks = await page.evaluate("() => window.__tia_exec || []")
                    if isinstance(raw_hooks, list):
                        page_host = urlsplit(final_url).netloc
                        kept: list[dict[str, str]] = []
                        for item in raw_hooks:
                            if not isinstance(item, dict):
                                continue
                            kind = str(item.get("kind") or "")
                            detail = str(item.get("detail") or "")
                            at = int(item.get("at") or 0)
                            if _hook_belongs_to_payload(
                                kind=kind,
                                detail=detail,
                                at=at,
                                ready_at=int(ready_at or 0),
                                page_host=page_host,
                                tag=tag,
                            ):
                                kept.append({"kind": kind, "detail": detail[:300]})
                        hooks = kept[:_MAX_HOOKS]
                    try:
                        shot = await page.screenshot(type="png")
                        screenshot_sha256 = hashlib.sha256(shot).hexdigest()
                    except Exception:  # noqa: BLE001 - screenshots are best effort
                        screenshot_sha256 = None
                finally:
                    await browser.close()
        except BrowserUnavailable as exc:
            return ExecutionResult(executed=False, error=f"BROWSER_UNAVAILABLE: {exc}")
        except Exception as exc:  # noqa: BLE001 - a broken page is not a crash
            return ExecutionResult(
                executed=False,
                beacons=beacons,
                hooks=hooks,
                dialogs=dialogs,
                console=console,
                page_errors=page_errors,
                final_url=final_url,
                duration_ms=int((time.monotonic() - started) * 1000),
                error=f"BROWSER_ERROR: {exc}",
            )

        return ExecutionResult(
            executed=bool(beacons or dialogs or hooks),
            beacons=beacons,
            hooks=hooks,
            dialogs=dialogs,
            console=console,
            page_errors=page_errors,
            final_url=final_url,
            duration_ms=int((time.monotonic() - started) * 1000),
            screenshot_sha256=screenshot_sha256,
            error=None,
        )


async def browser_login(
    account: Account,
    *,
    timeout_ms: int = 30_000,
    chrome: str | None = None,
) -> LoginResult:
    """Log in through a real browser and return the resulting cookie jar.

    Used when the HTTP login failed several times (JavaScript challenges, WAF,
    client-side CSRF handling). The result is a ``LoginResult`` so callers can
    treat both paths identically; ``via`` is ``"browser"``.
    """

    from tia.ad.login import LoginResult

    empty = LoginResult(ok=False, reason="BROWSER_UNAVAILABLE", via="browser")
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:  # pragma: no cover - optional dependency
        empty.reason = f"BROWSER_UNAVAILABLE: {exc}"
        return empty

    try:
        binary = chrome or browser_setup.chrome_binary()
    except browser_setup.BrowserSetupError as exc:
        empty.reason = f"BROWSER_UNAVAILABLE: {exc}"
        return empty
    if binary is None:
        return empty

    headless = _headless()
    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(
                executable_path=str(binary),
                headless=headless,
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
            )
            try:
                context = await browser.new_context()
                page = await context.new_page()
                await page.goto(account.login_url, wait_until="load", timeout=timeout_ms)

                password = page.locator('input[type="password"]:visible')
                if await password.count() == 0:
                    return LoginResult(
                        ok=False,
                        final_url=page.url,
                        reason="NO_LOGIN_FORM",
                        via="browser",
                    )
                username = page.locator(
                    'input[type="text"]:visible, input[type="email"]:visible,'
                    ' input:not([type]):visible'
                ).first
                if await username.count() == 0:
                    return LoginResult(
                        ok=False,
                        final_url=page.url,
                        reason="NO_USERNAME_FIELD",
                        via="browser",
                    )
                await username.fill(account.username)
                await password.first.fill(account.password)

                submit = page.locator(
                    'button[type="submit"]:visible, input[type="submit"]:visible,'
                    ' button:visible'
                ).first
                clicked = False
                if await submit.count() > 0:
                    try:
                        await submit.click(timeout=5_000)
                        clicked = True
                    except Exception:  # noqa: BLE001 - fall back to Enter
                        clicked = False
                if not clicked or page.url == account.login_url:
                    # The click did nothing (or only re-rendered the form): submit by keyboard.
                    await password.first.press("Enter")
                with contextlib.suppress(Exception):
                    await page.wait_for_load_state("load", timeout=timeout_ms)
                await page.wait_for_timeout(1_000)

                body = await page.content()
                still_login = await page.locator('input[type="password"]').count() > 0
                ok = "logout" in body.lower() or not still_login
                cookies = {
                    item["name"]: item["value"] for item in await context.cookies()
                }
                return LoginResult(
                    ok=ok,
                    status=0,
                    final_url=page.url,
                    reason="LOGGED_IN" if ok else "LOGIN_REJECTED",
                    cookies=cookies,
                    form_action=account.login_url,
                    fields=[],
                    via="browser",
                )
            finally:
                await browser.close()
    except Exception as exc:  # noqa: BLE001 - a broken page is not a crash
        return LoginResult(ok=False, reason=f"BROWSER_ERROR: {exc}", via="browser")
