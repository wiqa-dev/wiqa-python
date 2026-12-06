"""ASGI middleware that scans each request and either logs (monitor) or rejects (block) attacks.

Usage (FastAPI / Starlette):
    from wiqa import WiqaMiddleware
    app.add_middleware(WiqaMiddleware, mode="monitor")   # or "block"

Two layers:
  * Request level: JSON and form bodies plus the query string are scanned for NoSQL operators,
    ReDoS patterns and XSS markup before the app sees them.
  * Query level (guard_queries=True, the default): pymongo/Motor and SQLAlchemy are patched so every
    query is checked against what this request sent. This catches injections that only exist once the
    app builds the query (SQL f-strings, user dicts passed into filters) and stays silent for apps that
    build queries safely.

Raw user values are never logged: only the kind, location, operator/class and request path.
"""
from __future__ import annotations

import json
import logging
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qsl

from . import context, mongo_guard, sql_guard
from .detect import Finding, scan_form, scan_json, scan_query
from .messages import explain

Scope = dict[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

MODES = ("monitor", "block")
DEFAULT_MAX_BODY = 1_000_000
BLOCK_STATUS = 403


def install_guards() -> list[str]:
    """Patch the database drivers that are installed. Idempotent; returns what was newly patched."""
    return mongo_guard.install() + sql_guard.install()


class WiqaMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        mode: str = "monitor",
        max_body: int = DEFAULT_MAX_BODY,
        logger: logging.Logger | None = None,
        on_finding: Callable[[Finding, str], None] | None = None,
        guard_queries: bool = True,
    ) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}, got {mode!r}")
        self.app = app
        self.mode = mode
        self.max_body = max_body
        self.logger = logger or logging.getLogger("wiqa")
        self.on_finding = on_finding
        self.guard_queries = guard_queries
        if guard_queries:
            install_guards()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        query_pairs = _query_pairs(scope)
        receive, body, form_pairs = await _buffer_body(scope, receive, self.max_body)

        findings = scan_query(query_pairs)
        if body is not None:
            findings.extend(scan_json(body))
        findings.extend(scan_form(form_pairs))
        for finding in findings:
            self._report(finding, path)
        if findings and self.mode == "block":
            await _send_blocked(send, findings[0])
            return

        if not self.guard_queries:
            await self.app(scope, receive, send)
            return

        inputs = context.collect(query_pairs, body, form_pairs, path, scope.get("headers", []))
        inputs.mode = self.mode
        inputs.report = lambda finding: self._report(finding, path)
        token = context.activate(inputs)
        started = False

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        except context.WiqaBlocked as blocked:
            if started:
                raise
            await _send_blocked(send, blocked.finding)
        finally:
            context.deactivate(token)

    def _report(self, finding: Finding, path: str) -> None:
        text = explain(finding)
        self.logger.warning(
            "wiqa %s %s %s %s op=%s | %s | الحل: %s",
            self.mode, finding.kind, path, finding.location, finding.detail, text["ar"], text["fix_ar"],
        )
        if self.on_finding is not None:
            self.on_finding(finding, path)


def _query_pairs(scope: Scope) -> list[tuple[str, str]]:
    raw = scope.get("query_string", b"").decode("utf-8", errors="replace")
    return parse_qsl(raw, keep_blank_values=True)


def _content_type(scope: Scope) -> bytes:
    for name, value in scope.get("headers", []):
        if name.lower() == b"content-type":
            return value.lower()
    return b""


async def _buffer_body(scope: Scope, receive: Receive, max_body: int) -> tuple[Receive, Any, list[tuple[str, str]]]:
    """Read a JSON or form body once, then hand the app a receive() that replays it.

    Returns (receive, parsed_json_or_None, form_pairs). Other content types are not read at all.
    """
    content_type = _content_type(scope)
    is_json = b"json" in content_type
    is_form = b"application/x-www-form-urlencoded" in content_type
    if not (is_json or is_form):
        return receive, None, []

    messages: list[Message] = []
    size = 0
    more = True
    while more:
        message = await receive()
        messages.append(message)
        if message["type"] != "http.request":
            break
        size += len(message.get("body", b""))
        more = message.get("more_body", False)

    parsed: Any = None
    form_pairs: list[tuple[str, str]] = []
    if size <= max_body:
        raw = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.request")
        if is_json:
            try:
                parsed = json.loads(raw) if raw else None
            except (ValueError, UnicodeDecodeError):
                parsed = None  # invalid JSON is the app's problem to reject, not ours
        else:
            form_pairs = parse_qsl(raw.decode("utf-8", errors="replace"), keep_blank_values=True)

    pending = list(messages)

    async def replay() -> Message:
        if pending:
            return pending.pop(0)
        return await receive()

    return replay, parsed, form_pairs


async def _send_blocked(send: Send, finding: Finding) -> None:
    text = explain(finding)
    payload = json.dumps(
        {"error": "blocked_by_wiqa", "kind": finding.kind, "message_ar": text["ar"], "message_en": text["en"]},
        ensure_ascii=False,
    ).encode("utf-8")
    await send({
        "type": "http.response.start",
        "status": BLOCK_STATUS,
        "headers": [(b"content-type", b"application/json; charset=utf-8"),
                    (b"content-length", str(len(payload)).encode())],
    })
    await send({"type": "http.response.body", "body": payload})
