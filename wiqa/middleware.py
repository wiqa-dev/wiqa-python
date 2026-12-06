"""ASGI middleware that scans each request and either logs (monitor) or rejects (block) injection attempts.

Usage (FastAPI / Starlette):
    from wiqa import WiqaMiddleware
    app.add_middleware(WiqaMiddleware, mode="monitor")   # or "block"

Only JSON bodies are buffered and scanned; uploads and other content types pass through untouched.
Raw user values are never logged: only the location, operator name and request path.
"""
from __future__ import annotations

import json
import logging
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qsl

from .detect import Finding, scan_json, scan_query
from .messages import explain

Scope = dict[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

MODES = ("monitor", "block")
DEFAULT_MAX_BODY = 1_000_000
BLOCK_STATUS = 403


class WiqaMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        mode: str = "monitor",
        max_body: int = DEFAULT_MAX_BODY,
        logger: logging.Logger | None = None,
        on_finding: Callable[[Finding, str], None] | None = None,
    ) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}, got {mode!r}")
        self.app = app
        self.mode = mode
        self.max_body = max_body
        self.logger = logger or logging.getLogger("wiqa")
        self.on_finding = on_finding

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        findings = scan_query(_query_pairs(scope))
        receive, body = await _buffer_json_body(scope, receive, self.max_body)
        if body is not None:
            findings.extend(scan_json(body))

        if not findings:
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        for finding in findings:
            self._report(finding, path)

        if self.mode == "block":
            await _send_blocked(send, findings[0])
            return
        await self.app(scope, receive, send)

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


def _is_json(scope: Scope) -> bool:
    for name, value in scope.get("headers", []):
        if name.lower() == b"content-type":
            return b"json" in value.lower()
    return False


async def _buffer_json_body(scope: Scope, receive: Receive, max_body: int) -> tuple[Receive, Any]:
    """Read a JSON body once, then hand the app a receive() that replays it."""
    if not _is_json(scope):
        return receive, None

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
    if size <= max_body:
        raw = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.request")
        try:
            parsed = json.loads(raw) if raw else None
        except (ValueError, UnicodeDecodeError):
            parsed = None  # invalid JSON is the app's problem to reject, not ours

    pending = list(messages)

    async def replay() -> Message:
        if pending:
            return pending.pop(0)
        return await receive()

    return replay, parsed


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
