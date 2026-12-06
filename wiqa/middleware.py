"""ASGI middleware: FastAPI, Starlette, Litestar, Quart, Django (ASGI) and any other ASGI app.

Usage (FastAPI):
    from wiqa import WiqaMiddleware
    app.add_middleware(WiqaMiddleware, mode="monitor")   # or "block"

Any ASGI app:
    app = WiqaMiddleware(app, mode="block")

Two layers:
  * Request level: JSON and form bodies plus the query string are scanned for NoSQL operators,
    ReDoS patterns and XSS markup before the app sees them.
  * Query level (guard_queries=True, the default): pymongo/Motor, SQLAlchemy and the Django ORM are
    patched so every query is checked against what this request sent.

Raw user values are never logged: only the kind, location, operator/class, client address and path.
"""
from __future__ import annotations

import json
import logging
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qsl

from . import context
from .core import DEFAULT_BAN_MINUTES, DEFAULT_MAX_BODY, MODES, Engine, install_guards
from .detect import Finding

Scope = dict[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

__all__ = ["WiqaMiddleware", "install_guards", "MODES"]


class WiqaMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        mode: str = "monitor",
        max_body: int = DEFAULT_MAX_BODY,
        logger: logging.Logger | None = None,
        on_finding: Callable[[Finding, str], None] | None = None,
        guard_queries: bool = True,
        block_message: str | None = None,
        ban_after: int | None = None,
        ban_minutes: float = DEFAULT_BAN_MINUTES,
        ban_message: str | None = None,
        client_ip_header: str | None = None,
    ) -> None:
        self.app = app
        self.engine = Engine(mode, max_body, logger, on_finding, guard_queries, block_message,
                             ban_after, ban_minutes, ban_message, client_ip_header)

    @property
    def mode(self) -> str:
        return self.engine.mode

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        engine = self.engine
        path = scope.get("path", "")
        headers = _headers(scope)
        peer = (scope.get("client") or (None,))[0]
        engine.check_proxy_setup(headers, peer)
        ip = engine.client_ip(headers, peer)
        ref = engine.new_reference()

        seconds_left = engine.ban_seconds_left(ip)
        if seconds_left:
            await _send(send, *engine.banned_response(seconds_left, ref))
            return

        query_pairs = _query_pairs(scope)
        receive, body, form_pairs = await _buffer_body(scope, receive, engine.max_body)

        findings = engine.scan_request(query_pairs, body, form_pairs)
        for finding in findings:
            engine.report(finding, path, ip, ref)
        if findings and engine.mode == "block":
            engine.record_attack(ip, path, ref)
            await _send(send, *engine.blocked_response(findings[0], ref))
            return

        if not engine.guard_queries:
            try:
                await self.app(scope, receive, send)
            finally:
                if findings:
                    engine.record_attack(ip, path, ref)
            return

        attacked = bool(findings)
        inputs = context.collect(query_pairs, body, form_pairs, path, scope.get("headers", []))
        inputs.mode = engine.mode

        def report(finding: Finding) -> None:
            nonlocal attacked
            attacked = True
            engine.report(finding, path, ip, ref)

        inputs.report = report
        token = context.activate(inputs)
        started = False
        replaced = False

        async def guarded_send(message: Message) -> None:
            nonlocal started, replaced
            if replaced:
                return  # drop the rest of the app's own (error) response
            if message["type"] == "http.response.start":
                if inputs.blocked is not None:
                    # a guard blocked a query, but the app caught WiqaBlocked and answered anyway (often 500)
                    replaced = True
                    await _send(send, *engine.blocked_response(inputs.blocked, ref))
                    return
                started = True
            await send(message)

        try:
            await self.app(scope, receive, guarded_send)
        except context.WiqaBlocked as blocked:
            if replaced:
                return
            if started:
                raise
            await _send(send, *engine.blocked_response(blocked.finding, ref))
        finally:
            context.deactivate(token)
            if attacked:
                engine.record_attack(ip, path, ref)


def _headers(scope: Scope) -> dict[str, str]:
    return {name.decode("latin-1").lower(): value.decode("latin-1") for name, value in scope.get("headers", [])}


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


async def _send(send: Send, status: int, headers: list[tuple[str, str]], body: bytes) -> None:
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [(k.encode("latin-1"), v.encode("latin-1")) for k, v in headers],
    })
    await send({"type": "http.response.body", "body": body})
