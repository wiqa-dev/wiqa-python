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
import re
import logging
import sys
from collections import deque
from typing import Any, Awaitable, Callable, Iterable, Mapping
from urllib.parse import parse_qsl

from . import context
from .allow import UNREAD
from .core import DEFAULT_BAN_MINUTES, DEFAULT_LOGIN_MINUTES, DEFAULT_MAX_BODY, MODES, RequestState, Engine, install_guards
from .detect import MAX_DEPTH, MAX_NODES, Finding, REQUEST_MARKERS
from .upload_guard import DEFAULT_MAX_UPLOAD, FormScan
from .response_guard import MAX_INSPECTED_ERROR_BODY, is_login_attempt, login_accounts, login_mark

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
        login_limit: int | None = None,
        login_minutes: float = DEFAULT_LOGIN_MINUTES,
        hide_errors: bool = True,
        trusted_proxies: int = 1,
        max_upload: int = DEFAULT_MAX_UPLOAD,
        cross_site: str = "log",
        trusted_origins: Iterable[str] | None = None,
        events_file: str | None = None,
        bans_file: str | None = None,
        redirect_hosts: Iterable[str] | None = None,
        mass_assignment: str = "log",
        internal_hosts: Iterable[str] | None = None,
        html_fields: Mapping[str, Iterable[str]] | None = None,
        paths: Mapping[str, str | Iterable[str]] | None = None,
        hide_paths: Iterable[str] | None = None,
    ) -> None:
        self.app = app
        self.engine = Engine(mode, max_body, logger, on_finding, guard_queries, block_message,
                             ban_after, ban_minutes, ban_message, client_ip_header,
                             login_limit, login_minutes, hide_errors, trusted_proxies,
                             max_upload, cross_site, trusted_origins, events_file, bans_file,
                             redirect_hosts, mass_assignment, internal_hosts, html_fields, paths, hide_paths)

    @property
    def mode(self) -> str:
        return self.engine.mode

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        engine = self.engine.at(path)
        headers = _headers(scope)
        peer = (scope.get("client") or (None,))[0]
        engine.check_proxy_setup(headers, peer)
        ip = engine.client_ip(headers, peer)
        ref = RequestState(engine, path, ip)

        seconds_left = engine.ban_seconds_left(ip)
        if seconds_left:
            await _send(send, *engine.banned_response(seconds_left, ref))
            return

        raw_query = scope.get("query_string", b"").decode("utf-8", errors="replace")
        query_pairs = QueryPairs(raw_query)
        safe_query = query_pairs.safe
        cross = engine.cross_site_check(scope.get("method", "GET"), headers, path, ip, ref) if scope.get("method", "GET").upper() in ("POST", "PUT", "PATCH", "DELETE") else None
        if cross is not None:
            engine.report(cross, path, ip, ref)
            engine.record_attack(ip, path, ref)
            await _send(send, *engine.blocked_response(cross, ref))
            return

        receive, body, form_pairs, form, too_large = await _buffer_body(scope, receive, engine.max_body,
                                                                        engine.max_upload, ref)
        login_attempt = engine.logins.enabled and is_login_attempt(body, form_pairs)
        accounts = login_accounts(body, form_pairs) if login_attempt else []
        mark = login_mark(body, form_pairs, accounts) if login_attempt else ""
        locked = engine.login_locked_seconds(ip, path, login_attempt, accounts)
        if locked:
            await _send(send, *engine.login_locked_response(locked, ref))
            return

        findings = engine.scan_request(query_pairs, body, form_pairs, path, safe_query, ref.safe_body, ref.flat_body) + (form.findings if form else [])
        if too_large:
            findings.append(Finding("oversized-input", "body", "too-large"))
        findings = engine.refused(findings, path, ip, ref)
        for finding in findings:
            engine.report(finding, path, ip, ref)
        if findings and engine.mode == "block":
            engine.record_attack(ip, path, ref)
            await _send(send, *engine.blocked_response(findings[0], ref))
            return

        ref.attacked = bool(findings)
        inputs: context.RequestInputs | None = None
        token = None
        if engine.guard_queries:
            inputs = engine.collect(query_pairs, body, form_pairs, path, scope.get("headers", []))

            oversized = engine.prepare(inputs, ref.report, path, ip, ref)
            if oversized is not None and engine.mode == "block":
                engine.record_attack(ip, path, ref)
                await _send(send, *engine.blocked_response(oversized, ref))
                return
            token = context.activate(inputs)
            if form is not None:
                form.inputs = inputs
                inputs.unread = any(f.detail in UNREAD or f.kind == "oversized-input" for f in form.findings)

        response = _Response(send, engine, scope, headers, path, ip, ref, inputs)
        try:
            await self.app(scope, receive, response.send)
            await response.flush()
        except context.WiqaBlocked as blocked:
            if response.replaced:
                return
            if response.started:
                raise
            await _send(send, *engine.blocked_response(blocked.finding, ref))
        except Exception:
            # the refusal came up inside another error: a task group (httpx's async client connects in one) wraps it
            if inputs is not None and inputs.blocked is not None and not response.started:
                engine.logger.debug("wiqa: a refused request ended in this error", exc_info=True)
                if not response.replaced:
                    await _send(send, *engine.blocked_response(inputs.blocked, ref))
                return
            # Starlette/FastAPI with debug=True render the traceback page outside every middleware, where
            # Wiqa never sees it. Answer first with a plain 500; the error still goes up to be logged.
            app = scope.get("app")
            if not response.started and getattr(app, "debug", False) is True:
                engine.debug_traceback(path, ip, ref)
                if engine.mode == "block" and engine.hide_errors and "error-leak" not in engine.eased_on(path):
                    await _send(send, *engine.error_response(ref))
            raise
        finally:
            if token is not None:
                context.deactivate(token)
            if ref.attacked:
                engine.record_attack(ip, path, ref)
            if login_attempt:
                crashed = isinstance(sys.exc_info()[1], Exception)  # the server answers 500
                engine.record_login(ip, path, response.status or (500 if crashed else 0), ref, accounts, mark)


class _Response:
    __slots__ = ("_send", "engine", "scope", "headers", "path", "ip", "ref", "inputs",
                 "status", "started", "replaced", "_held", "_chunks", "_size")

    """Wraps the app's send(): replaces swallowed blocks and leaky 5xx pages, notes status and settings."""

    def __init__(self, send: Send, engine: Engine, scope: Scope, headers: dict[str, str], path: str,
                 ip: str | None, ref: str, inputs: context.RequestInputs | None) -> None:
        self._send, self.engine, self.scope, self.headers = send, engine, scope, headers
        self.path, self.ip, self.ref, self.inputs = path, ip, ref, inputs
        self.status = 0
        self.started = False
        self.replaced = False
        self._held: Message | None = None  # start of a 5xx response, until its body is inspected
        self._chunks: list[Message] = []
        self._size = 0

    async def send(self, message: Message) -> None:
        if self.replaced:
            return  # drop the rest of the app's own response
        kind = message["type"]
        if kind == "http.response.start":
            await self._start(message)
        elif kind == "http.response.body" and self._held is not None:
            await self._hold_body(message)
        else:
            await self._send(message)

    async def _start(self, message: Message) -> None:
        if self.inputs is not None and self.inputs.blocked is not None:
            # a guard blocked a query, but the app caught WiqaBlocked and answered anyway (often 500)
            self.replaced = True
            await _send(self._send, *self.engine.blocked_response(self.inputs.blocked, self.ref))
            return
        location, warnings = self.engine.response_facts(message.get("headers", ()), self.scope.get("scheme", "http"), self.headers)
        if location is not None and self.inputs is not None and self.engine.redirect_blocked(location, self.inputs):
            self.replaced = True
            await _send(self._send, *self.engine.blocked_response(self.inputs.blocked, self.ref))
            return
        self.status = int(message.get("status", 0))
        self.started = True
        self.engine.check_settings([], False, self.scope.get("app"), self.path, warnings)
        if self.status >= 500:
            self._held = message
            return
        await self._send(message)

    async def flush(self) -> None:
        """The app returned while a 5xx start was still held (no body was sent)."""
        if self._held is not None and not self.replaced:
            held, chunks = self._held, self._chunks
            self._held, self._chunks = None, []
            await self._send(held)
            for chunk in chunks:
                await self._send(chunk)

    async def _hold_body(self, message: Message) -> None:
        self._chunks.append(message)
        self._size += len(message.get("body", b""))
        if message.get("more_body", False) and self._size <= MAX_INSPECTED_ERROR_BODY:
            return
        body = b"".join(m.get("body", b"") for m in self._chunks)
        held, chunks = self._held, self._chunks
        self._held, self._chunks = None, []
        if self.engine.leaked_error(body, self.path, self.ip, self.ref):
            self.replaced = True
            await _send(self._send, *self.engine.error_response(self.ref))
            return
        await self._send(held)
        for chunk in chunks:
            await self._send(chunk)


def _headers(scope: Scope) -> dict[str, str]:
    return {name.decode("latin-1").lower(): value.decode("latin-1") for name, value in scope.get("headers", [])}


def _query_pairs(scope: Scope) -> list[tuple[str, str]]:
    raw = scope.get("query_string", b"").decode("utf-8", errors="replace")
    return parse_qsl(raw, keep_blank_values=True)


def _content_type(scope: Scope) -> bytes:
    """The Content-Type as sent: the multipart boundary in it is case-sensitive."""
    for name, value in scope.get("headers", []):
        if name.lower() == b"content-type":
            return value
    return b""


async def _buffer_body(scope: Scope, receive: Receive, max_body: int, max_upload: int = DEFAULT_MAX_UPLOAD, state=None,
                       ) -> tuple[Receive, Any, list[tuple[str, str]], FormScan | None, bool]:
    """Read the body once, then hand the app a receive() that replays it.

    Returns (receive, body, form_pairs, form, too_large). body is the parsed JSON, or the text of any
    other body (text/plain, XML, a missing content type: apps json.loads those too), or None.
    A JSON or form body over max_body is not judged and too_large is True (see refuses_big); another body over
    max_body is passed on without being judged. What a multipart body holds beyond max_upload is judged
    piece by piece as the app receives it.
    """
    content_type = _content_type(scope)
    lowered = content_type.lower()
    is_json = b"json" in lowered
    is_form = b"application/x-www-form-urlencoded" in lowered
    is_multipart = b"multipart/form-data" in lowered
    limit = max_upload if is_multipart else max_body
    form = FormScan.start(content_type.decode("latin-1")) if is_multipart else None

    messages: list[Message] = []
    size = 0
    more = True
    while more:
        message = await receive()
        messages.append(message)
        if message["type"] != "http.request":
            break
        piece = message.get("body", b"")
        size += len(piece)
        more = message.get("more_body", False)
        if form is not None:
            form.feed(piece, last=not more)
            if form.findings:
                break  # already refused in block mode; in monitor mode the rest is judged as the app reads it
        if size > limit:
            break  # too big to hold: the app gets the rest straight from the client

    parsed: Any = None
    form_pairs: list[tuple[str, str]] = form.fields if form is not None else []
    too_large = size > limit and not is_multipart and refuses_big(
        content_type.decode("latin-1"), b"".join(m.get("body", b"")[:HEAD] for m in messages))
    if state is not None:
        state.unread = size > 0 and form is None and (size > limit or is_multipart)
    if size <= limit and not more and not is_multipart:
        raw = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.request")
        parsed, form_pairs = _parse(raw, is_json, is_form, state)

    return _Replay(messages, receive, form), parsed, form_pairs, form, too_large


class _Replay:
    __slots__ = ("pending", "receive", "form")

    def __init__(self, messages, receive, form):
        self.pending = deque(messages)  # each is let go once the app has read it
        self.receive, self.form = receive, form

    async def __call__(self):
        if self.pending:
            return self.pending.popleft()
        message = await self.receive()
        if self.form is not None and message["type"] == "http.request":
            self.form.feed(message.get("body", b""), last=not message.get("more_body", False))
        return message


HEAD = 65_536  # of a big body, looked at to tell one JSON document from anything else
_JSON_LINES = re.compile(r"ndjson|json-?lines|json-seq")


def refuses_big(content_type: str, head: bytes) -> bool:
    """A body over max_body: forms, and JSON whatever the header calls it (apps parse it anyway), are not let through
    unread, because padding must never hide a payload. A big CSV, XML or NDJSON file is an ordinary import."""
    kind = content_type.lower()
    if "application/x-www-form-urlencoded" in kind or ("json" in kind and not _JSON_LINES.search(kind)):
        return True
    text = head[:HEAD].decode("utf-8", "replace").lstrip("\ufeff").lstrip()
    if not text:
        return bool(head)
    if text[0] not in "{[":
        return False
    line, _, rest = text.partition("\n")
    if not rest.strip():
        return True
    try:
        json.loads(line)
    except (ValueError, RecursionError):
        return True
    return False  # a line that is JSON by itself is one of many


# Quotes are consumed whole. No escape can introduce a marker inside a JSON string, and no part of a letter that is not ASCII
# is one (a zero byte is UTF-16, where that is not so).
_SAFE_RUN = re.compile(rb'(?:[^"\\($<&%]+|"[^"\\($<:&%\x00]*"){0,1000}')


def _is_safe_json(raw: bytes) -> bool:
    """In runs: the regex engine remembers every repetition, which for one big body is hundreds of megabytes."""
    position = 0
    while position < len(raw):
        end = _SAFE_RUN.match(raw, position).end()
        if end == position:
            return False
        position = end
    return True


_MAX_SMALL_QUERY = 2_048


_SMALL_QUERY = re.compile(r"(?:[A-Za-z0-9_]{0,7}(?:=[A-Za-z0-9_]{0,7})?&)*[A-Za-z0-9_]{0,7}(?:=[A-Za-z0-9_]{0,7})?\Z")


class QueryPairs:
    __slots__ = ("raw", "small", "safe", "_pairs")

    def __init__(self, raw):
        self.raw = raw
        self.small = len(raw) <= _MAX_SMALL_QUERY and _SMALL_QUERY.fullmatch(raw) is not None
        self.safe = self.small or REQUEST_MARKERS.search(raw) is None
        self._pairs = None

    def __iter__(self):
        if self._pairs is None:
            self._pairs = parse_pairs(self.raw)
        return iter(self._pairs)


def parse_pairs(raw):
    if "%" in raw or "+" in raw:
        return parse_qsl(raw, keep_blank_values=True)
    return [(key, value) for part in raw.split("&") if part for key, _, value in (part.partition("="),)]


def _parse(raw: bytes, is_json: bool, is_form: bool, state=None) -> tuple[Any, list[tuple[str, str]]]:
    """(json_or_text, form_pairs) for one body that is not multipart. Shared with the WSGI middleware."""
    if not raw:
        return None, []
    if is_form:
        return None, parse_pairs(raw.decode("utf-8", errors="replace"))
    if is_json:
        if state is not None:
            state.safe_body = _is_safe_json(raw)
            state.flat_body = state.safe_body and len(raw) < MAX_NODES and raw.count(b"{") + raw.count(b"[") < MAX_DEPTH
        try:
            return json.loads(raw), []
        except (ValueError, UnicodeDecodeError, RecursionError):
            pass  # invalid JSON is the app's problem to reject; its text is still tracked below
    try:
        return raw.decode("utf-8"), []
    except UnicodeDecodeError:
        return None, []  # binary data: not text the app can put into a query


async def _send(send: Send, status: int, headers: list[tuple[str, str]], body: bytes) -> None:
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [(k.encode("latin-1"), v.encode("latin-1")) for k, v in headers],
    })
    await send({"type": "http.response.body", "body": body})
