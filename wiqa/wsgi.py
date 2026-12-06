"""WSGI middleware: Flask, Django (WSGI), Bottle, Falcon, Pyramid and any other WSGI app.

Usage (Flask):
    from wiqa import WiqaWSGIMiddleware
    app.wsgi_app = WiqaWSGIMiddleware(app.wsgi_app, mode="monitor")   # or "block"

Usage (Django, wsgi.py):
    application = WiqaWSGIMiddleware(get_wsgi_application(), mode="monitor")

Same options and same decisions as the ASGI WiqaMiddleware: both call core.Engine.

Flask and Django turn exceptions into a 500 page before they reach us, so a database guard that
blocks a query is noticed through RequestInputs.blocked: the app's response is held until the app
returns, then replaced with the 403. Streaming responses whose queries run while the body is being
iterated are not guarded at the query level (the request-level scan still applies).
"""
from __future__ import annotations

import io
import json
import logging
from typing import Any, Callable, Iterable
from urllib.parse import parse_qsl

from . import context
from .core import DEFAULT_BAN_MINUTES, DEFAULT_MAX_BODY, Engine
from .detect import Finding

__all__ = ["WiqaWSGIMiddleware"]

Environ = dict[str, Any]
StartResponse = Callable[..., Callable[[bytes], Any]]
WSGIApp = Callable[[Environ, StartResponse], Iterable[bytes]]

_STATUS_TEXT = {403: "403 Forbidden"}


class WiqaWSGIMiddleware:
    def __init__(
        self,
        app: WSGIApp,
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

    def __call__(self, environ: Environ, start_response: StartResponse) -> Iterable[bytes]:
        engine = self.engine
        path = _text(environ.get("PATH_INFO", ""))
        headers = _headers(environ)
        peer = environ.get("REMOTE_ADDR")
        engine.check_proxy_setup(headers, peer)
        ip = engine.client_ip(headers, peer)
        ref = engine.new_reference()

        seconds_left = engine.ban_seconds_left(ip)
        if seconds_left:
            return _respond(start_response, *engine.banned_response(seconds_left, ref))

        query_pairs = parse_qsl(_text(environ.get("QUERY_STRING", "")), keep_blank_values=True)
        body, form_pairs = _buffer_body(environ, engine.max_body)

        findings = engine.scan_request(query_pairs, body, form_pairs)
        for finding in findings:
            engine.report(finding, path, ip, ref)
        if findings and engine.mode == "block":
            engine.record_attack(ip, path, ref)
            return _respond(start_response, *engine.blocked_response(findings[0], ref))

        if not engine.guard_queries:
            try:
                return self.app(environ, start_response)
            finally:
                if findings:
                    engine.record_attack(ip, path, ref)

        attacked = bool(findings)
        raw_headers = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()]
        inputs = context.collect(query_pairs, body, form_pairs, path, raw_headers)
        inputs.mode = engine.mode

        def report(finding: Finding) -> None:
            nonlocal attacked
            attacked = True
            engine.report(finding, path, ip, ref)

        inputs.report = report
        held = _HeldResponse(start_response)
        token = context.activate(inputs)
        try:
            try:
                result = self.app(environ, held.start_response)
            except context.WiqaBlocked as blocked:
                if held.sent:
                    raise
                return _respond(start_response, *engine.blocked_response(blocked.finding, ref))
            if inputs.blocked is not None and not held.sent:
                _close(result)  # drop the app's own (usually 500) answer
                return _respond(start_response, *engine.blocked_response(inputs.blocked, ref))
            held.release()
            return result
        finally:
            context.deactivate(token)
            if attacked:
                engine.record_attack(ip, path, ref)


class _HeldResponse:
    """Delays the app's start_response until we know the request was not blocked."""

    def __init__(self, start_response: StartResponse) -> None:
        self._start_response = start_response
        self._args: tuple | None = None
        self._passthrough = False  # the app starts its response lazily, during iteration
        self.sent = False

    def start_response(self, status: str, headers: list, exc_info: Any = None) -> Callable[[bytes], Any]:
        if self._passthrough:
            self.sent = True
            return self._start_response(status, headers, exc_info) if exc_info else self._start_response(status, headers)
        if exc_info is not None and self.sent:
            raise exc_info[1].with_traceback(exc_info[2])
        self._args = (status, headers, exc_info)
        return self._write

    def _write(self, data: bytes) -> Any:
        # legacy write(): the app is streaming before returning, so we can no longer replace it
        return self.release()(data)

    def release(self) -> Callable[[bytes], Any]:
        if self._args is None:
            self._passthrough = True
            return lambda data: None
        if self.sent:
            return lambda data: None
        self.sent = True
        status, headers, exc_info = self._args
        return self._start_response(status, headers, exc_info) if exc_info else self._start_response(status, headers)


def _headers(environ: Environ) -> dict[str, str]:
    headers = {key[5:].replace("_", "-").lower(): value for key, value in environ.items()
               if key.startswith("HTTP_") and isinstance(value, str)}
    if environ.get("CONTENT_TYPE"):
        headers["content-type"] = environ["CONTENT_TYPE"]
    return headers


def _text(value: str) -> str:
    # PEP 3333 hands us latin-1 decoded strings; real text is usually UTF-8
    try:
        return value.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return value


def _buffer_body(environ: Environ, max_body: int) -> tuple[Any, list[tuple[str, str]]]:
    """Read a JSON or form body once and put it back as a fresh stream for the app."""
    content_type = environ.get("CONTENT_TYPE", "").lower()
    is_json = "json" in content_type
    is_form = "application/x-www-form-urlencoded" in content_type
    if not (is_json or is_form):
        return None, []
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        return None, []
    if length <= 0 or length > max_body:
        return None, []

    raw = environ["wsgi.input"].read(length)
    environ["wsgi.input"] = io.BytesIO(raw)
    environ["CONTENT_LENGTH"] = str(len(raw))
    if is_json:
        try:
            return json.loads(raw), []
        except (ValueError, UnicodeDecodeError):
            return None, []  # invalid JSON is the app's problem to reject, not ours
    return None, parse_qsl(raw.decode("utf-8", errors="replace"), keep_blank_values=True)


def _respond(start_response: StartResponse, status: int, headers: list[tuple[str, str]],
             body: bytes) -> list[bytes]:
    start_response(_STATUS_TEXT.get(status, str(status)), headers)
    return [body]


def _close(result: Iterable[bytes]) -> None:
    close = getattr(result, "close", None)
    if close is not None:
        close()
