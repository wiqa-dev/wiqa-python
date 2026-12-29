"""WSGI middleware: Flask, Django (WSGI), Bottle, Falcon, Pyramid and any other WSGI app.

Usage (Flask):
    from wiqa import WiqaWSGIMiddleware
    app.wsgi_app = WiqaWSGIMiddleware(app.wsgi_app, mode="monitor")   # or "block"

Usage (Django, wsgi.py):
    application = WiqaWSGIMiddleware(get_wsgi_application(), mode="monitor")

Same options and same decisions as the ASGI WiqaMiddleware: both call core.Engine.

Flask and Django turn exceptions into a 500 page before they reach us, so a database guard that
blocks a query is noticed through RequestInputs.blocked: the app's response is held until the app
returns, then replaced with the 403. An answer made while it is being sent (a generator) is guarded piece by piece:
its status waits for the first piece, so a refusal up to there is a 403; after it, the refused call does not run and
the app's generator gets the error.
"""
from __future__ import annotations

import io
import json
import logging
import sys
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import parse_qsl

from . import context
from .allow import UNREAD
from .core import DEFAULT_BAN_MINUTES, DEFAULT_LOGIN_MINUTES, DEFAULT_MAX_BODY, RequestState, Engine
from .detect import Finding
from .middleware import QueryPairs
from .upload_guard import DEFAULT_MAX_UPLOAD, FormScan
from .response_guard import MAX_INSPECTED_ERROR_BODY, is_login_attempt, login_accounts, login_mark

__all__ = ["WiqaWSGIMiddleware"]

Environ = dict[str, Any]
StartResponse = Callable[..., Callable[[bytes], Any]]
WSGIApp = Callable[[Environ, StartResponse], Iterable[bytes]]

_STATUS_TEXT = {403: "403 Forbidden", 429: "429 Too Many Requests", 500: "500 Internal Server Error"}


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

    def __call__(self, environ: Environ, start_response: StartResponse) -> Iterable[bytes]:
        path = _text(environ.get("PATH_INFO", ""))
        engine = self.engine.at(path)
        headers = _headers(environ)
        peer = environ.get("REMOTE_ADDR")
        engine.check_proxy_setup(headers, peer)
        ip = engine.client_ip(headers, peer)
        ref = RequestState(engine, path, ip)

        seconds_left = engine.ban_seconds_left(ip)
        if seconds_left:
            return _respond(start_response, *engine.banned_response(seconds_left, ref))

        raw_query = _text(environ.get("QUERY_STRING", ""))
        query_pairs = QueryPairs(raw_query)
        safe_query = query_pairs.safe
        cross = engine.cross_site_check(environ.get("REQUEST_METHOD", "GET"), headers, path, ip, ref) if environ.get("REQUEST_METHOD", "GET").upper() in ("POST", "PUT", "PATCH", "DELETE") else None
        if cross is not None:
            engine.report(cross, path, ip, ref)
            engine.record_attack(ip, path, ref)
            return _respond(start_response, *engine.blocked_response(cross, ref))

        body, form_pairs, form, too_large = _buffer_body(environ, engine.max_body, engine.max_upload, ref)
        login_attempt = engine.logins.enabled and is_login_attempt(body, form_pairs)
        accounts = login_accounts(body, form_pairs) if login_attempt else []
        mark = login_mark(body, form_pairs, accounts) if login_attempt else ""
        locked = engine.login_locked_seconds(ip, path, login_attempt, accounts)
        if locked:
            return _respond(start_response, *engine.login_locked_response(locked, ref))

        findings = engine.scan_request(query_pairs, body, form_pairs, path, safe_query, ref.safe_body, ref.flat_body) + (form.findings if form else [])
        if too_large:
            findings.append(Finding("oversized-input", "body", "too-large"))
        findings = engine.refused(findings, path, ip, ref)
        for finding in findings:
            engine.report(finding, path, ip, ref)
        if findings and engine.mode == "block":
            engine.record_attack(ip, path, ref)
            return _respond(start_response, *engine.blocked_response(findings[0], ref))

        ref.attacked = bool(findings)
        inputs: context.RequestInputs | None = None
        token = None
        if engine.guard_queries:
            inputs = engine.collect(query_pairs, body, form_pairs, path, headers)

            oversized = engine.prepare(inputs, ref.report, path, ip, ref)
            if oversized is not None and engine.mode == "block":
                engine.record_attack(ip, path, ref)
                return _respond(start_response, *engine.blocked_response(oversized, ref))
            token = context.activate(inputs)
            if form is not None:
                form.inputs = inputs
                inputs.unread = any(f.detail in UNREAD or f.kind == "oversized-input" for f in form.findings)

        held = _HeldResponse(start_response)
        status = 0
        try:
            try:
                result = self.app(environ, held.start_response)
            except context.WiqaBlocked as blocked:
                if held.sent:
                    raise
                return _respond(start_response, *engine.blocked_response(blocked.finding, ref))
            except Exception:  # the refusal came up inside another error
                if inputs is None or inputs.blocked is None or held.sent:
                    raise
                engine.logger.debug("wiqa: a refused request ended in this error", exc_info=True)
                return _respond(start_response, *engine.blocked_response(inputs.blocked, ref))
            if inputs is not None and inputs.blocked is not None and not held.sent:
                _close(result)  # drop the app's own (usually 500) answer
                return _respond(start_response, *engine.blocked_response(inputs.blocked, ref))
            response_headers = held.headers
            location, warnings = engine.response_facts(response_headers or (), environ.get("wsgi.url_scheme", "http"), headers)
            if (location is not None and inputs is not None and not held.sent
                    and engine.redirect_blocked(location, inputs)):
                _close(result)
                return _respond(start_response, *engine.blocked_response(inputs.blocked, ref))
            status = held.status
            if response_headers is not None:
                engine.check_settings(response_headers, False, None, path, warnings)
            if status >= 500 and not held.sent:
                chunks = []
                size = 0
                pieces = iter(result)
                for piece in pieces:
                    chunks.append(piece)
                    size += len(piece)
                    if size > MAX_INSPECTED_ERROR_BODY:
                        break
                else:
                    _close(result)
                    if engine.leaked_error(b"".join(chunks), path, ip, ref):
                        return _respond(start_response, *engine.error_response(ref), status_text="500 Internal Server Error")
                    held.release()
                    return chunks
                result = _Replayed(chunks, pieces, result)
            if inputs is None or _is_whole(result, environ):
                held.release()
                return result
            return _Streamed(result, held, inputs, ref)

        finally:
            if token is not None:
                context.deactivate(token)
            if ref.attacked:
                engine.record_attack(ip, path, ref)
            if login_attempt:
                crashed = isinstance(sys.exc_info()[1], Exception)  # the server answers 500
                if status or crashed or held.headers is not None:
                    engine.record_login(ip, path, status or (500 if crashed else 0), ref, accounts, mark)
                else:  # an app written as a generator says it when the server asks for the first piece
                    held.on_status = lambda late: engine.record_login(ip, path, late, ref, accounts, mark)


def _is_whole(result: Any, environ: Environ) -> bool:
    """True when nothing of the app runs while the answer is sent; a server may also send a file its own way."""
    wrapper = environ.get("wsgi.file_wrapper")
    return isinstance(result, (list, tuple, bytes)) or (isinstance(wrapper, type) and isinstance(result, wrapper))


class _Streamed:
    __slots__ = ("_result", "_held", "_inputs", "_ref", "_seen", "_pieces", "_refusal")

    """An answer whose pieces are made while it is sent, each inside the request's context."""

    def __init__(self, result: Iterable[bytes], held: _HeldResponse, inputs: context.RequestInputs,
                 ref: RequestState) -> None:
        self._result, self._held, self._inputs = result, held, inputs
        self._ref, self._seen = ref, ref.attacked
        self._pieces: Any = None
        self._refusal: Any = None

    def __iter__(self) -> _Streamed:
        return self

    def __next__(self) -> bytes:
        if self._refusal is not None:
            return next(self._refusal)
        token = context.activate(self._inputs)
        try:
            if self._pieces is None:
                self._pieces = iter(self._result)
            piece = next(self._pieces)
        except StopIteration:
            if self._refused():
                return next(self._refusal)
            self._held.release()
            raise
        except context.WiqaBlocked:
            if self._refused():
                return next(self._refusal)
            raise
        finally:
            context.deactivate(token)
        if self._refused():
            return next(self._refusal)
        self._held.release()
        return piece

    def _refused(self) -> bool:
        if self._inputs.blocked is None or self._held.sent:
            return False
        self._refusal = iter(_respond(self._held._start_response,
                                     *self._ref.engine.blocked_response(self._inputs.blocked, self._ref)))
        return True

    def close(self) -> None:
        token = context.activate(self._inputs)
        try:
            _close(self._result)
        finally:
            context.deactivate(token)
            if self._ref.attacked and not self._seen:
                self._ref.engine.record_attack(self._ref.ip, self._ref.path, self._ref)


def _discard(data):
    return None


class _Replayed:
    """The bounded prefix of an error answer, then the app's remaining pieces."""

    def __init__(self, chunks: list[bytes], pieces: Any, result: Iterable[bytes]) -> None:
        self._chunks, self._pieces, self._result = iter(chunks), pieces, result

    def __iter__(self) -> _Replayed:
        return self

    def __next__(self) -> bytes:
        try:
            return next(self._chunks)
        except StopIteration:
            return next(self._pieces)

    def close(self) -> None:
        _close(self._result)


def _status_code(status: Any) -> int:
    try:
        return int(str(status).split(" ", 1)[0])
    except ValueError:
        return 0


class _HeldResponse:
    __slots__ = ("_start_response", "_args", "_passthrough", "sent", "_server_write", "on_status")

    """Delays the app's start_response until we know the request was not blocked."""

    def __init__(self, start_response: StartResponse) -> None:
        self._start_response = start_response
        self._args: tuple | None = None
        self._passthrough = False  # the app starts its response lazily, during iteration
        self.sent = False
        self._server_write: Callable[[bytes], Any] | None = None
        self.on_status: Callable[[int], Any] | None = None  # told once, when the app first says its status

    @property
    def status(self) -> int:
        return _status_code(self._args[0]) if self._args else 0

    @property
    def headers(self) -> list[tuple[str, str]] | None:
        return self._args[1] if self._args else None

    def start_response(self, status: str, headers: list, exc_info: Any = None) -> Callable[[bytes], Any]:
        told, self.on_status = self.on_status, None
        if told is not None:
            told(_status_code(status))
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
            return _discard
        if self._server_write is None:
            self.sent = True
            status, headers, exc_info = self._args
            self._server_write = (self._start_response(status, headers, exc_info) if exc_info
                                  else self._start_response(status, headers))
        return self._server_write


_ENV_HEADERS = {name: "HTTP_" + name.upper().replace("-", "_") for name in
                ("cookie", "host", "authorization", "origin", "sec-fetch-site", "x-forwarded-proto",
                 "cf-visitor", "x-forwarded-for", "x-real-ip", "cf-connecting-ip")}
_ABSENT = object()


class _Headers:
    __slots__ = ("environ", "_parsed")

    def __init__(self, environ):
        # WSGI header values are immutable strings. Keep them before the app can replace them.
        self.environ = environ.copy()
        self._parsed = None

    def get(self, name, default=None):
        if self._parsed is not None:
            return self._parsed.get(name, default)
        if name == "content-type":
            value = self.environ.get("CONTENT_TYPE")
            return value or default
        key = _ENV_HEADERS.get(name)
        if key is None:
            key = "HTTP_" + name.upper().replace("-", "_")
        value = self.environ.get(key)
        return value if isinstance(value, str) else default

    def __contains__(self, name):
        return self.get(name, _ABSENT) is not _ABSENT

    def items(self):
        if self._parsed is None:
            self._parsed = _raw_headers(self.environ)
        return self._parsed.items()

    def __iter__(self):
        return iter(self.items())

    def budget(self):
        for key, name in (("HTTP_USER_AGENT", b"user-agent"), ("HTTP_REFERER", b"referer"), ("HTTP_COOKIE", b"cookie")):
            value = self.environ.get(key)
            if isinstance(value, str):
                yield name, value
        for key, value in self.environ.items():
            if key.startswith("HTTP_X_") and isinstance(value, str):
                yield key[5:].replace("_", "-").lower(), value


def _headers(environ):
    return _Headers(environ)


def _raw_headers(environ: Environ) -> dict[str, str]:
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


def _buffer_body(environ: Environ, max_body: int, max_upload: int = DEFAULT_MAX_UPLOAD, state=None,
                 ) -> tuple[Any, list[tuple[str, str]], FormScan | None, bool]:
    """Read the body once and put it back as a fresh stream for the app.

    Returns (body, form_pairs, form, too_large), like the ASGI middleware: body is the parsed JSON or the
    text of any other body. A JSON or form body over max_body is not judged and too_large is True. A
    multipart body over max_upload is judged piece by piece as the app reads it.
    """
    from .middleware import HEAD, _parse, refuses_big  # local: one parser for both middlewares

    content_type = environ.get("CONTENT_TYPE", "").lower()
    is_json = "json" in content_type
    is_form = "application/x-www-form-urlencoded" in content_type
    is_multipart = "multipart/form-data" in content_type
    limit = max_upload if is_multipart else max_body
    form = FormScan.start(environ.get("CONTENT_TYPE", "")) if is_multipart else None
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        length = 0
    stream = environ.get("wsgi.input")
    if stream is None:
        return None, [], None, False
    # a chunked body whose end the server does not mark, or one over the limit, reaches the app without being judged
    unread = form is None and (is_multipart or length > limit or (length <= 0 and "HTTP_TRANSFER_ENCODING" in environ))
    if state is not None:
        state.unread = unread
    if length <= 0:
        if not environ.get("wsgi.input_terminated"):
            return None, [], None, False  # no length and no end marker: reading could block
        raw = stream.read(limit + 1)  # chunked body, the server marks its end
        if state is not None:
            state.unread = form is None and (is_multipart or len(raw) > limit)
        if len(raw) > limit:
            rest = _Rejoined(raw, stream)
            environ["wsgi.input"] = _Judged(rest, form, None) if form is not None else rest
            return None, [], form, not is_multipart and refuses_big(content_type, raw)
    elif length > limit:
        if form is not None:
            environ["wsgi.input"] = _Judged(stream, form, length)
            return None, [], form, False
        head = stream.read(min(HEAD, length))
        environ["wsgi.input"] = _Rejoined(head, stream)
        return None, [], form, not is_multipart and refuses_big(content_type, head)
    else:
        raw = stream.read(length)
    environ["wsgi.input"] = io.BytesIO(raw)
    environ["CONTENT_LENGTH"] = str(len(raw))
    if form is not None:
        form.feed(raw, last=True)
        return None, form.fields, form, False
    return *_parse(raw, is_json, is_form, state), None, False


class _Judged(io.RawIOBase):
    """A multipart body too big to hold: every piece is judged before the app gets it."""

    def __init__(self, stream: Any, form: FormScan, length: int | None) -> None:
        self._stream, self._form, self._left = stream, form, length

    def readable(self) -> bool:
        return True

    def _pass(self, piece: bytes) -> bytes:
        if self._left is not None:
            self._left -= len(piece)
        self._form.feed(piece, last=not piece or self._left == 0)
        return piece

    def _size(self, size: int | None) -> int:
        wanted = -1 if size is None else size
        if self._left is None:
            return wanted
        return self._left if wanted < 0 else min(wanted, self._left)  # reading past the end could block

    def read(self, size: int | None = -1) -> bytes:  # type: ignore[override]
        return self._pass(self._stream.read(self._size(size))) if size != 0 else b""

    def readline(self, size: int | None = -1) -> bytes:  # type: ignore[override]
        return self._pass(self._stream.readline(self._size(size))) if size != 0 else b""

    def readinto(self, buffer: Any) -> int:  # type: ignore[override]
        piece = self.read(len(buffer))
        buffer[:len(piece)] = piece
        return len(piece)


class _Rejoined(io.RawIOBase):
    """What was read so far, then the rest of the original stream."""

    def __init__(self, head: bytes, rest: Any) -> None:
        self._head = io.BytesIO(head)
        self._rest = rest

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:  # type: ignore[override]
        data = self._head.read(size)
        if size is None or size < 0:
            return data + self._rest.read()
        if len(data) < size:
            data += self._rest.read(size - len(data))
        return data

    def readline(self, size: int = -1) -> bytes:  # type: ignore[override]
        line = self._head.readline(size)
        if line.endswith(b"\n") or (size is not None and 0 <= size <= len(line)):
            return line
        return line + self._rest.readline(-1 if size is None or size < 0 else size - len(line))

    def readinto(self, buffer: Any) -> int:  # type: ignore[override]
        piece = self._head.read(len(buffer)) or self._rest.read(len(buffer))
        buffer[:len(piece)] = piece
        return len(piece)


def _respond(start_response: StartResponse, status: int, headers: list[tuple[str, str]],
             body: bytes, status_text: str | None = None) -> list[bytes]:
    start_response(status_text or _STATUS_TEXT.get(status, str(status)), headers)
    return [body]


def _close(result: Iterable[bytes]) -> None:
    close = getattr(result, "close", None)
    if close is not None:
        close()
