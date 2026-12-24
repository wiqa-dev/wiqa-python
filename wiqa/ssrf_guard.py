"""SSRF: a URL or host from the user that makes the server connect to an internal address.

Hooks name resolution (socket.getaddrinfo for requests, urllib, httpx sync; the asyncio event loop's
getaddrinfo for httpx async and aiohttp). It fires only when
  * the host being resolved came from the user (the host of a URL they sent, an IP they sent, or a
    dotted host name they sent), and
  * it resolves to an address that is not public: loopback, private network, link-local (cloud
    metadata at 169.254.169.254), unspecified, reserved or multicast.
Redirects are followed too: when the first host came from the user, every hop the HTTP client follows
(requests, httpx, urllib) is judged, so a public page that answers 302 to 169.254.169.254 is stopped.
There is no exemption for the Host header: the client writes it, so "Host: 169.254.169.254" would switch
the check off. Fetching a public URL the user gave (an avatar, a webhook) never fires, and neither do the app's own
connections to its database or cache (their hosts did not come from the user, and bare names like
"db" or "redis" are never treated as user hosts). Checking the resolved addresses, not the text, also
catches tricks like 2130706433, 0x7f.1, or a public name that points at 127.0.0.1.
"""
from __future__ import annotations

import asyncio
import http.client
import ipaddress
import re
import socket
import threading
import unicodedata
from typing import Any, Iterable
from urllib.parse import urljoin, urlsplit

from . import _engine, context
from .detect import Finding

_HOST = re.compile(r"^[A-Za-z0-9._\-\[\]:]+$")
_IP_LIKE = re.compile(r"^(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+)){0,3}$", re.IGNORECASE)
_IGNORED = re.compile("[\u00ad\u200b-\u200d\u2060\ufeff\ufe00-\ufe0f]")
_local = threading.local()
_original_getaddrinfo = socket.getaddrinfo
_original_loop_getaddrinfo = asyncio.base_events.BaseEventLoop.getaddrinfo
_original_create_connection = asyncio.base_events.BaseEventLoop.create_connection


def _clean(host: str) -> str:
    return host.strip().strip("[]").rstrip(".").lower()


def user_hosts(strings: Iterable[str]) -> set[str]:
    """Hosts named by user values (URLs, host:port, bare hosts and IPs), worked out by the Rust engine."""
    sent = [v for v in strings if v]
    return set(_engine.user_hosts(sent + [_normalized(v) for v in sent if not v.isascii()]))


def _normalized(value: str) -> str:
    """Full-width or circled digits, dots of other scripts, invisible characters: HTTP clients map them."""
    mapped = _IGNORED.sub("", unicodedata.normalize("NFKC", value))
    return mapped.replace("\u3002", ".").replace("\uff61", ".")


def _is_named(host: str, hosts: set[str]) -> bool:
    """Is this host, as a client writes it, one of hosts?"""
    if host in hosts:
        return True
    if ":" in host:
        try:
            return str(ipaddress.ip_address(host.split("%")[0])) in hosts
        except ValueError:
            return False
    if "xn--" in host:
        try:
            return host.encode("ascii").decode("idna") in hosts
        except UnicodeError:
            return False
    return False


def request_hosts(inputs: context.RequestInputs) -> set[str]:
    """Hosts the user chose: not from Referer, User-Agent, cookies or custom headers."""
    def build(strings: list[str]) -> set[str]:
        return user_hosts(v for v in strings if v not in inputs.header_values)
    return inputs.derived("user_hosts", build)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def classify(address: str) -> str | None:
    """None for a public address, else why it is internal (Rust engine)."""
    return _engine.classify(address)


def _followed(inputs: context.RequestInputs) -> set[str]:
    """Hosts reached by following a redirect from a user's host, during this request."""
    return inputs.cache.setdefault("ssrf_followed", set())


_BARE = re.compile(r"\[?[\w.:\-]+\]?")


def _declared(host: str, results: list[Any], inputs: context.RequestInputs) -> bool:
    """internal_hosts: an internal service the owner lets users name. Passes only for this exact host and
    port, and only when the user sent the address alone: a URL to it is still judged, because the path and
    the scheme would then be the user's too."""
    if not inputs.internal_hosts or not results:
        return False
    if not all((host, result[4][1]) in inputs.internal_hosts for result in results):
        return False

    def build(strings: list[str]) -> set[str]:
        return user_hosts(v for v in strings if v not in inputs.header_values and not _BARE.fullmatch(v.strip()))
    return not _is_named(host, inputs.derived("url_hosts", build))


_PORT = re.compile(r":\s*(\d+)")
_SCHEME_PORTS = {"http:": 80, "ws:": 80, "https:": 443, "wss:": 443, "ftp:": 21}
# a full URL after the first word: "see http://127.0.0.1:3000/x"
_QUOTED_URL = re.compile(r"(?!\A)(?:https?|wss?|ftp)://\S+", re.IGNORECASE)


def _only_mentioned(host: str, results: list[Any], inputs: context.RequestInputs) -> bool:
    """A sentence that quotes a full URL ("it fails at http://127.0.0.1:3000/x") is judged only for a connection to a
    port it mentions: the app's own call to a service on the same host is not the user's. Any other way to write a host
    counts for every port, because the app could complete it: the address alone, one without a scheme, a URL the value
    starts with, or one cut by a tab or a line end, which URL parsers drop."""
    ports = {result[4][1] for result in results if len(result) > 4 and len(result[4]) > 1}
    if not ports or not all(isinstance(port, int) and port for port in ports):
        return False

    def is_sentence(text: str) -> bool:
        return len(text.split(None, 1)) > 1

    def whole(strings: list[str]) -> set[str]:
        return user_hosts(_QUOTED_URL.sub(" ", v.strip()) if is_sentence(v) else v
                          for v in strings if v not in inputs.header_values)

    def mentioned(strings: list[str]) -> set[int]:
        found: set[int] = set()
        for value in strings:
            if value in inputs.header_values or not is_sentence(value):
                continue
            written = _normalized(value).lower()
            for text in {written, re.sub(r"[\t\r\n]", "", written)}:
                found.update(int(digits[-9:]) for digits in _PORT.findall(text))
                found.update(port for scheme, port in _SCHEME_PORTS.items() if scheme in text)
        return found
    if _is_named(host, inputs.derived("whole_hosts", whole)):
        return False
    return not ports & inputs.derived("text_ports", mentioned)


def check(host: Any, results: Iterable[Any], inputs: context.RequestInputs) -> list[Finding]:
    if isinstance(host, bytes):
        host = host.decode("ascii", errors="replace")
    if not isinstance(host, str):
        return []
    name = _clean(host)
    results = list(results)
    allowed = inputs.cache.get("ssrf_same_host_redirects", set())
    if results and all((name, result[4][1]) in allowed for result in results if len(result) > 4):
        return []
    if name not in _followed(inputs):
        if not _is_named(name, request_hosts(inputs)) or _declared(name, results, inputs) \
                or _only_mentioned(name, results, inputs):
            return []
    for result in results:
        try:
            address = result[4][0]
        except (IndexError, TypeError):
            continue
        reason = classify(str(address))
        if reason:
            return [Finding("ssrf", "outbound", reason)]
    return []


@context.harmless()
def _report(host: Any, results: Any) -> None:
    inputs = context.current()
    if inputs is None or getattr(_local, "busy", False):
        return
    _local.busy = True
    try:
        findings = check(host, results, inputs)
    finally:
        _local.busy = False
    for finding in findings:
        inputs.handle(finding)


def _reused(host: Any, peer: Any) -> None:
    """A connection that is still open is used again: nothing is looked up, so the address it goes to is judged here.
    Judged on the connection itself: a name looked up a second time could answer something else."""
    if context.current() is not None and isinstance(peer, tuple) and len(peer) > 1:
        _report(host, [(None, None, None, None, peer)])


def _peer(sock: Any) -> Any:
    try:
        return sock.getpeername()
    except (OSError, AttributeError):  # closed meanwhile: the client opens a new one
        return None


def _install_reuse() -> list[str]:
    """http.client carries requests, urllib3 and botocore; httpcore carries httpx. Behind a proxy the connection's own
    host is the proxy, which the user did not name."""
    done = []
    connection = http.client.HTTPConnection
    if not getattr(connection.putrequest, "_wiqa", False):
        original = connection.putrequest

        def putrequest(self: Any, *args: Any, **kwargs: Any) -> Any:
            if self.sock is not None:
                _reused(self.host, _peer(self.sock))
            return original(self, *args, **kwargs)
        connection.putrequest = context.like(putrequest, original)  # type: ignore[method-assign]
        done.append("http.client open connections")
    return done + _httpcore_reuse() + _aiohttp_reuse()


def _httpcore_reuse() -> list[str]:
    try:
        from httpcore import AsyncHTTPConnection, HTTPConnection
    except ImportError:
        return []
    if getattr(HTTPConnection.handle_request, "_wiqa", False):
        return []

    def judge(connection: Any) -> None:
        stream = getattr(getattr(connection, "_connection", None), "_network_stream", None)
        if stream is None or context.current() is None:
            return
        try:
            peer = stream.get_extra_info("server_addr")
        except Exception:  # closed meanwhile: httpcore sees it and opens a new one
            return
        _reused(connection._origin.host, peer)
    original, original_async = HTTPConnection.handle_request, AsyncHTTPConnection.handle_async_request

    def handle_request(self: Any, request: Any) -> Any:
        judge(self)
        return original(self, request)

    async def handle_async_request(self: Any, request: Any) -> Any:
        judge(self)
        return await original_async(self, request)
    HTTPConnection.handle_request = context.like(handle_request, original)  # type: ignore[method-assign]
    AsyncHTTPConnection.handle_async_request = context.like(  # type: ignore[method-assign]
        handle_async_request, original_async)
    return ["httpcore open connections"]


def _aiohttp_reuse() -> list[str]:
    try:
        from aiohttp.client_reqrep import ClientRequest
    except ImportError:
        return []
    original = ClientRequest.send
    if getattr(original, "_wiqa", False):
        return []

    async def send(self: Any, conn: Any, *args: Any, **kwargs: Any) -> Any:
        if conn.transport is not None and not self.proxy:
            _reused(self.url.raw_host, conn.transport.get_extra_info("peername"))
        return await original(self, conn, *args, **kwargs)
    ClientRequest.send = context.like(send, original)  # type: ignore[method-assign]
    return ["aiohttp open connections"]


def _getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
    results = _original_getaddrinfo(host, *args, **kwargs)
    _report(host, results)
    return results


async def _loop_getaddrinfo(self: Any, host: Any, *args: Any, **kwargs: Any) -> Any:
    # the resolution itself runs in a thread without the request context; check it here, in the task
    results = await _original_loop_getaddrinfo(self, host, *args, **kwargs)
    _report(host, results)
    return results


async def _create_connection(self: Any, protocol_factory: Any, host: Any = None, port: Any = None,
                             *args: Any, **kwargs: Any) -> Any:
    # asyncio, anyio (httpx async) and aiohttp skip getaddrinfo when the host is already an IP address
    if isinstance(host, str) and _is_ip(_clean(host)):
        _report(host, [(None, None, None, None, (_clean(host), port))])
    return await _original_create_connection(self, protocol_factory, host, port, *args, **kwargs)


@context.harmless()
def follow(source: Any, target: Any) -> None:
    """An HTTP client is about to follow a redirect from source to target (URLs or strings).

    When source's host is the user's (or was itself reached by a redirect from one), target's host is
    judged like a host the user typed: the next connection to it is checked by the name-resolution hook.
    """
    inputs = context.current()
    if inputs is None:
        return
    try:
        source_url, target_url = urlsplit(str(source)), urlsplit(str(target))
        source_host = _clean(source_url.hostname or "")
        target_host = _clean(target_url.hostname or "")
        target_port = target_url.port or (443 if target_url.scheme == "https" else 80)
    except ValueError:
        return
    if not target_host or not source_host:
        return
    if _is_named(source_host, request_hosts(inputs)) or source_host in _followed(inputs):
        _followed(inputs).add(target_host)
        if source_host == target_host and (target_host, target_port) in inputs.internal_hosts:
            inputs.cache.setdefault("ssrf_same_host_redirects", set()).add((target_host, target_port))
        if _is_ip(target_host):  # an IP is connected to without a name lookup in some clients
            _report(target_host, [(None, None, None, None, (target_host, target_port))])


def _install_redirects() -> list[str]:
    done = []
    try:
        from requests.sessions import SessionRedirectMixin
    except ImportError:
        SessionRedirectMixin = None  # noqa: N806
    if SessionRedirectMixin is not None and not getattr(SessionRedirectMixin.get_redirect_target, "_wiqa", False):
        original_target = SessionRedirectMixin.get_redirect_target

        def get_redirect_target(self: Any, resp: Any) -> Any:
            location = original_target(self, resp)
            if location:
                follow(resp.url, urljoin(resp.url, location if isinstance(location, str)
                                         else location.decode("latin-1")))
            return location
        SessionRedirectMixin.get_redirect_target = context.like(get_redirect_target, original_target)  # type: ignore[method-assign]
        done.append("requests redirects")
    try:
        import httpx
    except ImportError:
        httpx = None
    if httpx is not None:
        # the method lives on httpx's shared base class, so patch whichever class actually defines it
        owners = {c for client in (httpx.Client, httpx.AsyncClient) for c in client.__mro__
                  if "_build_redirect_request" in c.__dict__}
        for cls in sorted(owners, key=lambda c: c.__name__):
            original = cls.__dict__.get("_build_redirect_request")
            if original is None or getattr(original, "_wiqa", False):
                continue

            def build(self: Any, request: Any, response: Any, _original: Any = original) -> Any:
                following = _original(self, request, response)
                follow(request.url, following.url)
                return following
            cls._build_redirect_request = context.like(build, original)  # type: ignore[method-assign]
            done.append(f"httpx.{cls.__name__} redirects")
    done += _aiohttp_redirects() + _urllib3_redirects()
    import urllib.request
    handler = urllib.request.HTTPRedirectHandler
    if not getattr(handler.redirect_request, "_wiqa", False):
        original_redirect = handler.redirect_request

        def redirect_request(self: Any, req: Any, fp: Any, code: Any, msg: Any, headers: Any, newurl: Any) -> Any:
            follow(req.full_url, newurl)
            return original_redirect(self, req, fp, code, msg, headers, newurl)
        handler.redirect_request = context.like(redirect_request, original_redirect)  # type: ignore[method-assign]
        done.append("urllib redirects")
    return done


def _aiohttp_redirects() -> list[str]:
    try:
        from aiohttp import ClientResponse
    except ImportError:
        return []
    if getattr(ClientResponse.start, "_wiqa", False):
        return []
    original = ClientResponse.start

    async def start(self: Any, *args: Any, **kwargs: Any) -> Any:
        response = await original(self, *args, **kwargs)
        location = self.headers.get("Location") or self.headers.get("URI")
        if location and 300 <= self.status < 400:
            follow(self.url, urljoin(str(self.url), location))
        return response
    ClientResponse.start = context.like(start, original)  # type: ignore[method-assign]
    return ["aiohttp redirects"]


def _urllib3_redirects() -> list[str]:
    try:
        from urllib3 import PoolManager
    except ImportError:
        return []
    if getattr(PoolManager.urlopen, "_wiqa", False):
        return []
    original = PoolManager.urlopen

    def urlopen(self: Any, method: Any, url: Any, *args: Any, **kwargs: Any) -> Any:
        source = getattr(_local, "urllib3", None)  # it follows a redirect by calling itself
        if source is not None:
            follow(source, url)
        _local.urllib3 = url
        try:
            return original(self, method, url, *args, **kwargs)
        finally:
            _local.urllib3 = source
    PoolManager.urlopen = context.like(urlopen, original)  # type: ignore[method-assign]
    return ["urllib3 redirects"]


def watch_loop(loop_class: Any) -> list[str]:
    """An event loop with name resolution of its own (uvloop)."""
    if getattr(loop_class.getaddrinfo, "_wiqa", False):
        return []
    resolve, connect = loop_class.getaddrinfo, loop_class.create_connection

    async def getaddrinfo(self: Any, host: Any, *args: Any, **kwargs: Any) -> Any:
        results = await resolve(self, host, *args, **kwargs)
        _report(host, results)
        return results

    async def create_connection(self: Any, protocol_factory: Any, host: Any = None, port: Any = None,
                                *args: Any, **kwargs: Any) -> Any:
        inputs = context.current()
        if inputs is not None and isinstance(host, str):
            name = _clean(host)
            if _is_ip(name):
                _report(host, [(None, None, None, None, (name, port))])
            elif name in _followed(inputs) or _is_named(name, request_hosts(inputs)):
                await getaddrinfo(self, host, port)  # it resolves inside itself, where nobody can look
        return await connect(self, protocol_factory, host, port, *args, **kwargs)

    loop_class.getaddrinfo = context.like(getaddrinfo, resolve)
    loop_class.create_connection = context.like(create_connection, connect)
    return [f"{loop_class.__module__} getaddrinfo"]


def _install_uvloop() -> list[str]:
    try:
        from uvloop import Loop
    except ImportError:
        return []
    return watch_loop(Loop)


def install() -> list[str]:
    if getattr(socket.getaddrinfo, "_wiqa", False):
        return _install_reuse() + _install_redirects() + _install_uvloop()
    socket.getaddrinfo = context.swapped(_getaddrinfo, _original_getaddrinfo)
    loop = asyncio.base_events.BaseEventLoop
    loop.getaddrinfo = context.like(_loop_getaddrinfo, _original_loop_getaddrinfo)  # type: ignore[method-assign]
    loop.create_connection = context.like(_create_connection, _original_create_connection)  # type: ignore[method-assign]
    return ["socket.getaddrinfo", "asyncio getaddrinfo", "asyncio create_connection"] + _install_reuse() + _install_redirects() + _install_uvloop()
