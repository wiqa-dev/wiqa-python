"""SSRF: a URL or host from the user that makes the server connect to an internal address.

Hooks name resolution (socket.getaddrinfo for requests, urllib, httpx sync; the asyncio event loop's
getaddrinfo for httpx async and aiohttp). It fires only when
  * the host being resolved came from the user (the host of a URL they sent, an IP they sent, or a
    dotted host name they sent), and
  * it resolves to an address that is not public: loopback, private network, link-local (cloud
    metadata at 169.254.169.254), unspecified, reserved or multicast.
Fetching a public URL the user gave (an avatar, a webhook) never fires, and neither do the app's own
connections to its database or cache (their hosts did not come from the user, and bare names like
"db" or "redis" are never treated as user hosts). Checking the resolved addresses, not the text, also
catches tricks like 2130706433, 0x7f.1, or a public name that points at 127.0.0.1.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import threading
from typing import Any, Iterable
from urllib.parse import urlsplit

from . import context
from .detect import Finding

_HOST = re.compile(r"^[A-Za-z0-9._\-\[\]:]+$")
_IP_LIKE = re.compile(r"^(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+)){0,3}$", re.IGNORECASE)
_local = threading.local()
_original_getaddrinfo = socket.getaddrinfo
_original_loop_getaddrinfo = asyncio.base_events.BaseEventLoop.getaddrinfo
_original_create_connection = asyncio.base_events.BaseEventLoop.create_connection


def _clean(host: str) -> str:
    return host.strip().strip("[]").rstrip(".").lower()


def user_hosts(strings: Iterable[str]) -> set[str]:
    hosts: set[str] = set()
    for value in strings:
        value = value.strip()
        if not value or len(value) > 2_000:
            continue
        if "://" in value or value.startswith("//"):
            try:
                host = urlsplit(value if "://" in value else "http:" + value).hostname
            except ValueError:
                host = None
            if host:
                hosts.add(_clean(host))
            continue
        if " " in value or not _HOST.match(value):
            continue
        host = value.rsplit(":", 1)[0] if value.count(":") == 1 else value  # host:port
        host = _clean(host)
        if _is_ip(host) or _IP_LIKE.match(host) or "." in host:
            hosts.add(host)
    return hosts


def request_hosts(inputs: context.RequestInputs) -> set[str]:
    """Hosts the user chose: not from Referer/User-Agent, and never the app's own host name."""
    def build(strings: list[str]) -> set[str]:
        hosts = user_hosts(v for v in strings if v not in inputs.header_values)
        hosts.discard(inputs.own_host)
        return hosts
    return inputs.derived("user_hosts", build)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def classify(address: str) -> str | None:
    """None for a public address, else why it is internal."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if str(ip) in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200"):
        return "cloud-metadata"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private or ip.is_reserved or not ip.is_global:
        return "private-network"
    return None


def check(host: Any, results: Iterable[Any], inputs: context.RequestInputs) -> list[Finding]:
    if isinstance(host, bytes):
        host = host.decode("idna", errors="replace")
    if not isinstance(host, str):
        return []
    if _clean(host) not in request_hosts(inputs):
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


def install() -> list[str]:
    if getattr(socket.getaddrinfo, "_wiqa", False):
        return []
    _getaddrinfo._wiqa = True  # type: ignore[attr-defined]
    socket.getaddrinfo = _getaddrinfo
    asyncio.base_events.BaseEventLoop.getaddrinfo = _loop_getaddrinfo  # type: ignore[method-assign]
    asyncio.base_events.BaseEventLoop.create_connection = _create_connection  # type: ignore[method-assign]
    return ["socket.getaddrinfo", "asyncio getaddrinfo", "asyncio create_connection"]
