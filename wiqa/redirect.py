"""Open redirect: the app sends the visitor to an address the request chose, on another site.

A link to the real site (bank.com/login?next=https://evil.com) then lands the victim on the attacker's
copy of it, or hands an OAuth code to it. Judged on the Location header the app is about to send:
  * other-site: the address leads to a host that is neither this site nor one the app allowed
    (redirect_hosts), and that host name is something the user typed. The browser's reading of the
    address is used, so //evil.com, /\\evil.com, https:/\\evil.com, tabs and new lines inside the
    address, and https://bank.com@evil.com are all seen as evil.com.
  * script-scheme: the user's text turned the address into javascript:, data: or vbscript:.
Redirects the app builds itself (to its login page, to a payment provider it names) never fire.
"""
from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urljoin, urlsplit

from . import context
from .detect import Finding

_STRIPPED = re.compile(r"[\t\n\r]")  # browsers drop these anywhere in a URL
_EDGES = "".join(map(chr, range(0x21)))  # and these at both ends
_SCRIPT_SCHEMES = ("javascript", "data", "vbscript")
MIN_HOST_TEXT = 3
_SLASHES = re.compile(r"^/{2,}")
_SPECIAL = re.compile(r"^(https?):(/*)(.*)$", re.IGNORECASE | re.DOTALL)


def as_browser(location: str) -> str:
    """The address the way a browser reads it: what it strips, and \\ read as / for web addresses."""
    return _STRIPPED.sub("", str(location)).strip(_EDGES).replace("\\", "/")


def normalize_hosts(hosts: Iterable[str] | None) -> list[str]:
    """redirect_hosts=["pay.example.com", ".example.com"] (a leading dot allows every subdomain)."""
    return [h.strip().lower() for h in hosts or () if h and h.strip()]


def _allowed(host: str, allowed: list[str]) -> bool:
    return any(host == rule[1:] or host.endswith(rule) if rule.startswith(".") else host == rule
               for rule in allowed)


def judge(location: str | None, inputs: context.RequestInputs | None,
          allowed: list[str] | None = None) -> Finding | None:
    """The finding for one Location value, or None."""
    if not location or inputs is None:
        return None
    read = as_browser(location)
    if not read:
        return None
    own = inputs.own_hosts or {"localhost"}
    base = f"http://{next(iter(sorted(own)))}/"
    # browsers read any number of slashes after http:/https: as the start of a host ("https:///evil.com",
    # and "https:evil.com" when the page itself is http); Python's parser keeps them as a path
    # and any number of them at the start of an address without a scheme ("///evil.com")
    read = _SLASHES.sub("//", read)
    special = _SPECIAL.match(read)
    if special and (len(special.group(2)) >= 2 or special.group(1).lower() != "http"):
        read = f"{special.group(1)}://{special.group(3)}"
    try:
        url = urlsplit(urljoin(base, read))
        host = (url.hostname or "").lower()
        netloc_host = url.netloc.rsplit("@", 1)[-1].lower()
    except ValueError:
        return None
    # nobody can choose the headers of a visitor: back to the page they came from is no trap
    typed = [as_browser(s).lower() for s in inputs.strings if s not in inputs.header_values]
    scheme = url.scheme.lower()
    if scheme in _SCRIPT_SCHEMES:
        if any(f"{scheme}:" in s for s in typed):
            return Finding("open-redirect", "response", "script-scheme")
        return None
    if scheme not in ("http", "https", ""):
        return None
    if not host or host in own or netloc_host in own or _allowed(host, allowed or []):
        return None
    if len(host) < MIN_HOST_TEXT or not any(host in s for s in typed):
        return None
    return Finding("open-redirect", "response", "other-site")


def inspect(location: str | None, inputs: context.RequestInputs | None, allowed: list[str] | None) -> bool:
    """Report a redirect the user chose. True when the response must be replaced (block mode)."""
    finding = judge(location, inputs, allowed)
    if finding is None or inputs is None:
        return False
    try:
        inputs.handle(finding)
    except context.WiqaBlocked:
        pass
    return inputs.blocked is not None
