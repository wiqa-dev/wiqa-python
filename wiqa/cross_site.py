"""Cross-site requests (CSRF): another site making a signed-in user's browser change something here.

The browser says where a request comes from (Sec-Fetch-Site, Origin). A finding needs all of:
  * a method that changes things: POST, PUT, PATCH, DELETE;
  * the browser sent this site's cookies (that is what makes the forged request act as the user) and
    no Authorization header (a token in a header is never added by the browser on its own);
  * the browser itself said the request came from another site, and that site is not in
    trusted_origins.
Never judged: server-to-server integrations and webhooks (no browser, no cookies, no Sec-Fetch-Site),
mobile apps, requests between your own subdomains (same-site), "Origin: null", and old browsers that
send neither header. A payment page that posts back to you through the browser goes in trusted_origins.
By default findings are only logged; cross_site="block" stops them once the logs show no false alarm.
"""
from __future__ import annotations

from typing import Iterable, Mapping
from urllib.parse import urlsplit

from .detect import Finding

UNSAFE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
CROSS_SITE_MODES = ("off", "log", "block")


def _host(value: str) -> str:
    value = value.strip().lower()
    if "://" in value:
        return (urlsplit(value).hostname or "").lower()
    return value.split(":", 1)[0].strip("[]")


def _site(host: str) -> str:
    """Approximate registrable domain: the last two labels (app.shop.com and api.shop.com are one site)."""
    labels = host.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def normalize_origins(origins: Iterable[str] | None) -> frozenset[str]:
    return frozenset(h for h in (_host(o) for o in origins or ()) if h)


def check(method: str, headers: Mapping[str, str], trusted: frozenset[str]) -> Finding | None:
    """headers: lower-case names."""
    if method.upper() not in UNSAFE_METHODS or "cookie" not in headers or "authorization" in headers:
        return None
    origin = headers.get("origin", "")
    origin_host = _host(origin) if origin and origin != "null" else ""
    if origin_host and origin_host in trusted:
        return None
    fetch_site = headers.get("sec-fetch-site", "").lower()
    if fetch_site:
        return Finding("cross-site-request", "browser", "cross-site") if fetch_site == "cross-site" else None
    if not origin_host:
        return None  # old browser or not a browser: nothing reliable to judge by
    own = _host(headers.get("host", ""))
    if own and _site(origin_host) != _site(own):
        return Finding("cross-site-request", "browser", "foreign-origin")
    return None
