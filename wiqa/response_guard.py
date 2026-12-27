"""What the response says about the app: login failures, leaked errors and risky settings.

Pure functions; the middlewares feed them the request and the response, core.Engine keeps the state.

* Login brute force: a request that carries a password-like field (password, pass, pwd, otp, pin) and
  is answered 400/401/403 is one failed login. An expired token answered 401 is not a login attempt,
  so an app whose frontend retries with an old token never locks anyone out.
* Error leaks: a 5xx response whose body shows a Python traceback, a Django/Werkzeug debug page or a
  database exception name tells an attacker the code paths, the queries and sometimes secrets.
* Misconfiguration, warned once per process: session cookies without HttpOnly/Secure, CORS that lets
  any site send credentials, DEBUG left on.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import sys
from typing import Any, Iterable, Mapping

SECRET_KEY = re.compile(r"(^|[_\-.])(pass(word|phrase)?|passwd|pwd|otp|pin|passcode)$|^(pass(word|phrase)?|passwd|pwd|otp|pin)$"
                        r"|[a-z]Pass(word|phrase)$",
                        re.IGNORECASE)
LOGIN_FAILURE_STATUS = (400, 401, 403)
# also what a form says about a mistake in any other field
FORM_MISTAKE_STATUS = (400,)
MAX_INSPECTED_ERROR_BODY = 256_000
_LEAK_PATTERNS = (
    ("traceback", re.compile(r"Traceback \(most recent call last\)")),
    # bounded pieces, so an error page that echoes the same text thousands of times cannot make the check slow
    ("stack-frame", re.compile(r"File \"[^\"\n]{1,500}\.py\", line \d+")),
    ("debug-page", re.compile(r"DEBUG = True|Werkzeug Debugger|<title>[^<]{0,300}\bat /[^<]{0,300}</title>")),
    ("database-error", re.compile(
        r"\b(sqlalchemy\.exc|pymongo\.errors|psycopg2?\.errors?|asyncpg\.exceptions|django\.db\.utils|"
        r"sqlite3\.(Operational|Integrity)Error|MySQLdb\._exceptions|bson\.errors)\b")),
)
_RESPONSE_NAMES = frozenset(("location", "set-cookie", "access-control-allow-origin", "access-control-allow-credentials"))
_SESSION_COOKIE = re.compile(r"sess|token|auth|jwt|sid|login|remember", re.IGNORECASE)


_MAX_VARIABLES = 8


def _entries(body: Any) -> list[tuple[Any, Any]]:
    """Login forms are often nested one level ({"user": {"email", "password"}}) or sent as GraphQL
    variables ({"query", "variables": {"input": {"email", "password"}}}), so those levels count too."""
    out: list[tuple[Any, Any]] = []

    def take(node: dict, levels: int, depth: int) -> None:
        for key, value in node.items():
            out.append((key, value))
            if levels > 0 and isinstance(value, dict):
                take(value, levels if key == "variables" and depth < _MAX_VARIABLES else levels - 1, depth + 1)

    if isinstance(body, dict):
        take(body, 2, 0)
    return out


def is_login_attempt(body: Any, form_pairs: Iterable[tuple[str, str]]) -> bool:
    return any(isinstance(k, str) and SECRET_KEY.search(k) and v not in (None, "")
               for k, v in list(form_pairs) + _entries(body))


ACCOUNT_KEY = re.compile(r"^(e?-?mail|user(_?name)?|login|phone|mobile|account|identifier|national_?id)$",
                         re.IGNORECASE)


# So many different accounts in one request hide the one the app reads: they count as one.
MOST_ACCOUNTS = 8
MANY_ACCOUNTS = "*"
# What a second step asks for, by its name or by its look: whoever guesses it sends the same password each time.
_CODE_KEY = re.compile(r"code|token|otp|pin|answer|secret|2fa|mfa", re.IGNORECASE)
_SHORT_NUMBER = re.compile(r"\s*\d{4,8}\s*", re.ASCII)

# Numbers people correct in a form, which no app asks for as a secret.
_PLAIN_KEY = re.compile(
    r"(?:zip|(?:zip|post|postal|country|area|city)[ _-]?code|price|amount|quantity|qty|phone|mobile|tel|fax"
    r"|street|building|floor|apartment|house)(?:[ _-]?(?:number|no))?$", re.IGNORECASE)
# Without it an attacker could choose guesses that share a mark.
_MARK_KEY = os.urandom(16)


def login_accounts(body: Any, form_pairs: Iterable[tuple[str, str]]) -> list[str]:
    """Every account a login attempt names (email, username, phone), lower-cased: nobody knows which one the app reads."""
    names = [str(value).strip().lower()[:200] for key, value in list(form_pairs) + _entries(body)
             if isinstance(key, str) and isinstance(value, (str, int)) and ACCOUNT_KEY.match(key)]
    accounts = list(dict.fromkeys(filter(None, names)))
    return [MANY_ACCOUNTS] if len(accounts) > MOST_ACCOUNTS else accounts


def login_mark(body: Any, form_pairs: Iterable[tuple[str, str]], accounts: list[str]) -> str:
    """A mark of the secrets a login attempt tries, or "" when it names no account.

    For the same account after a form mistake they are no new guess. Two bytes of a hash: enough to tell guesses apart, too
    little to learn the password from.
    """
    if not accounts or accounts[0] == MANY_ACCOUNTS:
        return ""
    tried = [(key, value) for key, value in list(form_pairs) + _entries(body) if isinstance(key, str) and (
        SECRET_KEY.search(key) or (not _PLAIN_KEY.search(key) and (
            _CODE_KEY.search(key) or (isinstance(value, (str, int)) and _SHORT_NUMBER.fullmatch(str(value))))))]
    return hmac.new(_MARK_KEY, repr(tried).encode("utf-8", "backslashreplace"), hashlib.sha256).hexdigest()[:4]


def leak_detail(body: bytes) -> str | None:
    """Which kind of internal detail a 5xx body shows, or None."""
    text = body[:MAX_INSPECTED_ERROR_BODY].decode("utf-8", errors="replace")
    for name, pattern in _LEAK_PATTERNS:
        if pattern.search(text):
            return name
    return None


def header_warnings(headers: list[tuple[str, str]], https: bool) -> list[tuple[str, str]]:
    """(key, detail) for risky response headers. Keys deduplicate the warning per process."""
    return header_facts(headers, https)[1]


def header_facts(headers, https, scheme="", request_headers=None):
    """Only Location, CORS and cookies need response values decoded or parsed."""
    warnings = []
    location = None
    origin = None
    credentials = False
    for name, value in headers:
        name = name.lower()
        if isinstance(name, bytes):
            if name not in (b"location", b"set-cookie", b"access-control-allow-origin", b"access-control-allow-credentials"):
                continue
            name = name.decode("latin-1")
            value = value.decode("latin-1")
        if name not in _RESPONSE_NAMES:
            continue
        if name == "location":
            if location is None:
                location = value
        elif name == "access-control-allow-origin":
            if origin is None:
                origin = value.strip()
        elif name == "access-control-allow-credentials":
            credentials = credentials or value.strip().lower() == "true"
        elif name == "set-cookie":
            cookie_name = value.split("=", 1)[0].strip()
            if not _SESSION_COOKIE.search(cookie_name) or "csrf" in cookie_name.lower() or _deleting(value):
                continue
            attributes = {part.strip().split("=", 1)[0].lower() for part in value.split(";")[1:]}
            if "httponly" not in attributes:
                warnings.append((f"cookie-httponly-{cookie_name}", f"cookie-without-httponly:{cookie_name}"))
            secure = is_https(scheme, request_headers) if request_headers is not None else https
            if secure and "secure" not in attributes:
                warnings.append((f"cookie-secure-{cookie_name}", f"cookie-without-secure:{cookie_name}"))
    if credentials and origin in ("*", "null"):
        warnings.insert(0, (f"cors-{origin}", f"cors-credentials-{origin}"))
    return location, warnings


def _deleting(cookie: str) -> bool:
    lowered = cookie.lower()
    return "max-age=0" in lowered or "expires=thu, 01 jan 1970" in lowered


def is_https(scheme: str, headers: Mapping[str, str]) -> bool:
    forwarded = headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return scheme == "https" or forwarded == "https" or "https" in headers.get("cf-visitor", "")


def debug_warnings(app: Any = None) -> list[tuple[str, str]]:
    """DEBUG switched on in Django, Starlette/FastAPI or Flask."""
    found: list[tuple[str, str]] = []
    django_conf = sys.modules.get("django.conf")  # only when the app uses Django: no import per response
    try:
        settings = getattr(django_conf, "settings", None)
        if settings is not None and settings.configured and getattr(settings, "DEBUG", False):
            found.append(("debug-django", "django-debug-true"))
    except Exception:  # Django not installed or not configured
        pass
    if app is not None and getattr(app, "debug", False) is True:
        found.append(("debug-app", "app-debug-true"))
    return found
