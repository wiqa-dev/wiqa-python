"""Per-request record of what the user sent, so database-level guards can tell user input from app code.

The middleware collects every string the client controls (query string, body, path segments, a few
headers) and every operator-shaped object ({"$ne": ""}) into a RequestInputs, and stores it in a
ContextVar for the duration of the request. The MongoDB and SQL guards read it when a query runs.
Outside a request (scripts, background jobs) there is no RequestInputs and the guards do nothing.
"""
from __future__ import annotations

import contextvars
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable
from urllib.parse import unquote

from .detect import Finding

MAX_STRINGS = 2_000
MAX_STRING_LEN = 10_000
MAX_OPERATOR_VALUES = 200
MAX_DEPTH = 32
MAX_ID_VALUES = 500
MAX_COOKIES = 50
TRACKED_HEADERS = (b"user-agent", b"referer")


class WiqaBlocked(Exception):
    """Raised by a database guard in block mode, before the query reaches the database."""

    def __init__(self, finding: Finding) -> None:
        super().__init__(f"blocked by wiqa: {finding.kind} at {finding.location}")
        self.finding = finding


@dataclass
class RequestInputs:
    strings: list[str] = field(default_factory=list)
    operator_values: list[dict] = field(default_factory=list)
    mode: str = "monitor"
    path: str = ""
    report: Callable[[Finding], None] | None = None
    seen: set[tuple[str, str, str]] = field(default_factory=set)
    # First finding that stopped a query in block mode. Kept here as well as raised, because frameworks
    # (Flask, Django) and app code (try/except Exception) often turn the exception into a 500; the
    # middleware sees this and sends the 403 instead.
    blocked: Finding | None = None
    # per-request values the guards derive once from strings (path suspects, user hosts...)
    cache: dict[str, Any] = field(default_factory=dict)
    # IDOR: values the user used to name records (path segments, id-like fields), and who they are
    id_values: set[str] = field(default_factory=set)
    user_set: bool = False
    admin: bool = False
    owners: frozenset[str] = frozenset()
    # password-like field values and cookie values: only compared in memory, never logged
    secrets: list[str] = field(default_factory=list)
    cookies: list[str] = field(default_factory=list)
    # header values (Referer, User-Agent) and the request's own host: never a user-chosen SSRF target
    header_values: set[str] = field(default_factory=set)
    own_host: str = ""
    # weaknesses in the app's code (weak hashing, JWT misuse): logged, never blocked, not an attack
    notice: Callable[[Finding], None] | None = None

    def note(self, finding: Finding) -> None:
        if self.notice is not None:
            self.notice(finding)

    def derived(self, key: str, build: Callable[[list[str]], Any]) -> Any:
        if key not in self.cache:
            self.cache[key] = build(self.strings)
        return self.cache[key]

    def handle(self, finding: Finding) -> None:
        """Report a database-level finding once per request; raise in block mode."""
        key = (finding.kind, finding.location, finding.detail)
        if key not in self.seen:
            self.seen.add(key)
            if self.report is not None:
                self.report(finding)
        if self.mode == "block":
            if self.blocked is None:
                self.blocked = finding
            raise WiqaBlocked(finding)


_current: contextvars.ContextVar[RequestInputs | None] = contextvars.ContextVar("wiqa_request", default=None)


def current() -> RequestInputs | None:
    return _current.get()


def activate(inputs: RequestInputs) -> contextvars.Token:
    return _current.set(inputs)


def deactivate(token: contextvars.Token) -> None:
    _current.reset(token)


def collect(
    query_pairs: Iterable[tuple[str, str]],
    body: Any,
    form_pairs: Iterable[tuple[str, str]],
    path: str,
    headers: Iterable[tuple[bytes, bytes]],
) -> RequestInputs:
    inputs = RequestInputs(path=path)
    strings: dict[str, None] = {}  # insertion-ordered set
    ids = inputs.id_values

    def add(value: str) -> None:
        if value and len(strings) < MAX_STRINGS:
            strings[value[:MAX_STRING_LEN]] = None

    for key, value in list(query_pairs) + list(form_pairs):
        add(key)
        add(value)
        if _is_id_key(key) and value and len(ids) < MAX_ID_VALUES:
            ids.add(value)
        if value and _is_secret_key(key):
            inputs.secrets.append(value)
        operator = _bracket_operator(key)
        if operator:
            _add_operator(inputs, {operator: value})
    _walk(body, add, inputs, 0)
    _collect_ids(body, ids, False, 0)
    if isinstance(body, dict):
        inputs.secrets.extend(v for k, v in body.items() if isinstance(k, str) and isinstance(v, str) and v
                              and _is_secret_key(k))
    for segment in path.split("/"):
        add(unquote(segment))
        if segment and len(ids) < MAX_ID_VALUES:
            ids.add(unquote(segment))
    for name, value in headers:
        if name.lower() in TRACKED_HEADERS:
            add(value.decode("latin-1"))
            inputs.header_values.add(value.decode("latin-1")[:MAX_STRING_LEN])
        elif name.lower() == b"host":
            inputs.own_host = value.decode("latin-1").rsplit(":", 1)[0].strip("[]").lower()
        elif name.lower() == b"cookie":
            inputs.cookies.extend(_cookie_values(value.decode("latin-1")))

    inputs.strings = list(strings)
    return inputs


def _is_secret_key(key: str) -> bool:
    from .response_guard import SECRET_KEY

    return bool(SECRET_KEY.search(key))


def _cookie_values(header: str) -> list[str]:
    values = []
    for part in header.split(";")[:MAX_COOKIES]:
        if "=" in part:
            value = unquote(part.split("=", 1)[1].strip().strip('"'))
            if value:
                values.append(value[:MAX_STRING_LEN])
    return values


def _is_id_key(key: str) -> bool:
    from .idor import ID_KEY  # local: idor imports this module

    return bool(ID_KEY.search(key.split("[")[0]))


def _collect_ids(node: Any, ids: set[str], under_id_key: bool, depth: int) -> None:
    """Values of id-like JSON fields ({"order_id": 1053}, {"ids": ["a", "b"]}), numbers included."""
    if depth > MAX_DEPTH or len(ids) >= MAX_ID_VALUES:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            _collect_ids(value, ids, isinstance(key, str) and _is_id_key(key), depth + 1)
    elif isinstance(node, list):
        for item in node:
            _collect_ids(item, ids, under_id_key, depth + 1)
    elif under_id_key and isinstance(node, (str, int)) and not isinstance(node, bool):
        ids.add(str(node))


def _bracket_operator(key: str) -> str | None:
    """password[$ne] -> "$ne" (the shape qs-style parsers turn into {"$ne": value})."""
    start = key.find("[$")
    if start == -1 or not key.endswith("]"):
        return None
    return key[start + 1:-1].strip()


def _add_operator(inputs: RequestInputs, value: dict) -> None:
    if len(inputs.operator_values) < MAX_OPERATOR_VALUES:
        inputs.operator_values.append(value)


def _walk(node: Any, add: Callable[[str], None], inputs: RequestInputs, depth: int) -> None:
    if depth > MAX_DEPTH:
        return
    if isinstance(node, dict):
        if any(str(k).startswith("$") for k in node):
            _add_operator(inputs, node)
        for key, value in node.items():
            add(str(key))
            _walk(value, add, inputs, depth + 1)
    elif isinstance(node, list):
        for item in node:
            _walk(item, add, inputs, depth + 1)
    elif isinstance(node, str):
        add(node)
