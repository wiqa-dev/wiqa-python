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

    def add(value: str) -> None:
        if value and len(strings) < MAX_STRINGS:
            strings[value[:MAX_STRING_LEN]] = None

    for key, value in list(query_pairs) + list(form_pairs):
        add(key)
        add(value)
        operator = _bracket_operator(key)
        if operator:
            _add_operator(inputs, {operator: value})
    _walk(body, add, inputs, 0)
    for segment in path.split("/"):
        add(unquote(segment))
    for name, value in headers:
        if name.lower() in TRACKED_HEADERS:
            add(value.decode("latin-1"))

    inputs.strings = list(strings)
    return inputs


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
