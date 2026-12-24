"""Detectors for MongoDB injection in request input.

Three checks, all chosen to stay silent on normal text (Arabic, names like O'Brien, plain search terms):
  * nosql-operator: a key that starts with "$" (e.g. {"password": {"$ne": ""}} or ?password[$ne]=),
    which turns a value the app expected into a MongoDB query operator.
  * regex-dos: a value with a nested quantifier such as (a+)+ that can stall a $regex search.
  * xss: markup that runs script when rendered: a <script>/<iframe>/<object>-type tag, an event
    handler inside a tag (<img onerror=...>), or a javascript:/vbscript:/data:text/html URL.
    Plain "<", "<3", "a < b" and HTML that cannot run script do not match.

SQL injection is checked at query level (sql_guard), where it can be judged without guessing.
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import Any, Iterator
from urllib.parse import unquote

# Generous on purpose: a request is scanned whole, and one too big or too deep to scan is reported as
# oversized-input rather than half-checked (padding must never hide a payload).
MAX_DEPTH = 256
MAX_NODES = 500_000
# These start with "$" but do nothing in a MongoDB filter: JSON Schema and OpenAPI, and typed values as MongoDB
# exports them ({"$oid": "..."})
SCHEMA_KEYS = frozenset({"$schema", "$ref", "$id", "$anchor", "$defs", "$comment", "$vocabulary", "$dynamicRef",
                         "$dynamicAnchor", "$oid", "$date", "$numberLong", "$numberInt", "$numberDouble",
                         "$numberDecimal", "$binary", "$uuid", "$timestamp", "$minKey", "$maxKey", "$symbol"})
# OData (?$top=10): a name in the address, whose value is text. In a JSON body $filter is a MongoDB expression.
ODATA_KEYS = frozenset({"$filter", "$select", "$top", "$skip", "$orderby", "$count", "$expand", "$format", "$search"})

# A group that contains a quantifier and is itself quantified: (a+)+, (\w*)*, (.+){2,}
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,?\d*\})")
# A quantified group with alternation: (a|aa)+
_ALTERNATION_QUANTIFIED = re.compile(r"\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)\s*[+*]")
# A quantifier that closes a group which is itself quantified, at any nesting depth: ((ab)*)+
_QUANTIFIED_CLOSE = re.compile(r"[+*}]\s*\)\s*(?:[+*]|\{\d+,?\d*\})")
_XSS = re.compile(
    r"""<\s*/?\s*(?:script|iframe|frame|frameset|object|embed|applet|base|meta)\b
    |<\s*[a-z][^>]*?[\s/"'](on[a-z]{3,})\s*=
    |(?:^|[=("'`]\s*)\s*(?:java|vb)script\s*:(?=\S)
    |\bdata\s*:\s*text/html""",
    re.IGNORECASE | re.VERBOSE,
)
# Bracket syntax some frameworks turn into nested dicts: password[$ne]=x
_BRACKET_OPERATOR = re.compile(r"\[\s*(\$[A-Za-z]+)\s*\]")


@dataclass(frozen=True, slots=True)
class Finding:
    kind: str       # "nosql-operator" | "regex-dos" | "xss" | query-level kinds (see messages.py)
    location: str   # e.g. "body.password", "query.q"
    detail: str     # operator name or pattern class; never the raw user value


def regex_risk(value: str) -> bool:
    """True when the string looks like a catastrophic-backtracking regex (Rust engine)."""
    if "(" not in value:
        return False
    from . import _engine  # local: _engine is loaded with the first check, not at import of the types

    return _engine.regex_risk(value)


def xss_risk(value: str) -> bool:
    """True when the string carries markup that would run script if rendered as HTML (Rust engine)."""
    if not any(c in value for c in "<:&%"):
        return False
    from . import _engine

    return _engine.xss_risk(value)


# Rust detect.rs requires '(' for regex and '<', ':', '&' or '%' for XSS.
# '$' is required for an operator key. Delimiters and escapes are never assumed safe.
REQUEST_MARKERS = re.compile(r"[($<:&%]")
_VALUE_MARKERS = re.compile(r"[(<:&%]")


_BATCH_VALUES = 256
_BATCH_CHARS = 262_144


def _batch(events) -> list[Finding]:
    """The engine reads many values in one call. Not all at once: the path of each is kept until then, and a request
    can make its paths far longer than itself."""
    found: list[Finding] = []
    waiting: list = []
    chars = 0
    for event in events:
        waiting.append(event)
        if isinstance(event, tuple):
            chars += len(event[0]) + len(event[1])
        if len(waiting) >= _BATCH_VALUES or chars >= _BATCH_CHARS:
            found.extend(_judge(waiting))
            waiting, chars = [], 0
    if waiting:
        found.extend(_judge(waiting))
    return found


def _judge(events) -> list[Finding]:
    values = [event[0] for event in events if isinstance(event, tuple)]
    hits = {}
    if values:
        from . import _engine
        for index, kind in _engine.scan_values(values):
            if kind == "regex" and any(c.isspace() for c in values[index]):
                continue
            hits.setdefault(index, []).append(kind)
    found = []
    index = 0
    for event in events:
        if isinstance(event, Finding):
            found.append(event)
            continue
        for kind in hits.get(index, ()):
            found.append(Finding("regex-dos" if kind == "regex" else "xss", event[1],
                                 "nested-quantifier" if kind == "regex" else "script-markup"))
        index += 1
    return found


def _value_findings(value: str, location: str) -> list[Finding]:
    return _batch([(value, location)]) if _VALUE_MARKERS.search(value) else []


def _pairs(pairs, prefix):
    for key, value in pairs:
        match = _BRACKET_OPERATOR.search(key)
        if match:
            yield Finding("nosql-operator", prefix + "." + key.split("[", 1)[0], match.group(1))
        elif is_operator_key(key) and not (prefix == "query" and key in ODATA_KEYS):
            yield Finding("nosql-operator", prefix + "." + key, key)
        if _VALUE_MARKERS.search(value):
            yield value, prefix + "." + key


def scan_query(pairs: list[tuple[str, str]]) -> list[Finding]:
    return _batch(_pairs(pairs, "query"))


def scan_request(query_pairs, body, form_pairs, safe_query=False, safe_body=False):
    def events():
        if not safe_query:
            yield from _pairs(query_pairs, "query")
        if body is not None and not isinstance(body, str):
            state = [0, ""]
            yield from _walk(body, "body", 0, state, safe_body)
            if state[1]:
                yield Finding("oversized-input", "body", state[1])
        yield from _pairs(form_pairs, "body")
    return _batch(events())


def is_operator_key(key: str) -> bool:
    return key.startswith("$") and key not in SCHEMA_KEYS


def scan_json(data: Any, prefix: str = "body") -> list[Finding]:
    state = [0, ""]  # values visited, overflow reason
    findings = _batch(_walk(data, prefix, 0, state))
    if state[1]:
        findings.append(Finding("oversized-input", prefix, state[1]))
    return findings


def scan_form(pairs: list[tuple[str, str]]) -> list[Finding]:
    """application/x-www-form-urlencoded bodies: same checks as the query string, located under body."""
    return _batch(_pairs(pairs, "body"))


def _walk(node: Any, path: str, depth: int, state: list, safe: bool = False) -> Iterator[Finding]:
    state[0] += 1
    if depth > MAX_DEPTH:
        state[1] = "too-deep"
        return
    if state[0] > MAX_NODES:
        state[1] = "too-many-values"
        return
    if isinstance(node, dict):
        if safe:
            for value in node.values():
                yield from _walk(value, path, depth + 1, state, True)
            return
        for key, value in node.items():
            key_str = str(key)
            bracket = _BRACKET_OPERATOR.search(key_str)
            if is_operator_key(key_str):
                yield Finding("nosql-operator", path, key_str)
            elif bracket and key_str.endswith("]"):
                yield Finding("nosql-operator", f"{path}.{key_str.split('[', 1)[0]}", bracket.group(1))
            yield from _walk(value, f"{path}.{key_str}", depth + 1, state, safe)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            yield from _walk(item, f"{path}[{index}]", depth + 1, state, safe)
    elif isinstance(node, str) and not safe and _VALUE_MARKERS.search(node):
        yield node, path
