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
# JSON Schema / OpenAPI keywords start with "$" but are not MongoDB operators
SCHEMA_KEYS = frozenset({"$schema", "$ref", "$id", "$anchor", "$defs", "$comment", "$vocabulary", "$dynamicRef",
                         "$dynamicAnchor"})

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


@dataclass(frozen=True)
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


def _value_findings(value: str, location: str) -> list[Finding]:
    found = []
    # a sentence that mentions a pattern ("my regex (a+)+ is slow") is prose, not a pattern; a $regex or
    # re.compile built from user text is still judged where it is used
    if "(" in value and not any(c.isspace() for c in value) and regex_risk(value):
        found.append(Finding("regex-dos", location, "nested-quantifier"))
    if xss_risk(value):
        found.append(Finding("xss", location, "script-markup"))
    return found


def scan_query(pairs: list[tuple[str, str]]) -> list[Finding]:
    findings: list[Finding] = []
    for key, value in pairs:
        match = _BRACKET_OPERATOR.search(key)
        if match:
            base = key.split("[", 1)[0]
            findings.append(Finding("nosql-operator", f"query.{base}", match.group(1)))
        elif is_operator_key(key):
            findings.append(Finding("nosql-operator", f"query.{key}", key))
        findings.extend(_value_findings(value, f"query.{key}"))
    return findings


def is_operator_key(key: str) -> bool:
    return key.startswith("$") and key not in SCHEMA_KEYS


def scan_json(data: Any, prefix: str = "body") -> list[Finding]:
    state = [0, ""]  # values visited, overflow reason
    findings = list(_walk(data, prefix, 0, state))
    if state[1]:
        findings.append(Finding("oversized-input", prefix, state[1]))
    return findings


def scan_form(pairs: list[tuple[str, str]]) -> list[Finding]:
    """application/x-www-form-urlencoded bodies: same checks as the query string, located under body."""
    return [Finding(f.kind, "body" + f.location[len("query"):], f.detail) for f in scan_query(pairs)]


def _walk(node: Any, path: str, depth: int, state: list) -> Iterator[Finding]:
    state[0] += 1
    if depth > MAX_DEPTH:
        state[1] = "too-deep"
        return
    if state[0] > MAX_NODES:
        state[1] = "too-many-values"
        return
    if isinstance(node, dict):
        for key, value in node.items():
            key_str = str(key)
            bracket = _BRACKET_OPERATOR.search(key_str)
            if is_operator_key(key_str):
                yield Finding("nosql-operator", path, key_str)
            elif bracket and key_str.endswith("]"):
                yield Finding("nosql-operator", f"{path}.{key_str.split('[', 1)[0]}", bracket.group(1))
            yield from _walk(value, f"{path}.{key_str}", depth + 1, state)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            yield from _walk(item, f"{path}[{index}]", depth + 1, state)
    elif isinstance(node, str):
        yield from _value_findings(node, path)
