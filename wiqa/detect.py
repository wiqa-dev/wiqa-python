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

MAX_DEPTH = 32
MAX_NODES = 5_000
MAX_REGEX_SCAN_LEN = 2_000

# A group that contains a quantifier and is itself quantified: (a+)+, (\w*)*, (.+){2,}
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,?\d*\})")
# A quantified group with alternation: (a|aa)+
_ALTERNATION_QUANTIFIED = re.compile(r"\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)\s*[+*]")
# A quantifier that closes a group which is itself quantified, at any nesting depth: ((ab)*)+
_QUANTIFIED_CLOSE = re.compile(r"[+*}]\s*\)\s*(?:[+*]|\{\d+,?\d*\})")
MAX_XSS_SCAN_LEN = 20_000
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
    """True when the string looks like a catastrophic-backtracking regex."""
    if len(value) > MAX_REGEX_SCAN_LEN or "(" not in value:
        return False
    return bool(
        _NESTED_QUANTIFIER.search(value)
        or _ALTERNATION_QUANTIFIED.search(value)
        or _QUANTIFIED_CLOSE.search(value)
    )


def xss_risk(value: str) -> bool:
    """True when the string carries markup that would run script if rendered as HTML."""
    if len(value) > MAX_XSS_SCAN_LEN or not any(c in value for c in "<:&%"):
        return False
    decoded = html.unescape(unquote(value)) if ("&" in value or "%" in value) else value
    return bool(_XSS.search(decoded))


def _value_findings(value: str, location: str) -> list[Finding]:
    found = []
    if regex_risk(value):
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
        elif key.startswith("$"):
            findings.append(Finding("nosql-operator", f"query.{key}", key))
        findings.extend(_value_findings(value, f"query.{key}"))
    return findings


def scan_json(data: Any) -> list[Finding]:
    return list(_walk(data, "body", 0, [0]))


def scan_form(pairs: list[tuple[str, str]]) -> list[Finding]:
    """application/x-www-form-urlencoded bodies: same checks as the query string, located under body."""
    return [Finding(f.kind, "body" + f.location[len("query"):], f.detail) for f in scan_query(pairs)]


def _walk(node: Any, path: str, depth: int, count: list[int]) -> Iterator[Finding]:
    count[0] += 1
    if depth > MAX_DEPTH or count[0] > MAX_NODES:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            key_str = str(key)
            if key_str.startswith("$"):
                yield Finding("nosql-operator", path, key_str)
            yield from _walk(value, f"{path}.{key_str}", depth + 1, count)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            yield from _walk(item, f"{path}[{index}]", depth + 1, count)
    elif isinstance(node, str):
        yield from _value_findings(node, path)
