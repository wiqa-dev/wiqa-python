"""Detectors for MongoDB injection in request input.

Two checks, both chosen to stay silent on normal text (Arabic, names like O'Brien, plain search terms):
  * nosql-operator: a key that starts with "$" (e.g. {"password": {"$ne": ""}} or ?password[$ne]=),
    which turns a value the app expected into a MongoDB query operator.
  * regex-dos: a value with a nested quantifier such as (a+)+ that can stall a $regex search.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterator

MAX_DEPTH = 32
MAX_NODES = 5_000
MAX_REGEX_SCAN_LEN = 2_000

# A group that contains a quantifier and is itself quantified: (a+)+, (\w*)*, (.+){2,}
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,?\d*\})")
# A quantified group with alternation: (a|aa)+
_ALTERNATION_QUANTIFIED = re.compile(r"\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)\s*[+*]")
# A quantifier that closes a group which is itself quantified, at any nesting depth: ((ab)*)+
_QUANTIFIED_CLOSE = re.compile(r"[+*}]\s*\)\s*(?:[+*]|\{\d+,?\d*\})")
# Bracket syntax some frameworks turn into nested dicts: password[$ne]=x
_BRACKET_OPERATOR = re.compile(r"\[\s*(\$[A-Za-z]+)\s*\]")


@dataclass(frozen=True)
class Finding:
    kind: str       # "nosql-operator" | "regex-dos"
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


def scan_query(pairs: list[tuple[str, str]]) -> list[Finding]:
    findings: list[Finding] = []
    for key, value in pairs:
        match = _BRACKET_OPERATOR.search(key)
        if match:
            base = key.split("[", 1)[0]
            findings.append(Finding("nosql-operator", f"query.{base}", match.group(1)))
        elif key.startswith("$"):
            findings.append(Finding("nosql-operator", f"query.{key}", key))
        if regex_risk(value):
            findings.append(Finding("regex-dos", f"query.{key}", "nested-quantifier"))
    return findings


def scan_json(data: Any) -> list[Finding]:
    return list(_walk(data, "body", 0, [0]))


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
    elif isinstance(node, str) and regex_risk(node):
        yield Finding("regex-dos", path, "nested-quantifier")
