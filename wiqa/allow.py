"""What the owner declares as wanted, so that it is not reported. Both lists are exact and empty by default;
Wiqa never adds to them by itself."""
from __future__ import annotations

import re
from typing import Callable, Iterable, Mapping

from .detect import Finding

_ENTRY = re.compile(r"(\[[0-9a-f:.]+\]|[^:/\s@?#]+):([0-9]{1,5})", re.IGNORECASE)


def normalize_internal_hosts(entries: Iterable[str] | None) -> frozenset[tuple[str, int]]:
    """["10.0.0.5:6379", "db.internal:5432", "[::1]:9000"] as (host, port) pairs."""
    if isinstance(entries, str):
        raise ValueError("internal_hosts is a list: [\"10.0.0.5:6379\"]")
    hosts = set()
    for entry in entries or ():
        match = _ENTRY.fullmatch(str(entry).strip())
        if not match:
            raise ValueError(f"internal_hosts entries look like 'host:port', got {entry!r}")
        hosts.add((match.group(1).strip("[]").rstrip(".").lower(), int(match.group(2))))
    return frozenset(hosts)


def _segments(path: str) -> list[str]:
    return path.rstrip("/").split("/")


def _field_path(key: str) -> str:
    """"blocks[2].html", "blocks[2][html]" and "blocks.html" name the same field."""
    return re.sub(r"\[([^\[\]]+)\]", r".\1", re.sub(r"\[[0-9]*\]", "", key))


def html_rule(fields: Mapping[str, Iterable[str]] | None) -> Callable[[str, Finding], bool]:
    """{"/admin/posts": ["content"], "/posts/*": ["blocks.html"]}: "*" stands for one part of the path."""
    rules = []
    for route, names in (fields or {}).items():
        if not route.startswith("/") or isinstance(names, str):
            raise ValueError("html_fields looks like {\"/admin/posts\": [\"content\"]}")
        rules.append((_segments(route), frozenset(names)))

    def allowed(path: str, finding: Finding) -> bool:
        if not rules or finding.kind != "xss" or not finding.location.startswith("body."):
            return False
        name = _field_path(finding.location[len("body."):])
        parts = _segments(path)
        return any(name in names and len(route) == len(parts)
                   and all(p != "" if r == "*" else r == p for r, p in zip(route, parts))
                   for route, names in rules)

    return allowed
