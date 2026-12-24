"""What the owner declares as wanted, so that it is not reported. Both lists are exact and empty by default;
Wiqa never adds to them by itself."""
from __future__ import annotations

import re
from typing import Callable, Iterable, Mapping, NamedTuple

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


# Checks that refuse a request, so that one path can be spared them. The rest only ever logs.
REFUSING = ("brute-force", "command-injection", "cross-site-request", "error-leak", "idor", "js-injection", "malicious-upload",
            "mass-assignment", "nosql-injection", "nosql-operator", "open-redirect", "oversized-input", "path-traversal",
            "regex-dos", "second-order-injection", "sql-injection", "ssrf", "template-injection", "unsafe-deserialization",
            "xml-external-entity", "xss")


UNREAD = frozenset({"malformed", "unreadable"})


def spares(eased: frozenset[str], finding: Finding) -> bool:
    """Whether this path is spared the finding. A form written so that parsers read it in different ways is not a file
    somebody wants: what else it holds is unknown, so it is refused all the same."""
    return finding.kind in eased and not (finding.kind == "malicious-upload" and finding.detail in UNREAD)


class PathRule(NamedTuple):
    monitor: bool
    kinds: frozenset[str]


def _one_part(part: str) -> bool:
    """One part of a path that stands for "*": nothing a server or a proxy could read as more than one part."""
    return part not in ("", ".", "..") and not re.search(r"[/\\%;?#\x00-\x1f]", part)


def _parts(path: str) -> list[str]:
    return (path[:-1] if len(path) > 1 and path.endswith("/") else path).split("/")


def path_rules(paths: Mapping[str, str | Iterable[str]] | None) -> Callable[[str], PathRule | None]:
    """{"/webhooks/github": "monitor", "/admin/posts/*": ["xss"]}: on that path everything, or the named checks, is only
    logged. A path written in any other way than declared is not the declared one."""
    rules = []
    for route, what in (paths or {}).items():
        kinds = [] if isinstance(what, str) else list(what or ())
        if not route.startswith("/") or not (what == "monitor" or kinds):
            raise ValueError(f'paths looks like {{"/webhooks/github": "monitor", "/admin/posts/*": ["xss"]}}, got {route!r}')
        for kind in kinds:
            if kind not in REFUSING:
                raise ValueError(f"paths: there is no check {kind!r} to turn off. The checks are {', '.join(REFUSING)}")
        rules.append((_parts(route), what == "monitor", kinds))
    if not rules:
        return lambda path: None

    def rule_for(path: str) -> PathRule | None:
        given = _parts(path)
        found = [(monitor, kinds) for route, monitor, kinds in rules if len(route) == len(given)
                 and all(_one_part(g) if r == "*" else r == g for r, g in zip(route, given))]
        return PathRule(any(m for m, _ in found), frozenset(k for _, kinds in found for k in kinds)) if found else None

    return rule_for
