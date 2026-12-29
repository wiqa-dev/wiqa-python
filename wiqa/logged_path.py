"""The path as it is logged. A link that resets a password or accepts an invitation carries its secret in the path, and a log
is read by more people than the link was sent to. What follows such a word becomes ***, and so does a part that looks random.
Numbers, names and slugs stay. The checks and on_finding still get the real path. The same rules as lib/logged-path.js.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable

HIDDEN = "***"
LONGEST_READ = 1000
LONGEST_LOGGED = 300
_BEFORE_A_SECRET = re.compile(
    r"(?:^|[-_.])(?:resets?|tokens?|verify|verification|confirm|confirmation|activate|activation|invite|invites|invitations?"
    r"|magic[-_]?link|unsubscribe|recover|recovery|secrets?|otp|api[-_]?keys?|sessions?)(?:\Z|[-_.])", re.I | re.A)
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I | re.A)
_RUNS = re.compile(r"[A-Za-z0-9]{6,}")
_TURNS = re.compile(r"[A-Za-z]+|[0-9]+")
_LONG = 16  # a secret in one piece, or the shortest written with - and _ in between
_ENCODED = re.compile(r"%[0-9A-Fa-f]{2}")
_CAMEL = re.compile(r"([a-z])([A-Z])")


def _looks_random(part: str) -> bool:
    text = _ENCODED.sub("-", part)  # a letter of another alphabet
    if _UUID.search(text):
        return True
    for run in _RUNS.findall(text):
        turns = len(_TURNS.findall(run))  # letters and numbers take turns more often than in "iphone15pro"
        if turns > 1 and (len(run) >= _LONG or (turns > 3 and len(text) >= _LONG)):
            return True
    return False


def hider(hide_paths: Iterable[str] | None = None) -> Callable[[str], str]:
    """hide_paths=["/share/*"]: what stands in the place of * is hidden too. Returns path -> the path to log."""
    given = [hide_paths] if isinstance(hide_paths, str) else list(hide_paths or [])
    if isinstance(hide_paths, str) or not all(isinstance(rule, str) and rule.startswith("/") for rule in given):
        raise ValueError('hide_paths looks like ["/share/*"]')
    rules = [rule.split("/") for rule in given]

    def hidden(path: str) -> str:
        parts = path[:LONGEST_READ].split("/")
        named = [rule for rule in rules if len(rule) == len(parts) and all(a in ("*", b) for a, b in zip(rule, parts, strict=True))]
        shown, after = [], False
        for i, part in enumerate(parts):
            word = _BEFORE_A_SECRET.search(_CAMEL.sub(r"\1-\2", part)) is not None
            hide = part != "" and (any(rule[i] == "*" for rule in named) or _looks_random(part) or (after and not word))
            after = after or word
            shown.append(HIDDEN if hide else part)
        return "/".join(shown)[:LONGEST_LOGGED]

    return hidden
