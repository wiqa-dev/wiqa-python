"""Query-level SQL injection guard for SQLAlchemy (sync and async engines).

The test is structural, not a blocklist: a user string is an injection only if it appears in the SQL
text the database will parse AND it changes the statement's structure (closes a string literal,
adds a keyword, an operator, a comment or a second statement). Concretely, an occurrence is benign
when it sits entirely inside one string literal / quoted identifier / comment, or when it is exactly
one number or one word. Everything else is flagged.

Consequences:
  * Apps that use bound parameters (the default in SQLAlchemy) never put user text in the SQL string,
    so they can never get a finding, whatever the user typed: Arabic, O'Brien, SQL keywords.
  * Apps that build SQL with f-strings get a finding only when the user's text breaks out of the
    place it was put in, which is exactly what an injection is.
"""
from __future__ import annotations

import re
from typing import Any, Iterator, NamedTuple

from . import context
from .detect import Finding

MAX_STATEMENT_LEN = 200_000
MAX_OCCURRENCES = 20

# Any of these in the user string means it could alter structure; plain words/numbers cannot.
_MEANINGFUL = re.compile(r"""['"`;()=<>|&+\-*/#%\,]|\b(?:or|and|not|union|select|insert|update|delete|drop|
    exec|execute|sleep|benchmark|waitfor|having|order|group|limit|offset|like|null|into|from|where)\b""",
                         re.IGNORECASE | re.VERBOSE)


class Token(NamedTuple):
    kind: str   # string | qident | comment | number | word | param | ws | op
    start: int
    end: int


def _token_pattern(backslash_escapes: bool) -> re.Pattern[str]:
    string = r"'(?:[^'\\]|\\.|'')*(?:'|$)" if backslash_escapes else r"'(?:[^']|'')*(?:'|$)"
    return re.compile(
        rf"""(?P<ws>\s+)
        |(?P<comment>--[^\n]*|\#[^\n]*|/\*.*?(?:\*/|$))
        |(?P<string>[NnEe]?{string})
        |(?P<qident>"(?:[^"]|"")*(?:"|$)|`[^`]*(?:`|$))
        |(?P<param>\?|%s|%\(\w+\)s|:\w+|\$\d+)
        |(?P<number>\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)
        |(?P<word>[^\W\d]\w*)
        |(?P<op>.)""",
        re.DOTALL | re.VERBOSE,
    )


_PATTERNS = {True: _token_pattern(True), False: _token_pattern(False)}


def tokenize(sql: str, dialect: str = "") -> list[Token]:
    pattern = _PATTERNS[dialect in ("mysql", "mariadb")]
    return [Token(m.lastgroup or "op", m.start(), m.end()) for m in pattern.finditer(sql)]


def _benign(tokens: list[Token], start: int, end: int) -> bool:
    overlapping = [t for t in tokens if t.start < end and t.end > start and t.kind != "ws"]
    if len(overlapping) != 1:
        return False
    token = overlapping[0]
    if token.kind in ("string", "qident", "comment"):
        # inside the delimiters, not touching the quotes that open or close it
        return start > token.start and end < token.end
    return token.kind in ("number", "word")


def _occurrences(sql: str, user: str) -> Iterator[int]:
    index = sql.find(user)
    count = 0
    while index != -1 and count < MAX_OCCURRENCES:
        yield index
        count += 1
        index = sql.find(user, index + 1)


def check(sql: str, inputs: context.RequestInputs, dialect: str = "") -> list[Finding]:
    if len(sql) > MAX_STATEMENT_LEN:
        return []
    tokens: list[Token] | None = None
    for user in inputs.strings:
        if user not in sql or not _MEANINGFUL.search(user):
            continue
        tokens = tokens if tokens is not None else tokenize(sql, dialect)
        for start in _occurrences(sql, user):
            if not _benign(tokens, start, start + len(user)):
                return [Finding("sql-injection", f"sql.{dialect or 'db'}", _describe(user))]
    return []


def _describe(user: str) -> str:
    """Short class of the payload for the log; never the raw value."""
    lowered = user.lower()
    for marker, label in (("union", "union"), ("sleep", "time-based"), ("benchmark", "time-based"),
                          ("waitfor", "time-based"), (";", "stacked-query"), ("--", "comment"),
                          ("/*", "comment"), ("#", "comment"), ("'", "quote-breakout"), ('"', "quote-breakout")):
        if marker in lowered:
            return label
    return "structure-change"


def _before_cursor_execute(conn: Any, cursor: Any, statement: str, parameters: Any,
                           ctx: Any, executemany: bool) -> None:
    inputs = context.current()
    if inputs is None or not isinstance(statement, str):
        return
    dialect = getattr(getattr(conn, "dialect", None), "name", "")
    for finding in check(statement, inputs, dialect):
        inputs.handle(finding)


def install() -> list[str]:
    try:
        from sqlalchemy import event
        from sqlalchemy.engine import Engine
    except ImportError:
        return []
    if event.contains(Engine, "before_cursor_execute", _before_cursor_execute):
        return []
    event.listen(Engine, "before_cursor_execute", _before_cursor_execute)
    return ["sqlalchemy.engine.Engine"]
