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
from typing import Any, NamedTuple

from . import _engine, context, idor, mass, sql_owner, stored
from .detect import Finding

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


@context.harmless(list)
def check(sql: str, inputs: context.RequestInputs, dialect: str = "") -> list[Finding]:
    """Judged by the Rust engine (the same one wiqa-node uses): user text that changes the statement,
    or text read back from the database earlier in this request that does (second-order injection).
    The whole statement is judged, however long: a cap would let a padded value slip through."""
    result = _engine.check_sql(sql, inputs.strings, dialect)
    if result:
        return [Finding(*result)]
    second = (stored.second_order(inputs, lambda values: _as_finding(_engine.check_sql(sql, values, dialect)))
              if inputs.stored else None)
    return [second] if second else []


def _as_finding(result: _engine.Result) -> Finding | None:
    return Finding(*result) if result else None


@context.harmless()
def check_write(sql: Any, params: Any, inputs: context.RequestInputs | None) -> None:
    """Mass assignment: a privileged column written with the value the request sent for it."""
    if isinstance(sql, str) and mass._WRITE.match(sql):
        mass.raise_(inputs, mass.check_sql(inputs, sql, params))


_STYLES = {"qmark": "?", "numeric_dollar": "$", "named": ":"}  # the others take %s


def _before_cursor_execute(conn: Any, cursor: Any, statement: str, parameters: Any,
                           ctx: Any, executemany: bool) -> None:
    inputs = context.current()
    if inputs is None or not isinstance(statement, str):
        return
    dialect = getattr(getattr(conn, "dialect", None), "name", "")
    for finding in check(statement, inputs, dialect):
        inputs.handle(finding)
    check_write(statement, parameters, inputs)
    if idor.table_rules:
        style = _STYLES.get(getattr(conn.dialect, "paramstyle", ""), "%s")
        for one in parameters if executemany else (parameters,):
            sql_owner.ask(sql_owner.question(statement, one, dialect, style), conn.connection.cursor)


# rows the app reads back through SQLAlchemy, kept for the second-order check
_FETCH = ("_fetchone_impl", "_fetchmany_impl", "_fetchall_impl", "_fetchiter_impl")


def _watch_rows() -> bool:
    try:
        from sqlalchemy.engine.cursor import CursorResult
    except ImportError:
        return False
    original_iter = CursorResult.__dict__.get("_fetchiter_impl")
    done = stored.watch_methods(CursorResult, tuple(n for n in _FETCH if n != "_fetchiter_impl"))
    if callable(original_iter) and not getattr(original_iter, "_wiqa_rows", False):
        def _fetchiter_impl(self: Any) -> Any:
            inputs = context.current()
            for row in original_iter(self):
                stored.absorb(inputs, row)
                yield row
        _fetchiter_impl._wiqa_rows = True  # type: ignore[attr-defined]
        CursorResult._fetchiter_impl = _fetchiter_impl  # type: ignore[method-assign]
        done = True
    return done


def install() -> list[str]:
    try:
        from sqlalchemy import event
        from sqlalchemy.engine import Engine
    except ImportError:
        return []
    rows = ["sqlalchemy rows"] if _watch_rows() else []
    if event.contains(Engine, "before_cursor_execute", _before_cursor_execute):
        return rows
    event.listen(Engine, "before_cursor_execute", _before_cursor_execute)
    return ["sqlalchemy.engine.Engine"] + rows
