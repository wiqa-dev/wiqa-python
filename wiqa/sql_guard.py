"""Query-level SQL injection guard for SQLAlchemy (sync and async engines).

The test is structural, not a blocklist: a user string is an injection only if it appears in the SQL
text the database will parse AND it changes the statement's structure (closes a string literal,
adds a keyword, an operator, a comment or a second statement). Concretely, an occurrence is benign
when it sits entirely inside one string literal / quoted identifier / comment, or when it is exactly
one number or one word. Everything else is flagged.

Consequences:
  * Apps that use bound parameters (the default in SQLAlchemy) never put user text in the SQL string,
    so the user cannot change it. Text that happens to be in the statement too (a lone quote, "select") is not a
    finding once the same statement has passed in another request.
  * Apps that build SQL with f-strings get a finding only when the user's text breaks out of the
    place it was put in, which is exactly what an injection is.
"""
from __future__ import annotations

import functools
import re
import threading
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


_MAX_KNOWN = 2000
_MAX_KNOWN_LENGTH = 10_000
# Statements that passed: the app wrote this very text in a request that did not hold it. That is no proof that the user
# had no part in it (the app may have turned a text around), so it only excuses what is no attack by itself.
_known: dict[str, None] = {}
_known_lock = threading.Lock()


def _remember(key: str, inputs: context.RequestInputs) -> None:
    if len(key) > _MAX_KNOWN_LENGTH or inputs.overflow or inputs.unread or key in _known:
        return
    with _known_lock:
        _known[key] = None
        if len(_known) > _MAX_KNOWN:
            del _known[next(iter(_known))]


@context.harmless(list)
def check(sql: str, inputs: context.RequestInputs, dialect: str = "") -> list[Finding]:
    """Judged by the Rust engine (the same one wiqa-node uses): user text that changes the statement,
    or text read back from the database earlier in this request that does (second-order injection).
    The whole statement is judged, however long: a cap would let a padded value slip through."""
    key = f"{dialect} {sql}"
    passed = key in _known
    if passed and _is_nothing_to(sql, inputs):
        return []
    strings = inputs.strings
    # the very same statement again, with nothing more sent or read back since it passed in this request
    now = (sql, dialect, len(strings), len(inputs.stored))
    before = inputs.cache.get("sql_judged")
    if before is not None and before[0] is strings and before[1] == now:
        return []
    judge = _engine.check_rewritten if passed else _engine.check_sql
    # A user who types ' or "select" shares those with most statements. The same text already passed in a request without
    # them, so only a text that could be an attack by itself is looked for in it.
    finding, clean = inputs.first_of(
        lambda: None if passed else _as_finding(_engine.check_sql(sql, inputs.strings, dialect)),
        lambda: _as_finding(_engine.check_rewritten(sql, inputs.strings, dialect, lambda: inputs.forms("sql", len(sql))))
        if _engine.may_be_rewritten(sql, inputs.essence) else None,
        lambda: stored.second_order(inputs, f"{'known' if passed else 'new'} {key}", lambda values: _as_finding(judge(sql, values, dialect))))
    if clean:
        _remember(key, inputs)
        inputs.cache["sql_judged"] = (strings, now)
    return [] if finding is None else [finding]


def _is_nothing_to(sql: str, inputs: context.RequestInputs) -> bool:
    """Can nothing that was sent or read back stand in this statement as an attack? Asked of one that passed before, where only
    an attack by itself counts, and while nobody read the request: True is certain, and spares reading it."""
    sent = inputs.unread_essence()
    if sent is None:
        return False
    # the very same statement again, with nothing more read back
    now = (sql, len(inputs.stored))
    if inputs.cache.get("nothing_to") == now:
        return True
    if _engine.may_be_rewritten(sql, lambda: sent) or _engine.may_be_rewritten(sql, lambda: stored.essence(inputs)):
        return False
    inputs.cache["nothing_to"] = now
    return True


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
            for asked in sql_owner.questions(statement, one, dialect, style):
                sql_owner.ask(asked, conn.connection.cursor)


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
        CursorResult._fetchiter_impl = functools.update_wrapper(_fetchiter_impl, original_iter)  # type: ignore[method-assign]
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
