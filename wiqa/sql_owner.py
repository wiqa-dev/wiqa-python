"""Ownership in SQL: statements written by hand, and SQLAlchemy's and Django's bulk update()/delete()/values(),
which load no objects.

    wiqa.owned_by("orders", "owner_id", sql=True)      # a table; model classes are covered by themselves

"UPDATE orders SET ... WHERE id = %s" names one order. When that id is one the user sent, the order's owner
is read first, on the same connection, and the statement runs only if the order is this user's. A statement
that asks about the owner itself (... AND owner_id = %s) is the app doing the check, and is left alone.
"""
from __future__ import annotations

import inspect
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from . import _engine, context, idor
from .detect import Finding

MANY = 1_000
MARK = "/* wiqa owner */ "
_SIMPLE = re.compile(r"[a-z_][a-z0-9_]*")
_broken: set[idor.TableRule] = set()  # rules whose lookup failed: reported once, then left out


def _plain(name: str) -> str:
    return name.split(".")[-1].strip('"`[]').lower()


def _quoted(name: str, like: str) -> str:
    """Written like the statement's own column: quoted when it is, or when it has to be."""
    quote = like[0] if like[:1] in ('"', "`") else "" if _SIMPLE.fullmatch(name) else '"'
    return f"{quote}{name}{quote}"


def _value(token: str, params: Any) -> Any:
    kind, text = token[0], token[1:]
    if kind == "p":
        index = int(text)
        return params[index] if isinstance(params, (list, tuple)) and index < len(params) else None
    if kind == "n":
        name = re.sub(r"^%\(|\)s$|^:", "", text)
        return params.get(name) if isinstance(params, dict) else None
    if text.endswith("'"):
        return text[text.index("'") + 1:-1].replace("''", "'")
    return int(text) if text.isdecimal() else text


@dataclass
class Question:
    """What has to be asked before a statement may run."""

    rule: idor.TableRule
    table: str
    text: str
    values: list[Any]
    params: Any
    inputs: context.RequestInputs = field(repr=False)

    @context.harmless()
    def judge(self, rows: Iterable[dict]) -> None:
        rule = self.rule
        for row in rows:
            owner = row.get("wiqa_owner", row.get(rule.field))
            record = _Row(row) if rule.shared_if else row
            idor.emit(rule, idor.check_record(rule, owner, record, True, self.inputs, rule.location), self.inputs)
        self.inputs.judged.update((self.table, str(v)) for v in self.values)

    def failed(self, error: Exception) -> None:
        """A database that says the column does not exist turns the rule off (asking again would only break the
        app's transaction). After anything else (a timeout, a lost connection) nobody knows whose record it is: in
        block mode the statement does not run, and the app gets the database's error as its own."""
        log = logging.getLogger("wiqa").warning
        if self.rule.field.lower() in str(error).lower():
            _broken.add(self.rule)
            log("wiqa: %s has no column %s (%s), so owned_by(%r, %r) is off for SQL",
                self.table, self.rule.field, error, self.table, self.rule.field)
        elif self.inputs.mode == "block" and not self.rule.monitor:
            raise error
        else:
            log("wiqa: the owner of %s could not be read (%s), so this statement ran unchecked", self.table, error)


class _Row(dict):
    """A row for shared_if: row["public"], row.get("public") and row.public all work."""

    __getattr__ = dict.get


@context.harmless(list)
def questions(sql: Any, params: Any, dialect: str, style: str) -> list[Question]:
    """style: how this driver writes parameters, "?" | "%s" | "$" | ":"."""
    inputs = context.current()
    if not idor.table_rules or not idor.checked(inputs) or not isinstance(sql, str) or sql.startswith(MARK):
        return []
    lower = sql.lower()
    found = [_question(inputs, rule, table, record, params, style)
             for table, rule in idor.table_rules.items() if table in lower and rule not in _broken
             for record in _engine.records_of(sql, dialect, table)]
    return [asked for asked in found if asked is not None]


def _question(inputs: Any, rule: Any, table: str, record: tuple, params: Any, style: str) -> Question | None:
    written, mentioned, selected, conditions = record
    owner = rule.field.lower()
    if owner in mentioned:
        asked = [_value(v, params) for column, values in conditions if _plain(column) == owner for v in values]
        if asked and not any(str(v) in inputs.owners for v in asked) and idor.is_named(asked, inputs):
            idor.emit(rule, [Finding("idor", rule.location, "other-owner-filter")], inputs)
        return None
    if rule.model and owner in selected.lower():
        return None  # the model's own load event judges the objects it loads
    keys = {*idor.RECORD_KEYS, (rule.key or "").lower(), f"{table}_id", f"{table.removesuffix('s')}_id"}
    named = next(((column, values) for column, values in conditions if _plain(column) in keys), None)
    if named is None:
        return None
    column, tokens = named
    values: list[Any] = []
    for token in tokens:
        value = _value(token, params)
        values.extend(value if isinstance(value, (list, tuple, set)) else [value])  # id = ANY(list)
    values = [v for v in values if idor.is_named([v], inputs) and (table, str(v)) not in inputs.judged]
    if not values:
        return None
    # servers take tens of thousands of parameters at most: whole numbers in a long list are written out
    inline = len(values) > MANY and all(type(v) is int for v in values)
    marks = {"$": [f"${i + 1}" for i in range(len(values))], ":": [f":w{i}" for i in range(len(values))]}
    wanted = "*" if rule.shared_if else f"{_quoted(rule.field, column)} AS wiqa_owner"
    text = f"{MARK}SELECT {wanted} FROM {written} WHERE {column} IN ({', '.join(map(str, values) if inline else marks.get(style, [style] * len(values)))})"
    bound = {f"w{i}": v for i, v in enumerate(values)} if style == ":" else values
    if inline:
        bound = type(bound)()
    return Question(rule, table, text, values, bound, inputs)


def _dicts(cursor: Any, rows: Iterable[Any]) -> list[dict]:
    names = [str(d[0]).lower() for d in cursor.description or ()]
    found = []
    for row in rows:
        if hasattr(row, "keys"):  # a dict cursor, sqlite3.Row
            found.append({str(k).lower(): row[k] for k in row.keys()})
        elif isinstance(row, (tuple, list)):
            found.append(dict(zip(names, row)))
    return found


def ask(asked: Question | None, connect: Callable[[], Any]) -> None:
    """Drivers that answer at once. connect() -> a new cursor. Raises when the record is someone else's."""
    if asked is None:
        return
    try:
        cursor = connect()
        try:
            cursor.execute(asked.text, asked.params if isinstance(asked.params, dict) else tuple(asked.params))
            rows = _dicts(cursor, cursor.fetchall())
        finally:
            cursor.close()
    except context.WiqaBlocked:
        raise
    except Exception as error:  # a wrong column name must not take the app down
        asked.failed(error)
        return
    asked.judge(rows)


async def _resolved(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


async def ask_async(asked: Question | None, connect: Callable[[], Any]) -> None:
    if asked is None:
        return
    try:
        cursor = await _resolved(connect())
        try:
            await _resolved(cursor.execute(asked.text, tuple(asked.params)))
            rows = _dicts(cursor, await _resolved(cursor.fetchall()))
        finally:
            await _resolved(cursor.close())
    except context.WiqaBlocked:
        raise
    except Exception as error:
        asked.failed(error)
        return
    asked.judge(rows)
