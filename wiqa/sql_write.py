"""What an INSERT or UPDATE writes, column by column.

A user's text may be inside the statement, so it is read in one pass: every pattern below that opens something
also takes what never closes, and none goes back over the text.
"""
from __future__ import annotations

import re
from typing import Any

MISSING = object()

_COMMON = r"|/\*[\s\S]*?(?:\*/|\Z)|%s\b|\w+|\s+|[^\w\s]"
_STANDARD = re.compile(r"""'[^']*(?:''[^']*)*(?:'|\Z)|"[^"]*(?:"|\Z)|`[^`]*(?:`|\Z)|--[^\n]*""" + _COMMON)
# MySQL: a backslash escapes inside a string, # opens a comment, and -- does only before a blank
_MYSQL = re.compile(r"""'[^'\\]*(?:(?:\\[\s\S]?|'')[^'\\]*)*(?:'|\Z)|"[^"\\]*(?:(?:\\[\s\S]?|"")[^"\\]*)*(?:"|\Z)"""
                    r"""|`[^`]*(?:`|\Z)|--(?=\s|\Z)[^\n]*|\#[^\n]*""" + _COMMON)
_TWO_READINGS = re.compile(r"[\\#]|--")  # only these make the two differ
_COMMENT = re.compile(r"--|/\*|#")

_INSERT = re.compile(r"\s*(?:insert|replace)\s+(?:or\s+\w+\s+)?into\s+[^\s(][^(]*\(([^)]*)\)\s*values\s*\(",
                     re.IGNORECASE)
_UPDATE = re.compile(r"\s*update\s+\S+\s+set\s", re.IGNORECASE)
_VALUE = re.compile(r"%\(\w+\)s|[:@$]?[^\s:]+")


def _unquote(name: str) -> str:
    return re.sub(r'^[`"\[]|[`"\]]$', "", name.strip()).split(".")[-1]


def _without_comments(sql: str, mysql: bool) -> str:
    if not _COMMENT.search(sql):
        return sql
    marks = ("--", "/*", "#") if mysql else ("--", "/*")
    return "".join(" " if token.startswith(marks) else token
                   for token in (_MYSQL if mysql else _STANDARD).findall(sql))


def _parts(clause: str, mysql: bool) -> list[tuple[str, int]]:
    """The comma-separated parts of a VALUES list or a SET clause: (text, how many ? or %s are in it)."""
    out: list[tuple[str, int]] = []
    text: list[str] = []
    marks = depth = 0
    for found in (_MYSQL if mysql else _STANDARD).finditer(clause):
        token = found.group()
        named = bool(text) and text[-1] in (":", "@", "$", ".")  # :where is a parameter, x.where a column
        if depth == 0 and (token == ")" or (token.lower() in ("where", "returning") and not named)):
            break
        if depth == 0 and token == ",":
            out.append(("".join(text).strip(), marks))
            text, marks = [], 0
            continue
        if token == "(":
            depth += 1
        elif token == ")":
            depth -= 1
        elif token in ("?", "%s"):
            marks += 1
        text.append(token)
    return [*out, ("".join(text).strip(), marks)]


def _literal(item: str, mysql: bool) -> str:
    """'O''Brien' -> O'Brien; anything else as it is."""
    if len(item) < 2 or item[0] not in "'\"" or item[-1] != item[0]:
        return item
    text = item[1:-1].replace(item[0] * 2, item[0])
    return re.sub(r"\\([\s\S])", r"\1", text) if mysql else text


def _first_item(written: str, mysql: bool) -> str:
    """A value starts with a quoted text ('x', E'x', N'x') or a word, a number or a parameter."""
    text = re.sub(r"^[en](?=')", "", written, flags=re.IGNORECASE)
    pattern = (_MYSQL if mysql else _STANDARD) if text[:1] in ("'", '"') else _VALUE
    found = pattern.match(text)
    return found.group() if found else ""


def column_values(sql: str, params: Any, mysql: bool = False) -> list[tuple[str, Any]]:
    """(column, value) pairs an INSERT or UPDATE writes, each value read from the bound parameters
    (?, %s, $1, :name, %(name)s) or from the literal in the text."""
    sql = _without_comments(sql, mysql)
    positional = list(params) if isinstance(params, (list, tuple)) else []
    named = params if isinstance(params, dict) else {}
    cursor = [0]

    def value_of(written: str, marks: int) -> Any:
        index = cursor[0]
        cursor[0] += marks
        if not written:
            return ""  # a statement may hold thousands of these
        item = _first_item(written, mysql)
        if re.fullmatch(r"\$\d+", item):
            index = int(item[1:]) - 1
            return positional[index] if 0 <= index < len(positional) else MISSING
        if item in ("?", "%s"):
            return positional[index] if index < len(positional) else MISSING
        match = re.fullmatch(r"%\((\w+)\)s|[:@$]([A-Za-z_]\w*)", item)
        if match:
            return named.get(match.group(1) or match.group(2), MISSING)
        return _literal(item, mysql)

    insert = _INSERT.match(sql)
    if insert:
        columns = [_unquote(c) for c in insert.group(1).split(",")]
        values = [value_of(*part) for part in _parts(sql[insert.end():], mysql)]
        return [(c, values[i] if i < len(values) else MISSING) for i, c in enumerate(columns)]
    update = _UPDATE.match(sql)
    if not update:
        return []
    out = []
    for written, marks in _parts(sql[update.end():], mysql):
        column, _, value = written.partition("=")
        out.append((_unquote(column), value_of(value.strip(), marks)))
    return out


def written_columns(sql: str, params: Any) -> list[tuple[str, Any]]:
    """The same, for a caller that does not know which database reads the statement: both readings when they
    may differ."""
    standard = column_values(sql, params)
    return [*standard, *column_values(sql, params, mysql=True)] if _TWO_READINGS.search(sql) else standard
