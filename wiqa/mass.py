"""Mass assignment: the app saves the request body as it came.

User(**request.json), user.update(data), {"$set": body}: a client adds a field the form never had,
{"role": "admin"} or {"is_admin": true} or {"balance": 99999}, and the database stores it.

Judged where the write happens: a privileged field (role, admin flags, verified flags, balance and credit,
plan and tier, permissions) is written with the very value the request sent for it. When the app sets the
field itself (role="user" after taking the body), the written value is the app's, not the user's, and
nothing fires. Admins (wiqa.set_user(..., admin=True)) are never flagged.
Logged by default; mass_assignment="block" refuses the write in block mode.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

from . import context
from .detect import Finding

# Fields that decide who a user is and what they may do. Ids (user_id, owner_id) are left to the IDOR check.
PRIVILEGED = frozenset({
    "role", "roles", "admin", "isadmin", "superuser", "issuperuser", "staff", "isstaff", "moderator",
    "ismoderator", "permission", "permissions", "privileges", "accesslevel", "verified", "isverified",
    "emailverified", "phoneverified", "approved", "isapproved", "balance", "credit", "credits", "wallet",
    "plan", "tier", "accounttype", "usertype", "subscription",
})
MAX_DEPTH = 3
MODES = ("log", "block", "off")
_BOOLEAN = {True: ("1", "t", "true"), False: ("0", "f", "false")}
_SEPARATORS = re.compile(r"[_\-\s]")


def plain(key: Any) -> str:
    """role, is_admin, isAdmin, "IsAdmin" -> one spelling."""
    return _SEPARATORS.sub("", str(key).lower())


def is_privileged(key: Any) -> bool:
    return plain(key) in PRIVILEGED


def sent_fields(body: Any) -> list[tuple[str, Any]]:
    """Privileged fields the request body sent, at the top and in nested objects."""
    out: list[tuple[str, Any]] = []

    def walk(node: Any, depth: int) -> None:
        if not isinstance(node, dict) or depth > MAX_DEPTH:
            return
        for key, value in node.items():
            if is_privileged(key) and value not in (None, ""):
                out.append((plain(key), value))
            if isinstance(value, dict):
                walk(value, depth + 1)

    walk(body, 0)
    return out


def _same(a: Any, b: Any) -> bool:
    if a is b or (type(a) is type(b) and a == b):
        return True
    if isinstance(a, bool) and not isinstance(b, (dict, list)):
        return str(b).lower() in _BOOLEAN[a]
    if isinstance(b, bool) and not isinstance(a, (dict, list)):
        return str(a).lower() in _BOOLEAN[b]
    if isinstance(a, (dict, list, tuple)) or isinstance(b, (dict, list, tuple)):
        return a == b
    return str(a) == str(b)


def _fields_of(inputs: context.RequestInputs) -> list[tuple[str, Any]]:
    return sent_fields(inputs.mass_body) + [(plain(k), v) for k, v in inputs.mass_pairs if is_privileged(k) and v]


def _enabled(inputs: context.RequestInputs | None) -> bool:
    return bool(inputs is not None and inputs.mass_assignment != "off" and not inputs.admin
                and _fields_of(inputs))


def _match(inputs: context.RequestInputs, written: Iterable[tuple[str, Any]]) -> str | None:
    sent = _fields_of(inputs)
    for name, value in written:
        for sent_name, sent_value in sent:
            if name == sent_name and _same(value, sent_value):
                return name
    return None


def written_in_document(doc: Any, depth: int = 0, out: list | None = None) -> list[tuple[str, Any]]:
    """Fields of a MongoDB insert/replace document or an update ($set, $setOnInsert, or a plain doc)."""
    out = [] if out is None else out
    if not isinstance(doc, dict) or depth > MAX_DEPTH:
        return out
    for key, value in doc.items():
        key = str(key)
        if key in ("$set", "$setOnInsert"):
            written_in_document(value, depth + 1, out)
        elif key.startswith("$"):
            continue
        else:
            leaf = key.rsplit(".", 1)[-1]
            if is_privileged(leaf):
                out.append((plain(leaf), value))
            if isinstance(value, dict):
                written_in_document(value, depth + 1, out)
    return out


def _unquote(name: str) -> str:
    return re.sub(r'^[`"\[]|[`"\]]$', "", name.strip()).split(".")[-1]


def _literal(text: str) -> str:
    return text[1:-1].replace("''", "'") if len(text) >= 2 and text[0] == text[-1] == "'" else text


def _items(values: str) -> list[str]:
    return [x.strip() for x in re.findall(r"'(?:[^']|'')*'|[^,]+", values)]


_MISSING = object()
_INSERT = re.compile(r"^\s*(?:insert|replace)\s+(?:or\s+\w+\s+)?into\s+[^(]+\(([^)]*)\)\s*values\s*"
                     r"\(((?:'(?:[^']|'')*'|[^)])*)\)", re.IGNORECASE)
_UPDATE = re.compile(r"^\s*update\s+\S+\s+set\s+([\s\S]*?)(?:\s+where\s|\s+returning\s|$)", re.IGNORECASE)
_ASSIGN = re.compile(r"""([`"\[]?[\w.]+[`"\]]?)\s*=\s*('(?:[^']|'')*'|%\(\w+\)s|[^,\s]+)""")


def column_values(sql: str, params: Any) -> list[tuple[str, Any]]:
    """(column, value) pairs an INSERT or UPDATE writes, each value read from the bound parameters
    (?, %s, $1, :name, %(name)s) or from the literal in the text."""
    positional = list(params) if isinstance(params, (list, tuple)) else []
    named = params if isinstance(params, dict) else {}
    cursor = [0]

    def value_of(item: str) -> Any:
        if re.fullmatch(r"\$\d+", item):
            index = int(item[1:]) - 1
            return positional[index] if 0 <= index < len(positional) else _MISSING
        if item in ("?", "%s"):
            index = cursor[0]
            cursor[0] += 1
            return positional[index] if index < len(positional) else _MISSING
        match = re.fullmatch(r"%\((\w+)\)s|[:@$]([A-Za-z_]\w*)", item)
        if match:
            return named.get(match.group(1) or match.group(2), _MISSING)
        return _literal(item)

    insert = _INSERT.match(sql)
    if insert:
        columns = [_unquote(c) for c in insert.group(1).split(",")]
        values = _items(insert.group(2))
        return [(c, value_of(values[i]) if i < len(values) else _MISSING) for i, c in enumerate(columns)]
    update = _UPDATE.match(sql)
    if update:
        return [(_unquote(m.group(1)), value_of(m.group(2))) for m in _ASSIGN.finditer(update.group(1))]
    return []


_WRITE = re.compile(r"^\s*(insert|replace|update)\b", re.IGNORECASE)


@context.harmless()
def check_sql(inputs: context.RequestInputs | None, sql: Any, params: Any) -> Finding | None:
    """A SQL write that stores a privileged value from the request, or None. params may be one set or
    a list of sets (executemany)."""
    if not isinstance(sql, str) or not _WRITE.match(sql) or not _enabled(inputs):
        return None
    sets = params if isinstance(params, list) and params and isinstance(params[0], (list, tuple, dict)) else [params]
    for one in sets:
        written = [(plain(c), v) for c, v in column_values(sql, one) if is_privileged(c) and v is not _MISSING]
        name = _match(inputs, written)  # type: ignore[arg-type]
        if name:
            return Finding("mass-assignment", "sql", name)
    return None


@context.harmless()
def check_document(inputs: context.RequestInputs | None, doc: Any, location: str) -> Finding | None:
    """A MongoDB write that stores a privileged value from the request, or None."""
    if not _enabled(inputs):
        return None
    for one in doc if isinstance(doc, (list, tuple)) else [doc]:
        name = _match(inputs, written_in_document(one))  # type: ignore[arg-type]
        if name:
            return Finding("mass-assignment", location, name)
    return None


@context.harmless()
def check_fields(inputs: context.RequestInputs | None, fields: dict[str, Any], location: str) -> Finding | None:
    """An ORM write (Django model save, SQLAlchemy flush) given the field values it stores."""
    if not _enabled(inputs):
        return None
    name = _match(inputs, [(plain(k), v) for k, v in fields.items() if is_privileged(k)])  # type: ignore[arg-type]
    return Finding("mass-assignment", location, name) if name else None


def raise_(inputs: context.RequestInputs | None, finding: Finding | None) -> None:
    """Report it: logged, or refused (raised) when mass_assignment is 'block' and wiqa is in block mode."""
    if finding is None or inputs is None:
        return
    if inputs.mass_assignment == "block":
        inputs.handle(finding)
    elif inputs.warn is not None:
        inputs.warn(finding)
