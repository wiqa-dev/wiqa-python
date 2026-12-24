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
from .sql_write import MISSING, written_columns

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


class _Sent:
    """The values sent for one field, looked up instead of compared one by one: a request may spell one field
    in thousands of ways. Text and numbers are equal when they read the same, 1 and "true" are what True is
    stored as."""

    def __init__(self) -> None:
        self.texts: set[str] = set()
        self.lower: set[str] = set()
        self.flags: set[bool] = set()
        self.groups: dict[Any, Any] = {}

    def add(self, value: Any) -> None:
        if isinstance(value, _GROUPS):
            self.groups[_outline(value)] = value
            return
        if isinstance(value, bool):
            self.flags.add(value)
        self.texts.add(str(value))
        self.lower.add(str(value).lower())

    def has(self, value: Any) -> bool:
        if isinstance(value, _GROUPS):
            return bool(self.groups) and self.groups.get(_outline(value), MISSING) == value
        if isinstance(value, bool) and any(text in self.lower for text in _BOOLEAN[value]):
            return True
        text = str(value)
        return text in self.texts or any(text.lower() in _BOOLEAN[flag] for flag in self.flags)


_GROUPS = (dict, list, tuple)


def _outline(value: Any) -> Any:
    """Something to look an object up by, the same for equal ones. What cannot be hashed shares None."""
    def frozen(part: Any) -> Any:
        if isinstance(part, dict):
            return frozenset((k, frozen(v)) for k, v in part.items())
        return (type(part).__name__, *map(frozen, part)) if isinstance(part, (list, tuple)) else part

    try:
        result = frozen(value)
        hash(result)
        return result
    except (TypeError, RecursionError):
        return None


def _fields_of(inputs: context.RequestInputs) -> list[tuple[str, Any]]:
    return inputs.mass_fields


def _enabled(inputs: context.RequestInputs | None) -> bool:
    return bool(inputs is not None and inputs.mass_assignment != "off" and not inputs.admin
                and _fields_of(inputs))


def _sent_by(inputs: context.RequestInputs) -> dict[str, _Sent]:
    """What the request sent for each privileged field."""
    sent: dict[str, _Sent] = {}
    for name, value in _fields_of(inputs):
        sent.setdefault(name, _Sent()).add(value)
    return sent


def _match(sent: dict[str, _Sent], written: Iterable[tuple[str, Any]]) -> str | None:
    return next((name for name, value in written if name in sent and sent[name].has(value)), None)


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


_WRITE = re.compile(r"^\s*(insert|replace|update)\b", re.IGNORECASE)


@context.harmless()
def check_sql(inputs: context.RequestInputs | None, sql: Any, params: Any) -> Finding | None:
    """A SQL write that stores a privileged value from the request, or None. params may be one set or
    a list of sets (executemany)."""
    if not isinstance(sql, str) or not _WRITE.match(sql) or not _enabled(inputs):
        return None
    sets = params if isinstance(params, list) and params and isinstance(params[0], (list, tuple, dict)) else [params]
    sent: dict[str, _Sent] | None = None  # built once, however many rows are written
    for one in sets:
        written = [(plain(c), v) for c, v in written_columns(sql, one)
                   if is_privileged(c) and v is not MISSING]
        if not written:
            continue
        sent = _sent_by(inputs) if sent is None else sent  # type: ignore[arg-type]
        name = _match(sent, written)
        if name:
            return Finding("mass-assignment", "sql", name)
    return None


@context.harmless()
def check_document(inputs: context.RequestInputs | None, doc: Any, location: str) -> Finding | None:
    """A MongoDB write that stores a privileged value from the request, or None."""
    if not _enabled(inputs):
        return None
    sent = _sent_by(inputs)  # type: ignore[arg-type]
    for one in doc if isinstance(doc, (list, tuple)) else [doc]:
        name = _match(sent, written_in_document(one))
        if name:
            return Finding("mass-assignment", location, name)
    return None


@context.harmless()
def check_fields(inputs: context.RequestInputs | None, fields: dict[str, Any], location: str) -> Finding | None:
    """An ORM write (Django model save, SQLAlchemy flush) given the field values it stores."""
    if not _enabled(inputs):
        return None
    written = [(plain(k), v) for k, v in fields.items() if is_privileged(k)]
    name = _match(_sent_by(inputs), written) if written else None  # type: ignore[arg-type]
    return Finding("mass-assignment", location, name) if name else None


def raise_(inputs: context.RequestInputs | None, finding: Finding | None) -> None:
    """Report it: logged, or refused (raised) when mass_assignment is 'block' and wiqa is in block mode."""
    if finding is None or inputs is None:
        return
    if inputs.mass_assignment == "block":
        inputs.handle(finding)
    elif inputs.warn is not None:
        inputs.warn(finding)
