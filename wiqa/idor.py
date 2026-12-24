"""IDOR (broken object-level access): a user opening a record that belongs to someone else.

A request is never judged by its ids alone. Walking 1050, 1051, ... 1056 is normal when those orders
are yours, so sequences are not a signal. Ownership is. A finding needs all of:
  1. the app said who the user is:     wiqa.set_user(user.id)            (in its auth dependency)
  2. the app said what "owned" means:  wiqa.owned_by("orders", "owner_id")
  3. the user named the record:        its id is in the URL path or in an id-like field (order_id, ids...)
  4. the record that came back from the database is owned by someone else, and is not shared.
Admins (set_user(..., admin=True)), team access (also=[team_id]) and public records (shared_if=...)
never fire. Requests where set_user was not called (anonymous endpoints) are not checked.

Repeated IDOR findings count as attacks, so ban_after bans a client walking through other users' ids,
while a client walking through their own never collects a single strike.

Covered: MongoDB (reads, writes, bulk_write, aggregate by its first $match stages, and any query that
filters on another user's owner value), SQLAlchemy ORM objects (load event), Django models (post_init),
and SQL statements that name a record (sql_owner.py): written by hand on a table declared with sql=True,
or made by a declared model's bulk update()/delete()/values(). Writes on MongoDB are checked before they run, with one extra lookup of the owner field; a
read whose projection leaves the owner out gets the same lookup.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from . import context
from .detect import Finding

# case matters for camelCase (orderId), so "paid", "valid" or "android" are not id fields
ID_KEY = re.compile(r"(^|[_\-.])(?i:id|ids|pk|uuid|uid)$|[a-z](Id|Ids|ID|IDs|Uuid|UUID)$|^(?i:id|ids|pk|uuid|uid)$")
MONGO_WRITE_ONE = ("update_one", "replace_one", "delete_one",
                   "find_one_and_update", "find_one_and_replace", "find_one_and_delete")
MONGO_READ_ONE = ("find_one",)
MONGO_READ_MANY = ("find",)
MONGO_MANY = ("find", "update_many", "delete_many", "aggregate")
RECORD_KEYS = ("_id", "id", "uuid", "pk", "rowid")


@dataclass(frozen=True)
class Rule:
    field: str
    shared_if: Callable[[Any], bool] | None = None
    monitor: bool = False  # log only, even when the middleware blocks: for rolling a new rule out safely


@dataclass(frozen=True)
class TableRule(Rule):
    location: str = ""
    key: str | None = None  # the primary key's column
    model: bool = False  # a mapped class, whose loaded objects are judged by its own event


_collection_rules: dict[str, Rule] = {}
table_rules: dict[str, TableRule] = {}  # SQL tables by lower-case name, see sql_owner.py


def owned_by(target: Any, field: str = "owner_id", shared_if: Callable[[Any], bool] | None = None,
             monitor: bool = False, sql: bool = False) -> None:
    """Declare that records of `target` belong to the user in `field`.

    target: a MongoDB collection name ("orders"), a SQLAlchemy mapped class, or a Django model class.
    sql: target is a SQL table: statements written by hand that name one of its records are checked too.
    shared_if: optional record -> bool; True means everyone may open it (a public project, a listing).
    monitor: only log this rule's findings, even in block mode. Start new rules this way for a week.
    """
    _seen.declared = True
    rule = Rule(field, shared_if, monitor)
    if isinstance(target, str):
        if sql:
            table = target.split(".")[-1].lower()
            table_rules[table] = TableRule(field, shared_if, monitor, f"sql.{table}")
        else:
            _collection_rules[target] = rule
        return
    if _is_django_model(target):
        _watch_django(target, rule)
        return
    _watch_sqlalchemy(target, rule)


def set_user(user_id: Any, *, also: Iterable[Any] = (), admin: bool = False) -> None:
    """Tell Wiqa who is making this request. Call it where your app authenticates the user.

    also: other owner values this user may open (their company, team or parent account).
    admin: skip ownership checks for this request.
    Outside a request (scripts, jobs) it does nothing.
    """
    inputs = context.current()
    if inputs is None or user_id is None:
        return
    _seen.user = True
    inputs.user_set = True
    inputs.admin = admin
    inputs.owners = frozenset(str(v) for v in (user_id, *also) if v is not None)


def clear_rules() -> None:
    """Forget the rules on collections and tables (tests)."""
    _collection_rules.clear()
    table_rules.clear()
    _seen.__init__()


# ---------- the decision ----------

class _Seen:
    """owned_by without set_user protects nothing, and nothing else would show it."""

    def __init__(self) -> None:
        self.declared = self.user = False
        self.without = 0


_seen = _Seen()
_ENOUGH_REQUESTS = 100


def checked(inputs: context.RequestInputs | None) -> bool:
    if inputs is None:
        return False
    if inputs.user_set:
        return not inputs.admin
    if _seen.declared and not _seen.user and not inputs.no_user:
        inputs.no_user = True
        _seen.without += 1
        if _seen.without == _ENOUGH_REQUESTS:
            logging.getLogger("wiqa").warning(
                "wiqa: owned_by is set, but %d requests used the database and none of them called wiqa.set_user(id), "
                "so no record has been checked. Call it where the app signs the user in (if these visitors had no account, "
                "all is well).", _ENOUGH_REQUESTS)
    return False


def check_record(rule: Rule, owner: Any, record: Any, named: bool,
                 inputs: context.RequestInputs, location: str) -> list[Finding]:
    """One record that came back: is it someone else's, and did the user ask for it by id?"""
    if not named or owner is None or str(owner) in inputs.owners:
        return []
    if rule.shared_if is not None:
        try:
            if rule.shared_if(record):
                return []
        except Exception:  # a broken shared_if must not turn into a block
            return []
    return [Finding("idor", location, "other-owner")]


def emit(rule: Rule, findings: list[Finding], inputs: context.RequestInputs) -> None:
    for finding in findings:
        if rule.monitor:
            key = (finding.kind, finding.location, finding.detail)
            if key not in inputs.seen:
                inputs.seen.add(key)
                inputs.note(finding)  # logged, never blocked, not counted as an attack
        else:
            inputs.handle(finding)


def is_named(values: Iterable[Any], inputs: context.RequestInputs) -> bool:
    return any(not isinstance(v, (bool, dict, list)) and v is not None and str(v) in inputs.id_values
               for v in values)


# ---------- MongoDB ----------

def mongo_rule(collection: Any) -> Rule | None:
    return _collection_rules.get(getattr(collection, "name", "")) if _collection_rules else None


def _filter_fields(spec: Any) -> list[tuple[str, Any]]:
    """Top-level equality fields of a filter, including inside $and and {"$eq": v}."""
    pairs: list[tuple[str, Any]] = []
    if not isinstance(spec, dict):
        return pairs
    for key, value in spec.items():
        if key == "$and" and isinstance(value, list):
            for part in value:
                pairs.extend(_filter_fields(part))
        elif isinstance(key, str) and not key.startswith("$"):
            if isinstance(value, dict) and "$eq" in value:
                value = value["$eq"]
            pairs.append((key, value))
    return pairs


def _or_fields(spec: Any) -> list[tuple[str, Any]]:
    """The fields inside $or, also under $and: any of them may be how the user named the record."""
    if not isinstance(spec, dict):
        return []
    pairs: list[tuple[str, Any]] = []
    branches, groups = spec.get("$or"), spec.get("$and")
    for part in branches if isinstance(branches, (list, tuple)) else ():
        pairs += _filter_fields(part) + _or_fields(part)
    for part in groups if isinstance(groups, (list, tuple)) else ():
        pairs += _or_fields(part)
    return pairs


def _values(raw: Any) -> list[Any]:
    listed = raw.get("$in") if isinstance(raw, dict) else None
    return list(listed) if isinstance(listed, (list, tuple, set)) else [raw]


@dataclass
class MongoPlan:
    rule: Rule
    location: str
    many: bool  # a call that touches many records
    lookup: bool  # write that needs the owners fetched before it runs
    inspect_result: bool  # read whose returned document is checked
    keys: tuple[str, ...] = ()  # many: the id fields the user named records with
    all_named: bool = True  # every id in the filter came from the user


def mongo_before(collection: Any, method: str, spec: Any, where: str | None = None) -> MongoPlan | None:
    """Checks that need no database access; returns what to do around the call.

    For a call that touches many records only the record's own id counts: a list by a parent's id (the
    comments of a post, the orders of a customer) normally holds other people's records.
    """
    inputs = context.current()
    if not checked(inputs):
        return None
    rule = mongo_rule(collection)
    if rule is None:
        return None
    location = f"mongo.{getattr(collection, 'name', '?')}.{where or method}"
    # find_one(some_id) is pymongo shorthand for {"_id": some_id}
    fields = _filter_fields(spec) if isinstance(spec, dict) else [("_id", spec)]
    owner_values = [v for k, v in fields if k == rule.field]
    if owner_values:
        if all(str(v) in inputs.owners for v in owner_values):
            return None  # the query is scoped to this user: nothing to check
        if is_named(owner_values, inputs):
            emit(rule, [Finding("idor", location, "other-owner-filter")], inputs)
        return None
    either = _or_fields(spec)
    # {"$or": [{"owner_id": me}, {"shared_with": me}]}: the app asked the ownership question itself
    if any(k == rule.field and any(str(v) in inputs.owners for v in _values(raw)) for k, raw in either):
        return None
    many = method in MONGO_MANY
    candidates = [(k, raw) for k, raw in fields + either if not many or k in RECORD_KEYS]
    values = [v for _, raw in candidates for v in _values(raw)]
    if not is_named(values, inputs):
        return None
    return MongoPlan(
        rule, location, many,
        lookup=method in MONGO_WRITE_ONE or (many and method not in MONGO_READ_MANY),  # an aggregate may reshape its records
        inspect_result=method in MONGO_READ_ONE,
        keys=tuple(dict.fromkeys(k for k, _ in candidates)) if many else (),
        all_named=all(is_named([v], inputs) for v in values),
    )


def pipeline_filter(pipeline: Any) -> dict | None:
    """The records an aggregate starts from: its $match stages up to the first stage of another kind."""
    matches = []
    for stage in pipeline if isinstance(pipeline, (list, tuple)) else ():
        if not isinstance(stage, dict) or not isinstance(stage.get("$match"), dict):
            break
        matches.append(stage["$match"])
    return {"$and": matches} if matches else None


def _named_record(plan: MongoPlan, doc: dict, inputs: context.RequestInputs) -> bool:
    """Among many records: did the user name this one? A key the app did not read back counts only when
    every id in the filter was the user's."""
    if not plan.many:
        return True
    return any(is_named([doc[key]], inputs) if key in doc else plan.all_named for key in plan.keys)


def owner_hidden(plan: MongoPlan, doc: Any) -> bool:
    """True when the app's projection left the owner out, so it has to be fetched to be judged."""
    return isinstance(doc, dict) and plan.rule.field not in doc


@context.harmless()
def mongo_check_doc(plan: MongoPlan, doc: Any) -> None:
    inputs = context.current()
    if not checked(inputs) or not isinstance(doc, dict):
        return
    emit(plan.rule, check_record(plan.rule, doc.get(plan.rule.field), doc, _named_record(plan, doc, inputs), inputs,
                                 plan.location), inputs)


def mongo_projection(plan: MongoPlan) -> dict[str, int] | None:
    return None if plan.rule.shared_if is not None else dict.fromkeys((plan.rule.field, *plan.keys), 1)


# ---------- SQLAlchemy ----------

def _watch_sqlalchemy(model: Any, rule: Rule) -> None:
    from sqlalchemy import event, inspect as sa_inspect

    @context.harmless()
    def on_load(target: Any, _context: Any) -> None:
        inputs = context.current()
        if not checked(inputs):
            return
        identity = sa_inspect(target).identity or ()
        location = f"sql.{getattr(model, '__tablename__', model.__name__)}"
        emit(rule, check_record(rule, getattr(target, rule.field, None), target,
                                is_named(identity, inputs), inputs, location), inputs)

    columns = getattr(sa_inspect(model), "columns", {})
    if rule.field in columns:
        table = str(getattr(model, "__tablename__", model.__name__))
        table_rules[table.lower()] = TableRule(columns[rule.field].name, rule.shared_if, rule.monitor, f"sql.{table}",
                                               sa_inspect(model).primary_key[0].name, True)
    if not event.contains(model, "load", on_load):
        event.listen(model, "load", on_load)


# ---------- Django ----------

def _last(table: str) -> str:
    return table.split(".")[-1].strip('"').lower()


def _is_django_model(target: Any) -> bool:
    return isinstance(target, type) and hasattr(target, "_meta") and hasattr(target, "objects")


def _watch_django(model: Any, rule: Rule) -> None:
    from django.db.models.signals import post_init

    @context.harmless()
    def on_init(sender: Any, instance: Any, **kwargs: Any) -> None:
        inputs = context.current()
        if not checked(inputs) or instance.pk is None:
            return
        location = f"django.{model._meta.db_table}"
        emit(rule, check_record(rule, getattr(instance, rule.field, None), instance,
                                is_named([instance.pk], inputs), inputs, location), inputs)

    meta = model._meta
    column = next((f.column for f in meta.concrete_fields if rule.field in (f.attname, f.name)), None)
    if column:
        table_rules[_last(meta.db_table)] = TableRule(column, rule.shared_if, rule.monitor, f"django.{meta.db_table}",
                                                      meta.pk.column, True)
    post_init.connect(on_init, sender=model, weak=False, dispatch_uid=f"wiqa-idor-{model._meta.label}")
