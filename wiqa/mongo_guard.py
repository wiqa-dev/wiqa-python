"""Query-level MongoDB guard: inspects the filter/update/pipeline right before pymongo sends it.

A request-level check sees {"$ne": ""} arrive; this guard sees whether it actually reached a query.
It flags only what the user controlled:
  * nosql-injection: an operator object from the request ({"$ne": ""}) or an operator-named key the
    user typed ("$where" as a field name) appears inside the query.
  * js-injection: user text appears inside server-side JavaScript ($where, $function, $accumulator).
  * regex-dos: a user string with nested quantifiers is used as a $regex.
Operators the app wrote itself, like {"age": {"$gt": 18}} or {"name": {"$regex": re.escape(q)}}, are
never flagged, so normal traffic (Arabic text included) cannot trigger it.

Patched: pymongo Collection (sync, and Motor, which runs it in a thread with the request context),
pymongo AsyncCollection, and mongomock Collection when installed (tests and demos).
"""
from __future__ import annotations

import contextvars
import functools
import inspect
import sys
from contextlib import contextmanager
from typing import Any, Callable, Iterable, Iterator

from . import context, idor, mass, stored
from .detect import Finding, regex_risk

MAX_DEPTH = 256        # the same as the request walk: an operator nested deeper is refused there
MAX_NODES = 500_000    # a padded filter cannot push the injected operator past the end of the walk
MIN_JS_TAINT_LEN = 3
JS_OPERATORS = ("$where", "$function", "$accumulator")
QUERY_ARGS = ("filter", "update", "pipeline", "replacement")
METHODS = (
    "find", "find_one", "find_raw_batches", "count_documents", "distinct", "aggregate", "aggregate_raw_batches",
    "update_one", "update_many", "replace_one", "delete_one", "delete_many",
    "find_one_and_update", "find_one_and_replace", "find_one_and_delete", "watch", "insert_one", "insert_many", "bulk_write",
)
BULK = {"UpdateOne": "update_one", "UpdateMany": "update_many", "ReplaceOne": "replace_one",
        "DeleteOne": "delete_one", "DeleteMany": "delete_many"}
WRITE_ARGS = ("update", "replacement", "document", "documents")
RETURNS_DOCUMENT = ("find_one", "find_one_and_update", "find_one_and_replace", "find_one_and_delete")
CURSOR_METHODS = ("next", "__next__", "__anext__", "to_list")
_PATCHED = "_wiqa_patched"


@context.harmless(list)
def check(spec: Any, inputs: context.RequestInputs, location: str) -> list[Finding]:
    """Findings for one query document (filter, update or pipeline) given what the user sent."""
    found: dict[tuple[str, str], Finding] = {}
    for kind, detail in _scan(spec, inputs, 0, [0]):
        found.setdefault((kind, detail), Finding(kind, location, detail))
    return list(found.values())


def _sent(text: str, inputs: context.RequestInputs) -> bool:
    return text in inputs.derived("string-set", frozenset)


def _scan(node: Any, inputs: context.RequestInputs, depth: int, count: list[int]) -> Iterator[tuple[str, str]]:
    count[0] += 1
    if depth > MAX_DEPTH or count[0] > MAX_NODES:
        return
    if isinstance(node, dict):
        operators = [k for k in node if isinstance(k, str) and k.startswith("$")]
        if operators and node in inputs.operator_values:
            yield ("nosql-injection", operators[0])
        for key, value in node.items():
            if not isinstance(key, str):
                continue
            if key.startswith("$") and _sent(key, inputs):
                yield ("nosql-injection", key)
            if key in JS_OPERATORS and _js_has_user_text(value, inputs):
                yield ("js-injection", key)
            if key == "$regex" and _is_risky_user_regex(_pattern_text(value), inputs):
                yield ("regex-dos", "$regex")
            elif key != "$regex":
                yield from _scan(value, inputs, depth + 1, count)
    elif isinstance(node, (list, tuple)):
        for item in node:
            yield from _scan(item, inputs, depth + 1, count)
    elif not isinstance(node, str) and _is_risky_user_regex(_pattern_text(node), inputs):
        # {"name": re.compile(user_text)} -- a compiled pattern used directly as the field value
        yield ("regex-dos", "$regex")


def _pattern_text(value: Any) -> str | None:
    """The regex source of a str, re.Pattern or bson.Regex value; None for anything else."""
    if isinstance(value, str):
        return value
    pattern = getattr(value, "pattern", None)
    if isinstance(pattern, bytes):
        pattern = pattern.decode("utf-8", "replace")
    return pattern if isinstance(pattern, str) else None


def _is_risky_user_regex(pattern: str | None, inputs: context.RequestInputs) -> bool:
    return pattern is not None and _sent(pattern, inputs) and regex_risk(pattern)


def _js_has_user_text(value: Any, inputs: context.RequestInputs) -> bool:
    code = value.get("body") if isinstance(value, dict) else value
    if not isinstance(code, str):
        return False
    return any(len(s) >= MIN_JS_TAINT_LEN and s in code for s in inputs.strings)


@context.harmless()
def _guard(collection: Any, method: str, signature: inspect.Signature, args: tuple, kwargs: dict) -> dict | None:
    """Injection checks on the query documents; returns the call's arguments (for the IDOR check) or None."""
    inputs = context.current()
    if inputs is None:
        return None
    try:
        bound = dict(signature.bind_partial(collection, *args, **kwargs).arguments)
    except TypeError:
        return None  # let the driver raise its own error for a bad call
    # find()/find_raw_batches() are declared as (*args, **kwargs): the filter is the first positional
    extra = bound.pop("kwargs", None) or {}
    bound.update({k: v for k, v in extra.items() if k in QUERY_ARGS})
    varargs = bound.pop("args", None) or ()
    if "filter" not in bound and varargs and method.startswith("find"):
        bound["filter"] = varargs[0]
    name = getattr(collection, "name", "?")
    for arg in QUERY_ARGS:
        if arg in bound and bound[arg] is not None:
            for finding in check(bound[arg], inputs, f"mongo.{name}.{method}"):
                inputs.handle(finding)
    for arg in WRITE_ARGS:
        if bound.get(arg) is not None:
            mass.raise_(inputs, mass.check_document(inputs, bound[arg], f"mongo.{name}.{method}"))
    for operation in _operations(bound):
        for document in (getattr(operation, "_filter", None), getattr(operation, "_doc", None)):
            for finding in check(document, inputs, f"mongo.{name}.{method}") if document is not None else ():
                inputs.handle(finding)
        written = getattr(operation, "_doc", None)
        if written is not None:
            mass.raise_(inputs, mass.check_document(inputs, written, f"mongo.{name}.{method}"))
    return bound


def _operations(bound: dict) -> list[Any]:
    """The operations of a bulk_write."""
    requests = bound.get("requests")
    return list(requests) if isinstance(requests, (list, tuple)) else []


@context.harmless(list)
def _plans(collection: Any, method: str, bound: dict | None) -> list[tuple[idor.MongoPlan, Any]]:
    """The ownership checks around one call, each with the filter it is about."""
    if bound is None:
        return []
    if method == "bulk_write":
        asked = [(BULK.get(type(op).__name__), getattr(op, "_filter", None)) for op in _operations(bound)]
    elif method == "aggregate":
        asked = [(method, idor.pipeline_filter(bound.get("pipeline")))]
    else:
        asked = [(method, bound.get("filter"))]
    found = [(idor.mongo_before(collection, name, spec, method), spec) for name, spec in asked if name and spec is not None]
    return [(plan, spec) for plan, spec in found if plan is not None]


# the driver calling itself (find_one runs find) and wiqa's own lookups are not the app's calls
_inside: contextvars.ContextVar[bool] = contextvars.ContextVar("wiqa_mongo_inside", default=False)


@contextmanager
def _quiet() -> Iterator[None]:
    token = _inside.set(True)
    try:
        yield
    finally:
        _inside.reset(token)


def _order(kwargs: dict) -> dict:
    return {key: kwargs[key] for key in ("sort", "skip") if kwargs.get(key)}


def _hidden_owners(plan: idor.MongoPlan, spec: Any, docs: list[Any], options: dict) -> tuple[Any, bool, dict]:
    """How to read back the owners the app's projection left out: (filter, one record only, options). By _id;
    when _id was left out too, by asking the app's own question again, as which record is which cannot be
    told then."""
    if all("_id" in doc for doc in docs):
        return {"_id": {"$in": [doc["_id"] for doc in docs]}}, False, {}
    return spec, not plan.many, {} if plan.many else options


@context.harmless()
def _judge(collection: Any, plan: idor.MongoPlan, spec: Any, docs: Iterable[Any], options: dict | None = None) -> None:
    """Judge records that were read, fetching the owners first when the app's projection left them out."""
    docs = [doc for doc in docs if isinstance(doc, dict)]
    hidden = [doc for doc in docs if idor.owner_hidden(plan, doc)]
    if hidden:
        query, one, options = _hidden_owners(plan, spec, hidden, options or {})
        projection = idor.mongo_projection(plan)
        with _quiet():
            owners = [collection.find_one(query, projection, **options)] if one else list(collection.find(query, projection))
        docs = [doc for doc in docs if not idor.owner_hidden(plan, doc)] + owners
    for doc in docs:
        idor.mongo_check_doc(plan, doc)


@context.harmless()
async def _judge_async(collection: Any, plan: idor.MongoPlan, spec: Any, docs: Iterable[Any], options: dict | None = None) -> None:
    docs = [doc for doc in docs if isinstance(doc, dict)]
    hidden = [doc for doc in docs if idor.owner_hidden(plan, doc)]
    if hidden:
        query, one, options = _hidden_owners(plan, spec, hidden, options or {})
        projection = idor.mongo_projection(plan)
        with _quiet():
            owners = [await collection.find_one(query, projection, **options)] if one \
                else [doc async for doc in collection.find(query, projection)]
        docs = [doc for doc in docs if not idor.owner_hidden(plan, doc)] + owners
    for doc in docs:
        idor.mongo_check_doc(plan, doc)


def _wrap(original: Callable, method: str) -> Callable:
    signature = inspect.signature(original)
    if inspect.iscoroutinefunction(original):
        @functools.wraps(original)
        async def async_wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
            if _inside.get():
                return await original(self, *args, **kwargs)
            plans = _plans(self, method, _guard(self, method, signature, args, kwargs))
            for plan, spec in plans:
                if plan.lookup:
                    with _quiet():
                        projection = idor.mongo_projection(plan)
                        owners = [d async for d in self.find(spec, projection)] if plan.many \
                            else [await self.find_one(spec, projection)]
                    for doc in owners:
                        idor.mongo_check_doc(plan, doc)
            with _quiet():
                result = await original(self, *args, **kwargs)
            for plan, spec in plans:
                if plan.inspect_result:
                    await _judge_async(self, plan, spec, [result], _order(kwargs))
            if method in RETURNS_DOCUMENT:
                stored.absorb(context.current(), result)
            return result
        return async_wrapper

    @functools.wraps(original)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        if _inside.get():
            return original(self, *args, **kwargs)
        plans = _plans(self, method, _guard(self, method, signature, args, kwargs))
        for plan, spec in plans:
            if plan.lookup:
                with _quiet():
                    projection = idor.mongo_projection(plan)
                    owners = list(self.find(spec, projection)) if plan.many else [self.find_one(spec, projection)]
                for doc in owners:
                    idor.mongo_check_doc(plan, doc)
        with _quiet():
            result = original(self, *args, **kwargs)
        for plan, spec in plans:
            if plan.inspect_result:
                _judge(self, plan, spec, [result], _order(kwargs))
            elif method == "find":
                result._wiqa_plan = (self, plan, spec)  # judged when the cursor reads its documents
        if method in RETURNS_DOCUMENT:
            stored.absorb(context.current(), result)
        return result
    return wrapper


def patch_class(cls: type) -> bool:
    """Wrap the query methods of a collection class once. Returns True if it was patched now."""
    if getattr(cls, _PATCHED, False):
        return False
    for method in METHODS:
        original = cls.__dict__.get(method)
        if callable(original):
            hooked = _wrap(original, method)
            setattr(hooked, _PATCHED, True)
            setattr(cls, method, hooked)
    setattr(cls, _PATCHED, True)
    return True


def _judge_batches(cls: type) -> None:
    """pymongo cursors read documents in batches, all through _refresh(): judge each batch as it arrives,
    before next(), iteration, to_list() or Motor hand anything to the app."""
    original = cls.__dict__.get("_refresh")
    if original is None or getattr(original, _PATCHED, False):
        return
    if inspect.iscoroutinefunction(original):
        @functools.wraps(original)
        async def refresh(self: Any, *args: Any, **kwargs: Any) -> Any:
            count = await original(self, *args, **kwargs)
            plan = getattr(self, "_wiqa_plan", None)
            if plan is not None:
                await _judge_async(*plan, list(self._data))
            return count
    else:
        @functools.wraps(original)
        def refresh(self: Any, *args: Any, **kwargs: Any) -> Any:
            count = original(self, *args, **kwargs)
            plan = getattr(self, "_wiqa_plan", None)
            if plan is not None:
                _judge(*plan, list(self._data))
            return count
    setattr(refresh, _PATCHED, True)
    cls._refresh = refresh  # type: ignore[attr-defined]


def _judge_one_by_one(cls: type) -> None:
    """mongomock's cursor has no batches: each document as it is handed out."""
    for name in ("__next__", "next"):
        original = cls.__dict__.get(name)
        if original is None or getattr(original, _PATCHED, False):
            continue

        def step(self: Any, _original: Callable = original) -> Any:
            doc = _original(self)
            plan = getattr(self, "_wiqa_plan", None)
            if plan is not None:
                _judge(*plan, [doc])
            return doc
        setattr(step, _PATCHED, True)
        setattr(cls, name, functools.update_wrapper(step, original))


def _watch_cursors() -> None:
    """Documents read through find()/aggregate() cursors: judged for ownership, kept for the second-order check."""
    for module, attr in (
        ("pymongo.cursor", "Cursor"), ("pymongo.command_cursor", "CommandCursor"),
        ("pymongo.synchronous.cursor", "Cursor"), ("pymongo.synchronous.command_cursor", "CommandCursor"),
        ("pymongo.asynchronous.cursor", "AsyncCursor"),
        ("pymongo.asynchronous.command_cursor", "AsyncCommandCursor"),
        ("mongomock.collection", "Cursor"),
    ):
        try:
            cls = getattr(__import__(module, fromlist=[attr]), attr)
        except (ImportError, AttributeError):
            continue
        (_judge_one_by_one if module.startswith("mongomock") else _judge_batches)(cls)
        stored.watch_methods(cls, CURSOR_METHODS)


def _rebind_motor() -> None:
    """Motor copies pymongo's methods into its own functions when it is imported. An app that imports Motor
    before wiqa hooks pymongo (the usual order) would keep the unhooked copies: point them at the hooked ones."""
    current: dict[Any, Any] = {}
    for name, module in list(sys.modules.items()):
        if name.startswith("pymongo.") and module is not None:
            for cls in list(vars(module).values()):
                if isinstance(cls, type):
                    current.update({_innermost(fn): fn for fn in vars(cls).values() if hasattr(fn, "__wrapped__")
                                    and _is_hooked(fn)})
    for name, module in list(sys.modules.items()):
        if (name == "motor" or name.startswith("motor.")) and module is not None:
            for cls in list(vars(module).values()):
                for method in list(vars(cls).values()) if isinstance(cls, type) else ():
                    _rebind(method, current)


def _is_hooked(fn: Any) -> bool:
    return getattr(fn, _PATCHED, False) or getattr(fn, "_wiqa_rows", False)


def _innermost(fn: Any) -> Any:
    while _is_hooked(fn):
        fn = fn.__wrapped__
    return fn


def _rebind(method: Any, current: dict[Any, Any]) -> None:
    if _is_hooked(method):  # wiqa's own wrapper (Motor's modules also hold pymongo's classes)
        return
    for cell in getattr(method, "__closure__", None) or ():
        try:
            held = cell.cell_contents
        except ValueError:  # an empty cell
            continue
        if inspect.isfunction(held) and _innermost(held) in current:
            cell.cell_contents = current[_innermost(held)]


def install() -> list[str]:
    """Patch every MongoDB driver that is importable. Safe to call more than once."""
    _watch_cursors()
    patched = []
    for module, attr in (
        ("pymongo.collection", "Collection"),
        ("pymongo.asynchronous.collection", "AsyncCollection"),
        ("pymongo.synchronous.collection", "Collection"),
        ("mongomock.collection", "Collection"),
    ):
        try:
            cls = getattr(__import__(module, fromlist=[attr]), attr)
        except (ImportError, AttributeError):
            continue
        if patch_class(cls):
            patched.append(f"{module}.{attr}")
    _rebind_motor()
    return patched
