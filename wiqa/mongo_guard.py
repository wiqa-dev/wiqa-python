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

import functools
import inspect
from typing import Any, Callable, Iterator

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
    "find_one_and_update", "find_one_and_replace", "find_one_and_delete", "watch", "insert_one", "insert_many",
)
WRITE_ARGS = ("update", "replacement", "document", "documents")
RETURNS_DOCUMENT = ("find_one", "find_one_and_update", "find_one_and_replace", "find_one_and_delete")
CURSOR_METHODS = ("next", "__next__", "__anext__", "to_list")
_PATCHED = "_wiqa_patched"


def check(spec: Any, inputs: context.RequestInputs, location: str) -> list[Finding]:
    """Findings for one query document (filter, update or pipeline) given what the user sent."""
    found: dict[tuple[str, str], Finding] = {}
    for kind, detail in _scan(spec, inputs, 0, [0]):
        found.setdefault((kind, detail), Finding(kind, location, detail))
    return list(found.values())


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
            if key.startswith("$") and key in inputs.strings:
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
    return pattern is not None and pattern in inputs.strings and regex_risk(pattern)


def _js_has_user_text(value: Any, inputs: context.RequestInputs) -> bool:
    code = value.get("body") if isinstance(value, dict) else value
    if not isinstance(code, str):
        return False
    return any(len(s) >= MIN_JS_TAINT_LEN and s in code for s in inputs.strings)


def _guard(collection: Any, method: str, signature: inspect.Signature, args: tuple, kwargs: dict) -> Any:
    """Injection checks on the query documents; returns the filter (for the IDOR check) or None."""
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
    return bound.get("filter")


def _wrap(original: Callable, method: str, find_one: Callable | None) -> Callable:
    signature = inspect.signature(original)
    if inspect.iscoroutinefunction(original):
        @functools.wraps(original)
        async def async_wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
            spec = _guard(self, method, signature, args, kwargs)
            plan = idor.mongo_before(self, method, spec) if spec is not None else None
            if plan is not None and plan.lookup and find_one is not None:
                idor.mongo_check_doc(plan, await find_one(self, spec, idor.mongo_projection(plan)))
            result = await original(self, *args, **kwargs)
            if plan is not None and plan.inspect_result:
                idor.mongo_check_doc(plan, result)
            if method in RETURNS_DOCUMENT:
                stored.absorb(context.current(), result)
            return result
        return async_wrapper

    @functools.wraps(original)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        spec = _guard(self, method, signature, args, kwargs)
        plan = idor.mongo_before(self, method, spec) if spec is not None else None
        if plan is not None and plan.lookup and find_one is not None:
            idor.mongo_check_doc(plan, find_one(self, spec, idor.mongo_projection(plan)))
        result = original(self, *args, **kwargs)
        if plan is not None and plan.inspect_result:
            idor.mongo_check_doc(plan, result)
        if method in RETURNS_DOCUMENT:
            stored.absorb(context.current(), result)
        return result
    return wrapper


def patch_class(cls: type) -> bool:
    """Wrap the query methods of a collection class once. Returns True if it was patched now."""
    if getattr(cls, _PATCHED, False):
        return False
    find_one = cls.__dict__.get("find_one")  # unpatched, for the owner lookup before writes
    find_one = find_one if callable(find_one) else None
    for method in METHODS:
        original = cls.__dict__.get(method)
        if callable(original):
            setattr(cls, method, _wrap(original, method, find_one))
    setattr(cls, _PATCHED, True)
    return True


def _watch_cursors() -> None:
    """Documents read through find()/aggregate() cursors, kept for the second-order check."""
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
        stored.watch_methods(cls, CURSOR_METHODS)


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
    return patched
