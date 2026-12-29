"""Second-order injection: an attack saved earlier that goes off when the app reads it back.

A user name like  x' OR 1=1--  or a file title with  ; rm -rf  does nothing when it is stored, and runs
later when the app reads it from the database and puts it into a query or a command by hand. The request
that triggers it carries nothing suspicious, so request-only checks never see it.

While a request runs, text the app reads back from its database (SQL rows, MongoDB documents) is kept for
that request only. When a statement or a shell command is about to run, that text is judged the same way
user input is: stored text that changes the statement's structure is the attack. Stored text used safely
(bound parameters, a value inside a string literal) never fires. Only text that could change a statement
is kept: it needs a quote, a statement separator, a comment, a shell operator or brackets. Numbers, names,
Arabic text and lists like "1,2,3" are never kept.
"""
from __future__ import annotations

import asyncio
import functools
import inspect
import re
from typing import Any, Callable

from . import _engine, context
from .detect import Finding

# Budgets per request, no length limit per text: a stored name padded to any length is still kept.
MAX_STORED = 20_000            # risky texts kept
MAX_STORED_CHARS = 8_000_000   # their total length (the same budget as a request's own text)
MAX_NODES = 500_000            # values visited per result
MAX_DEPTH = 6
MAX_ROWS_AT_ONCE = 1000
MAX_PASSED = 1000              # statements remembered as judged
MIN_LEN = 3
RISKY = re.compile(r"""['"`;|&$<>]|--|/\*|#|\(\s*select\b|\bunion\b""", re.IGNORECASE)


_SIGNS = tuple("'\"`;|&$<>#") + ("--", "/*")


def risky(text: str) -> bool:
    """RISKY.search(text), many times faster on a long ordinary text."""
    for sign in _SIGNS:
        if sign in text:
            return True
    if "(" not in text:
        lower = text.lower()
        if "un" not in lower or "on" not in lower:
            return False
    return RISKY.search(text) is not None


_PLAIN = frozenset((int, float, bool, bytes))  # most values of a row: nothing in them to read


def _keep(inputs: context.RequestInputs, text: str) -> None:
    if len(text) < MIN_LEN or text in inputs.stored or not risky(text):
        return
    used = inputs.cache.get("stored_chars", 0)
    if len(inputs.stored) >= MAX_STORED or used + len(text) > MAX_STORED_CHARS:
        return
    inputs.stored[text] = None
    inputs.cache["stored_chars"] = used + len(text)


def essence(inputs: context.RequestInputs) -> str:
    """The texts that were read back as _engine.may_be_rewritten looks at them."""
    kept = len(inputs.stored)
    count, text = inputs.cache.get("stored_essence", (0, ""))
    if count != kept:
        text += _engine.essence_kept(list(inputs.stored)[count:])
        inputs.cache["stored_essence"] = (kept, text)
    return text


@context.harmless()
def absorb(inputs: context.RequestInputs | None, result: Any) -> None:
    """Keep the risky text found in a database result: rows, a document, or a list of them."""
    if inputs is None or result is None:
        return
    if type(result) is list and len(result) <= MAX_ROWS_AT_ONCE and all(type(row) is tuple for row in result):
        texts = [value for row in result for value in row if value is not None and type(value) not in _PLAIN]
        if all(type(text) is str for text in texts):
            # one look at all of them: what RISKY finds in a text it finds in their line too
            if texts and risky("\0".join(texts)):
                for text in dict.fromkeys(texts):
                    _keep(inputs, text)
            return
    _absorb(inputs, result, 0, MAX_NODES)


def _absorb(inputs, node, depth, remaining):
    if remaining <= 0:
        return remaining
    remaining -= 1
    if depth > MAX_DEPTH:
        return remaining
    if isinstance(node, str):
        _keep(inputs, node)
        return remaining
    if node is None or type(node) in _PLAIN:
        return remaining
    if isinstance(node, dict):
        values = node.values()
    elif isinstance(node, (list, tuple)):
        values = node
    elif hasattr(node, "_mapping") or type(node).__name__ in ("Row", "Record"):
        values = tuple(node)
    else:
        return remaining
    for value in values:
        kind = type(value)
        if kind is str and depth < MAX_DEPTH:
            remaining -= 1
            if len(value) >= MIN_LEN and risky(value):
                _keep(inputs, value)
        elif value is None or kind in _PLAIN:
            remaining -= 1
        else:
            remaining = _absorb(inputs, value, depth + 1, remaining)
        if remaining <= 0:
            break
    return remaining


@context.harmless()
def second_order(inputs: context.RequestInputs | None, about: str,
                 judge: Callable[[list[str]], Finding | None]) -> Finding | None:
    """The second-order finding for a statement or a command, or None. judge(values) -> Finding.
    about: what is judged. The same one again, with nothing read back since it passed, has the same answer."""
    if inputs is None or not inputs.stored:
        return None
    kept = len(inputs.stored)
    passed = inputs.cache.setdefault("stored_passed", {})  # -> how many texts were kept then; none ever goes
    if passed.get(about) == kept:
        return None
    fresh = set(inputs.strings)
    stored = [s for s in inputs.stored if s not in fresh]  # the user's own text is a first-order case
    if not stored:
        return None
    finding = judge(stored)
    if finding is None and len(passed) < MAX_PASSED:
        passed[about] = kept
    return Finding("second-order-injection", finding.location, finding.kind) if finding else None


async def _absorbed(answer: Any) -> Any:
    result = await answer
    absorb(context.current(), result)
    return result


def watch(original: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap a fetch method (fetchone, fetchall, find_one...) so the rows it returns are kept."""
    if getattr(original, "_wiqa_rows", False):
        return original
    if inspect.iscoroutinefunction(original):
        @functools.wraps(original)
        async def async_rows(*args: Any, **kwargs: Any) -> Any:
            result = await original(*args, **kwargs)
            absorb(context.current(), result)
            return result
        async_rows._wiqa_rows = True  # type: ignore[attr-defined]
        return async_rows

    @functools.wraps(original)
    def rows(*args: Any, **kwargs: Any) -> Any:
        result = original(*args, **kwargs)
        if inspect.iscoroutine(result):  # asyncpg's prepared statements and cursors: a plain function around an async one
            return _absorbed(result)
        if isinstance(result, asyncio.Future):  # aiomysql answers fetch* with a finished future
            if result.done() and not result.cancelled() and result.exception() is None:
                absorb(context.current(), result.result())
        else:
            absorb(context.current(), result)
        return result
    rows._wiqa_rows = True  # type: ignore[attr-defined]
    return rows


def watch_methods(cls: Any, names: tuple[str, ...]) -> bool:
    """Wrap the fetch methods a class defines itself. True when any was wrapped now."""
    done = False
    for name in names:
        original = cls.__dict__.get(name)
        if callable(original) and not getattr(original, "_wiqa_rows", False):
            setattr(cls, name, watch(original))
            done = True
    return done
