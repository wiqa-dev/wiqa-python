"""pytest plugin for run.py: Wiqa is on and every call counts as made during a request.

Loaded with `-p wiqa_plugin` before a library's own test suite. The request is on in every thread and task
(the library's tests start their own), so the suite says whether Wiqa changes anything the library promises.
WIQA_MODE is monitor or block. What happened is appended to the file named in WIQA_UPSTREAM_LOG, one line each:
FAULT (a mistake of wiqa's own), FINDING (a check fired) and BLOCKED (a call refused), with the test it was in.
"""
from __future__ import annotations

import logging
import os
import threading

from wiqa import context, idor, install_guards, set_user

MODE = os.environ.get("WIQA_MODE", "monitor")
LOG = os.environ.get("WIQA_UPSTREAM_LOG")
_lock = threading.Lock()
_test = ["(import)"]


def note(tag: str, text: str) -> None:
    if LOG:
        with _lock, open(LOG, "a", encoding="utf-8") as out:
            out.write(f"{tag}\t{_test[0]}\t{text}\n")


class Always:
    """Stands in for context._current: when nothing activated a request, this one is on."""

    def __init__(self, real, request) -> None:
        self._real, self._request = real, request

    def get(self, *default):
        value = self._real.get()
        return self._request if value is None else value

    def set(self, value):
        return self._real.set(value)

    def reset(self, token):
        return self._real.reset(token)


class Faults(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        if record.levelno >= logging.ERROR:
            error = record.exc_info[1] if record.exc_info else None
            note("FAULT", f"{record.getMessage()[:200]} {type(error).__name__}: {error}")


def _request() -> context.RequestInputs:
    inputs = context.collect([("name", "wiqa-upstream-user")], {"id": 987654321, "note": "wiqa upstream note"}, [], "/", [])
    inputs.mode = MODE
    inputs.report = lambda finding: note("FINDING", f"{finding.kind} {finding.location} {finding.detail}")
    handle = inputs.handle

    def handled(finding):
        try:
            handle(finding)
        except context.WiqaBlocked:
            note("BLOCKED", f"{finding.kind} {finding.location} {finding.detail}")
            raise
    inputs.handle = handled
    return inputs


request = _request()
context._current = Always(context._current, request)
logging.getLogger("wiqa").addHandler(Faults())
install_guards()
idor.owned_by("agent_py_upstream_orders", "owner_id", sql=True)
set_user("wiqa-upstream-user")
assert context.current() is request, "the request context is not on"


def _canary() -> None:
    """The checks are on: text of the request that changes a statement is seen (and refused in block mode)."""
    import sqlite3
    try:
        sqlite3.connect(":memory:").execute("SELECT 1 WHERE 1 = wiqa-upstream-user")
    except context.WiqaBlocked:
        return
    except sqlite3.Error:
        pass
    if MODE == "block":
        raise RuntimeError("wiqa's checks are not on: the canary statement was not refused")


_canary()
note("READY", MODE)


def pytest_runtest_setup(item) -> None:
    """Each test is one request: what the last one read back from its database is forgotten."""
    _test[0] = item.nodeid
    request.stored.clear()
    request.cache.clear()
    request.seen.clear()
    request.judged.clear()
    request.blocked = None
