"""Query-level SQL injection guard for the Django ORM.

Django does not use SQLAlchemy, so sql_guard's event never sees its queries. Django offers
connection.execute_wrappers instead: every SQL statement on that connection passes through them.
We add one wrapper to every database connection (new ones through the connection_created signal,
existing ones directly) and run the same structural check as sql_guard.

The ORM and cursor.execute(sql, params) keep user values in params, so they can never trigger it;
only SQL built with f-strings or % formatting (raw(), extra(), cursor.execute(f"...")) can.
"""
from __future__ import annotations

from typing import Any, Callable

from . import context, idor, sql_guard, sql_owner, stored

_installed = False


def _wiqa_execute_wrapper(execute: Callable[..., Any], sql: Any, params: Any, many: bool, ctx: dict) -> Any:
    inputs = context.current()
    if inputs is not None and isinstance(sql, str):
        vendor = getattr(ctx.get("connection"), "vendor", "")  # sqlite | postgresql | mysql | oracle
        for finding in sql_guard.check(sql, inputs, vendor):
            inputs.handle(finding)
        sql_guard.check_write(sql, list(params) if many and params is not None else params, inputs)
        if idor.table_rules and ctx.get("connection") is not None:
            for one in params or () if many else (params,):
                for asked in sql_owner.questions(sql, one, vendor, "%s"):
                    sql_owner.ask(asked, ctx["connection"].cursor)
    return execute(sql, params, many, ctx)


def _watch_rows() -> None:
    """Rows Django reads back (ORM and raw cursors go through CursorWrapper), kept for the second-order
    check. CursorWrapper forwards fetch* through __getattr__ (which also maps driver errors to Django's);
    methods defined on the class take over and still go through it."""
    from django.db.backends.utils import CursorWrapper

    if getattr(CursorWrapper, "_wiqa_rows", False):
        return

    def fetcher(name: str) -> Callable[..., Any]:
        def fetch(self: Any, *args: Any, **kwargs: Any) -> Any:
            rows = CursorWrapper.__getattr__(self, name)(*args, **kwargs)
            stored.absorb(context.current(), rows)
            return rows
        fetch.__name__ = name
        return fetch

    for name in ("fetchone", "fetchmany", "fetchall"):
        setattr(CursorWrapper, name, fetcher(name))
    CursorWrapper._wiqa_rows = True  # type: ignore[attr-defined]


def attach(connection: Any) -> None:
    wrappers = getattr(connection, "execute_wrappers", None)
    if isinstance(wrappers, list) and _wiqa_execute_wrapper not in wrappers:
        wrappers.append(_wiqa_execute_wrapper)


def _on_connection_created(sender: Any, connection: Any, **kwargs: Any) -> None:
    attach(connection)


def install() -> list[str]:
    global _installed
    if _installed:
        return []
    try:
        from django.db.backends.signals import connection_created
    except ImportError:
        return []
    connection_created.connect(_on_connection_created, dispatch_uid="wiqa-sql-guard", weak=False)
    _watch_rows()
    try:  # connections opened before Wiqa was set up
        from django.db import connections

        for connection in connections.all():
            attach(connection)
    except Exception:  # settings not configured yet: the signal will catch every connection later
        pass
    _installed = True
    return ["django.db (execute_wrappers)"]
