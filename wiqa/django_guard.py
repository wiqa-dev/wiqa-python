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

from . import context, sql_guard

_installed = False


def _wiqa_execute_wrapper(execute: Callable[..., Any], sql: Any, params: Any, many: bool, ctx: dict) -> Any:
    inputs = context.current()
    if inputs is not None and isinstance(sql, str):
        vendor = getattr(ctx.get("connection"), "vendor", "")  # sqlite | postgresql | mysql | oracle
        for finding in sql_guard.check(sql, inputs, vendor):
            inputs.handle(finding)
    return execute(sql, params, many, ctx)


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
    try:  # connections opened before Wiqa was set up
        from django.db import connections

        for connection in connections.all():
            attach(connection)
    except Exception:  # settings not configured yet: the signal will catch every connection later
        pass
    _installed = True
    return ["django.db (execute_wrappers)"]
