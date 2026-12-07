"""SQL injection for apps that talk to the database directly, without SQLAlchemy or the Django ORM.

Same structural test as sql_guard (user text that breaks out of its place in the SQL), hooked on:
  * psycopg 3: Cursor / AsyncCursor / ServerCursor .execute and .executemany
  * psycopg2: connections made with psycopg2.connect() get a checking cursor (unless the app passes
    its own cursor_factory)
  * asyncpg: Connection .execute / .executemany / .fetch / .fetchrow / .fetchval / .prepare / .cursor
    (pools hand these calls to a connection, so pools are covered)
  * PyMySQL: Cursor.execute / executemany (the SQL text before PyMySQL fills in the parameters)
Queries with placeholders ($1, %s) and parameters never fire, whatever the user typed.
"""
from __future__ import annotations

import functools
import inspect
from typing import Any, Callable

from . import context, sql_guard, stored

FETCH = ("fetchone", "fetchmany", "fetchall")


def _check(query: Any, dialect: str, cursor: Any = None, params: Any = None) -> None:
    inputs = context.current()
    if inputs is None:
        return
    if hasattr(query, "as_string") and cursor is not None:  # psycopg sql.Composed
        try:
            query = query.as_string(cursor)
        except Exception:  # composing needs a live connection; skip rather than break the query
            return
    if isinstance(query, (bytes, bytearray)):
        query = bytes(query).decode("utf-8", errors="replace")
    if not isinstance(query, str):
        return
    for finding in sql_guard.check(query, inputs, dialect):
        inputs.handle(finding)
    sql_guard.check_write(query, params, inputs)


def _query(args: tuple, kwargs: dict) -> Any:
    return args[0] if args else kwargs.get("query", kwargs.get("command", kwargs.get("operation")))


def _params(args: tuple, kwargs: dict) -> Any:
    """The bound values: execute(sql, params), executemany(sql, seq), asyncpg's fetch(sql, *args)."""
    if len(args) > 2:
        return list(args[1:])
    if len(args) == 2:
        return args[1]
    for name in ("params", "args", "vars", "vars_list", "seq_of_parameters"):
        if name in kwargs:
            return kwargs[name]
    return None


def _wrap(original: Callable[..., Any], dialect: str) -> Callable[..., Any]:
    if getattr(original, "_wiqa", False):
        return original
    if inspect.iscoroutinefunction(original):
        @functools.wraps(original)
        async def async_wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
            _check(_query(args, kwargs), dialect, self, _params(args, kwargs))
            result = await original(self, *args, **kwargs)
            if original.__name__.startswith("fetch"):  # asyncpg fetch/fetchrow/fetchval return rows
                stored.absorb(context.current(), result)
            return result
        async_wrapper._wiqa = True  # type: ignore[attr-defined]
        return async_wrapper

    @functools.wraps(original)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        _check(_query(args, kwargs), dialect, self, _params(args, kwargs))
        return original(self, *args, **kwargs)
    wrapper._wiqa = True  # type: ignore[attr-defined]
    return wrapper


def _patch(cls: Any, methods: tuple[str, ...], dialect: str) -> bool:
    patched = False
    for name in methods:
        original = cls.__dict__.get(name)
        if original is None or getattr(original, "_wiqa", False):
            continue
        setattr(cls, name, _wrap(original, dialect))
        patched = True
    return patched


def _install_psycopg() -> list[str]:
    try:
        import psycopg
    except ImportError:
        return []
    done = []
    for cls in (psycopg.Cursor, psycopg.AsyncCursor, getattr(psycopg, "ServerCursor", None),
                getattr(psycopg, "AsyncServerCursor", None)):
        if cls is not None and _patch(cls, ("execute", "executemany"), "postgresql"):
            done.append(f"psycopg.{cls.__name__}")
        if cls is not None:
            stored.watch_methods(cls, FETCH)
    return done


def _install_psycopg2() -> list[str]:
    try:
        import psycopg2
        import psycopg2.extensions
    except ImportError:
        return []
    if getattr(psycopg2.connect, "_wiqa", False):
        return []

    class WiqaCursor(psycopg2.extensions.cursor):  # type: ignore[misc, name-defined]
        def execute(self, query: Any, vars: Any = None) -> Any:  # noqa: A002 (psycopg2's name)
            _check(query, "postgresql", self, vars)
            return super().execute(query, vars)

        def executemany(self, query: Any, vars_list: Any) -> Any:
            _check(query, "postgresql", self, list(vars_list) if vars_list is not None else None)
            return super().executemany(query, vars_list)

        def fetchone(self) -> Any:
            row = super().fetchone()
            stored.absorb(context.current(), row)
            return row

        def fetchmany(self, size: Any = None) -> Any:
            rows = super().fetchmany(size) if size is not None else super().fetchmany()
            stored.absorb(context.current(), rows)
            return rows

        def fetchall(self) -> Any:
            rows = super().fetchall()
            stored.absorb(context.current(), rows)
            return rows

    original_connect = psycopg2.connect

    @functools.wraps(original_connect)
    def connect(*args: Any, **kwargs: Any) -> Any:
        kwargs.setdefault("cursor_factory", WiqaCursor)
        return original_connect(*args, **kwargs)

    connect._wiqa = True  # type: ignore[attr-defined]
    connect.cursor_class = WiqaCursor  # type: ignore[attr-defined]
    psycopg2.connect = connect
    return ["psycopg2.connect"]


def _install_asyncpg() -> list[str]:
    try:
        from asyncpg.connection import Connection
    except ImportError:
        return []
    methods = ("execute", "executemany", "fetch", "fetchrow", "fetchval", "prepare", "cursor")
    return ["asyncpg.Connection"] if _patch(Connection, methods, "postgresql") else []


def _install_pymysql() -> list[str]:
    try:
        from pymysql.cursors import Cursor
    except ImportError:
        return []
    stored.watch_methods(Cursor, FETCH)
    return ["pymysql.Cursor"] if _patch(Cursor, ("execute", "executemany"), "mysql") else []


def install() -> list[str]:
    return _install_psycopg() + _install_psycopg2() + _install_asyncpg() + _install_pymysql()
