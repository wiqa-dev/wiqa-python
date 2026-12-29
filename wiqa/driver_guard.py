"""SQL injection for apps that talk to the database directly, without SQLAlchemy or the Django ORM.

Same structural test as sql_guard (user text that breaks out of its place in the SQL), hooked on:
  * psycopg 3: Cursor / AsyncCursor / ServerCursor .execute, .executemany, .stream and .copy
  * psycopg2: connections made with psycopg2.connect() get checking cursors, also when the app names its
    own cursor or connection class (RealDictCursor...)
  * asyncpg: Connection .execute / .executemany / .fetch / .fetchrow / .fetchval / .fetchmany / .prepare / .cursor /
    .copy_from_query
    (pools hand these calls to a connection, so pools are covered)
  * PyMySQL, mysqlclient (MySQLdb), mysql-connector-python (pure, C and asyncio) and aiomysql:
    Cursor.execute / executemany (the SQL text before the driver fills in the parameters)
  * sqlite3: connections made with sqlite3.connect() get checking cursors (execute, executemany,
    executescript, on the connection too); aiosqlite runs its calls in a thread, which is given the
    request's context
sqlite3 and psycopg2 connections cannot be given the checks once they are open, so their connect() is hooked by
`import wiqa` itself (install_connects). One opened even before that is named in the log (warn_of_early_connections).
Modules that took connect() by name before wiqa was set up (from sqlite3 import connect) get the hooked one.
Queries with placeholders ($1, %s, ?) and parameters never fire, whatever the user typed.
"""
from __future__ import annotations

import contextlib
import contextvars
import functools
import gc
import importlib
import inspect
import logging
import sqlite3
import sys
from typing import Any, Callable

from . import context, idor, sql_guard, sql_owner, stored

FETCH = ("fetchone", "fetchmany", "fetchall")
ONE_BY_ONE = ("__next__", "__anext__", "fetchall_unbuffered", "read_next", "_read_next")  # rows taken without FETCH
MANY = ("executemany", "fetchmany")  # calls that take a list of parameter rows
RUN = ("execute", "executemany")
# module -> the driver's own cursor classes are found by looking for these methods
MYSQL_MODULES = ("MySQLdb.cursors", "mysql.connector.cursor", "mysql.connector.cursor_cext",
                 "mysql.connector.aio.cursor", "mysql.connector.aio.cursor_cext", "aiomysql.cursors")


@context.harmless()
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


@context.harmless()
def _check_write(query: str, params: Any) -> None:
    if (inputs := context.current()) is not None:
        sql_guard.check_write(query, params, inputs)


def _text(query: Any, cursor: Any) -> Any:
    if hasattr(query, "as_string"):
        try:
            return query.as_string(cursor)
        except Exception:
            return None
    return bytes(query).decode("utf-8", errors="replace") if isinstance(query, (bytes, bytearray)) else query


@context.harmless(list)
def _questions(query: Any, params: Any, dialect: str, style: str, cursor: Any, many: bool = False) -> list[Any]:
    """The ownership questions to ask before this call (sql_owner.py)."""
    if not idor.table_rules or context.current() is None:
        return []
    text = _text(query, cursor)
    return [asked for one in (params or () if many else (params,))
            for asked in sql_owner.questions(text, one, dialect, style)]


def _new_cursor(cursor: Any) -> Callable[[], Any]:
    """Another cursor on the connection this one belongs to."""
    connection = getattr(cursor, "connection", None) or getattr(cursor, "_connection", None)
    return connection.cursor


class _AsyncpgCursor:
    """asyncpg has no cursors of this kind: its connection's own fetch, in the shape sql_owner reads."""

    description = None

    def __init__(self, connection: Any) -> None:
        self._connection, self._rows = connection, []

    async def execute(self, text: str, params: tuple) -> None:
        self._rows = await self._connection.fetch(text, *params)

    def fetchall(self) -> list[Any]:
        return self._rows

    def close(self) -> None:
        pass


def _query(args: tuple, kwargs: dict) -> Any:
    return args[0] if args else kwargs.get("query", kwargs.get("command", kwargs.get("operation", kwargs.get("statement"))))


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


def _rows_kept(args: tuple, kwargs: dict) -> tuple[tuple, dict]:
    """executemany's rows as a list: a generator can be read once only, and we look before the driver does."""
    if context.current() is None:
        return args, kwargs
    if len(args) > 1:
        return (args[0], _listed(args[1]), *args[2:]), kwargs
    return args, {k: v if k in ("query", "command", "operation", "timeout") else _listed(v) for k, v in kwargs.items()}


def _listed(rows: Any) -> Any:
    return list(rows) if hasattr(rows, "__next__") else rows


def _wrap(original: Callable[..., Any], dialect: str) -> Callable[..., Any]:
    if getattr(original, "_wiqa", False):
        return original
    if inspect.iscoroutinefunction(original):
        @functools.wraps(original)
        async def async_wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
            many = original.__name__ in MANY
            if many:
                args, kwargs = _rows_kept(args, kwargs)
            asyncpg = original.__module__.startswith("asyncpg")
            params = list(args[1:]) if asyncpg and not many else _params(args, kwargs)
            _check(_query(args, kwargs), dialect, self, params)
            for asked in _questions(_query(args, kwargs), params, dialect, "$" if asyncpg else "%s", self, many):
                await sql_owner.ask_async(asked, (lambda: _AsyncpgCursor(self)) if asyncpg else _new_cursor(self))
            result = await original(self, *args, **kwargs)
            if original.__name__.startswith("fetch"):  # asyncpg fetch/fetchrow/fetchval return rows
                stored.absorb(context.current(), result)
            return result
        async_wrapper._wiqa = True  # type: ignore[attr-defined]
        return async_wrapper

    @functools.wraps(original)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        many = original.__name__ == "executemany"
        if many:
            args, kwargs = _rows_kept(args, kwargs)
        params = _params(args, kwargs)
        _check(_query(args, kwargs), dialect, self, params)
        for asked in _questions(_query(args, kwargs), params, dialect, "%s", self, many):
            sql_owner.ask(asked, _new_cursor(self))
        return original(self, *args, **kwargs)
    wrapper._wiqa = True  # type: ignore[attr-defined]
    return wrapper


class _AskedFirst:
    """What asyncpg's cursor() gives, for a statement whose record has to be asked about before it is read."""

    def __init__(self, factory: Any, questions: list[Any], connection: Any) -> None:
        self._factory, self._questions, self._connection = factory, questions, connection

    async def _ask(self) -> None:
        for asked in self._questions:
            await sql_owner.ask_async(asked, lambda: _AsyncpgCursor(self._connection))

    async def __aiter__(self) -> Any:
        await self._ask()
        async for row in self._factory:
            yield row

    def __await__(self) -> Any:
        return self._opened().__await__()

    async def _opened(self) -> Any:
        await self._ask()
        return await self._factory


def _patch_asyncpg_cursor(cls: Any, statement: Callable[[Any, tuple], tuple[Any, tuple]]) -> None:
    """cursor() of a connection or a prepared statement: it answers at once, and the database is asked when it is used."""
    original = cls.__dict__.get("cursor")
    if original is None or getattr(original, "_wiqa", False):
        return

    @functools.wraps(original)
    def cursor(self: Any, *args: Any, **kwargs: Any) -> Any:
        query, params = statement(self, args)
        if query is None:
            query = _query(args, kwargs)
        if cls.__name__ == "Connection":
            _check(query, "postgresql", self, list(params))
        questions = _questions(query, list(params), "postgresql", "$", self)
        factory = original(self, *args, **kwargs)
        return _AskedFirst(factory, questions, getattr(self, "_connection", self)) if questions else factory
    cursor._wiqa = True  # type: ignore[attr-defined]
    cls.cursor = cursor


def _patch_asyncpg_statement(cls: Any) -> None:
    """A prepared statement: its text was judged by prepare(), whose record it reads is asked with the values."""
    for name in ("fetch", "fetchval", "fetchrow", "fetchmany", "executemany"):
        original = cls.__dict__.get(name)
        if original is not None and not getattr(original, "_wiqa", False):
            setattr(cls, name, _asked_first(original, name in MANY))


def _asked_first(original: Callable[..., Any], many: bool) -> Callable[..., Any]:
    async def judged(self: Any, args: tuple, kwargs: dict) -> Any:
        if many and args:
            args = (_listed(args[0]), *args[1:])
        elif many and "args" in kwargs:
            kwargs["args"] = _listed(kwargs["args"])
        params = (args[0] if args else kwargs.get("args")) if many else list(args)
        _check_write(self._query, params)
        for asked in _questions(self._query, params, "postgresql", "$", self, many):
            await sql_owner.ask_async(asked, lambda: _AsyncpgCursor(self._connection))
        return await original(self, *args, **kwargs)

    @functools.wraps(original)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:  # a plain function around an async one, as asyncpg's is
        return judged(self, args, kwargs) if context.current() is not None else original(self, *args, **kwargs)
    wrapper._wiqa = True  # type: ignore[attr-defined]
    return wrapper


def _patch_stream(cls: Any) -> None:
    """psycopg's cursor.stream(): it sends the statement itself and hands its rows out one by one."""
    original = cls.__dict__.get("stream")
    if original is None or getattr(original, "_wiqa", False):
        return
    if inspect.isasyncgenfunction(original):
        @functools.wraps(original)
        async def stream(self: Any, query: Any, params: Any = None, **kwargs: Any) -> Any:
            _check(query, "postgresql", self, params)
            for asked in _questions(query, params, "postgresql", "%s", self):
                await sql_owner.ask_async(asked, _new_cursor(self))
            rows = original(self, query, params, **kwargs)
            try:
                async for row in rows:
                    yield _kept(row)
            finally:
                if not rows.ag_running:  # the loop is closing down, and closes it by itself
                    await rows.aclose()
    else:
        @functools.wraps(original)
        def stream(self: Any, query: Any, params: Any = None, **kwargs: Any) -> Any:
            _check(query, "postgresql", self, params)
            for asked in _questions(query, params, "postgresql", "%s", self):
                sql_owner.ask(asked, _new_cursor(self))
            rows = original(self, query, params, **kwargs)
            try:
                for row in rows:
                    yield _kept(row)
            finally:
                rows.close()
    stream._wiqa = True  # type: ignore[attr-defined]
    cls.stream = stream


def _patch_copy(cls: Any) -> None:
    """psycopg's cursor.copy(): the async one is judged where it is entered, since only there can the database be asked."""
    original = cls.__dict__.get("copy")
    if original is None or getattr(original, "_wiqa", False):
        return
    if not inspect.isasyncgenfunction(inspect.unwrap(original)):
        _patch(cls, ("copy",), "postgresql")
        return

    @contextlib.asynccontextmanager
    async def judged(self: Any, statement: Any, params: Any, kwargs: dict) -> Any:
        _check(statement, "postgresql", self, params)
        for asked in _questions(statement, params, "postgresql", "%s", self):
            await sql_owner.ask_async(asked, _new_cursor(self))
        async with original(self, statement, params, **kwargs) as copy:
            yield copy

    @functools.wraps(original)
    def copy(self: Any, statement: Any, params: Any = None, **kwargs: Any) -> Any:
        return judged(self, statement, params, kwargs)
    copy._wiqa = True  # type: ignore[attr-defined]
    cls.copy = copy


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
            stored.watch_methods(cls, FETCH + ONE_BY_ONE)
            _patch_stream(cls)
            _patch_copy(cls)
    return done


def _install_psycopg2() -> list[str]:
    try:
        import psycopg2
        import psycopg2.extensions
    except ImportError:
        return []
    if getattr(psycopg2.connect, "_wiqa", False):
        return []

    original = psycopg2.connect
    base = psycopg2.extensions.connection

    @functools.wraps(original)
    def connect(*args: Any, **kwargs: Any) -> Any:
        if len(args) > 1:  # connect(dsn, connection_factory, cursor_factory)
            args = (args[0], _checked_class(args[1] or base, base, _Psycopg2Connection), *args[2:])
        else:
            kwargs["connection_factory"] = _checked_class(kwargs.get("connection_factory") or base, base, _Psycopg2Connection)
        return original(*args, **kwargs)

    _replace(psycopg2, "connect", original, connect)
    return ["psycopg2.connect"]


class _Psycopg2Connection:
    def cursor(self, *args: Any, **kwargs: Any) -> Any:
        import psycopg2.extensions

        # cursor(name, cursor_factory): asked for here, set on the connection, or psycopg2's own
        base = psycopg2.extensions.cursor
        asked = args[1] if len(args) > 1 else kwargs.pop("cursor_factory", None)
        factory = asked or self.cursor_factory or base  # type: ignore[attr-defined]
        return super().cursor(*args[:1], *args[2:], cursor_factory=_checked_class(factory, base, _Psycopg2Cursor), **kwargs)  # type: ignore[misc]


class _Psycopg2Cursor:
    def execute(self, query: Any, vars: Any = None) -> Any:  # noqa: A002 (psycopg2's name)
        _check(query, "postgresql", self, vars)
        for asked in _questions(query, vars, "postgresql", "%s", self):
            sql_owner.ask(asked, _new_cursor(self))
        return super().execute(query, vars)  # type: ignore[misc]

    def executemany(self, query: Any, vars_list: Any) -> Any:
        vars_list = list(vars_list) if vars_list is not None else None
        _check(query, "postgresql", self, vars_list)
        for asked in _questions(query, vars_list, "postgresql", "%s", self, many=True):
            sql_owner.ask(asked, _new_cursor(self))
        return super().executemany(query, vars_list)  # type: ignore[misc]

    def copy_expert(self, *args: Any, **kwargs: Any) -> Any:
        _check(args[0] if args else kwargs.get("sql"), "postgresql", self)
        return super().copy_expert(*args, **kwargs)  # type: ignore[misc]

    def fetchone(self) -> Any:
        return _kept(super().fetchone())  # type: ignore[misc]

    def fetchmany(self, *args: Any, **kwargs: Any) -> Any:
        return _kept(super().fetchmany(*args, **kwargs))  # type: ignore[misc]

    def fetchall(self) -> Any:
        return _kept(super().fetchall())  # type: ignore[misc]

    def __next__(self) -> Any:
        return _kept(super().__next__())  # type: ignore[misc]


def _replace(owner: Any, name: str, original: Any, hooked: Any) -> None:
    """Put the hooked function in place, also where a module took the original by name before."""
    hooked._wiqa = True
    setattr(owner, name, hooked)
    for module in list(sys.modules.values()):
        held = getattr(module, "__dict__", None)
        if isinstance(held, dict) and module is not sys.modules[__name__]:
            for key in [k for k, v in list(held.items()) if v is original]:
                held[key] = hooked


def _install_asyncpg() -> list[str]:
    try:
        from asyncpg.connection import Connection
    except ImportError:
        return []
    from asyncpg.cursor import Cursor, CursorIterator
    from asyncpg.prepared_stmt import PreparedStatement

    _patch_asyncpg_statement(PreparedStatement)
    _patch_asyncpg_cursor(PreparedStatement, lambda self, args: (self._query, args))
    _patch_asyncpg_cursor(Connection, lambda self, args: (None, args[1:]))
    stored.watch_methods(PreparedStatement, ("fetch", "fetchrow", "fetchval", "fetchmany"))
    stored.watch_methods(Cursor, ("fetch", "fetchrow"))
    stored.watch_methods(CursorIterator, ("__anext__",))
    methods = ("execute", "executemany", "fetch", "fetchrow", "fetchval", "fetchmany", "prepare", "copy_from_query")
    return ["asyncpg.Connection"] if _patch(Connection, methods, "postgresql") else []


def _install_pymysql() -> list[str]:
    try:
        from pymysql.cursors import Cursor, SSCursor
    except ImportError:
        return []
    stored.watch_methods(Cursor, FETCH)
    stored.watch_methods(SSCursor, FETCH + ONE_BY_ONE)
    return ["pymysql.Cursor"] if _patch(Cursor, ("execute", "executemany"), "mysql") else []


def _install_mysql() -> list[str]:
    """mysqlclient, mysql-connector-python and aiomysql: each cursor class that runs or fetches itself."""
    done = []
    for name in MYSQL_MODULES:
        try:
            module = importlib.import_module(name)
        except ImportError:
            continue
        for cls in list(vars(module).values()):
            if not isinstance(cls, type) or cls.__module__ != name:
                continue
            if _patch(cls, RUN, "mysql"):
                done.append(f"{name}.{cls.__name__}")
            stored.watch_methods(cls, FETCH + ONE_BY_ONE)
    return done


# ---------- sqlite3 ----------
# sqlite3's classes are written in C and cannot be patched, so connect() hands out subclasses.

class _CheckedCursor:
    # keywords are passed on as they came: an app's own cursor class may take some
    def execute(self, sql: Any, *args: Any, **kwargs: Any) -> Any:
        params = args[0] if args else next(iter(kwargs.values()), None)
        _check(sql, "sqlite", None, params)
        for asked in _questions(sql, params, "sqlite", "?", self):
            sql_owner.ask(asked, lambda: sqlite3.Connection.cursor(self.connection))  # type: ignore[attr-defined]
        return super().execute(sql, *args, **kwargs)  # type: ignore[misc]

    def executemany(self, sql: Any, *args: Any, **kwargs: Any) -> Any:
        if args and not isinstance(args[0], (list, tuple)) and context.current() is not None:
            args = (list(args[0]), *args[1:])  # a generator can be read once only
        params = args[0] if args else next(iter(kwargs.values()), None)
        _check(sql, "sqlite", None, params)
        for asked in _questions(sql, params, "sqlite", "?", self, many=True):
            sql_owner.ask(asked, lambda: sqlite3.Connection.cursor(self.connection))  # type: ignore[attr-defined]
        return super().executemany(sql, *args, **kwargs)  # type: ignore[misc]

    def executescript(self, sql: Any, *args: Any, **kwargs: Any) -> Any:
        _check(sql, "sqlite")
        return super().executescript(sql, *args, **kwargs)  # type: ignore[misc]

    def fetchone(self) -> Any:
        return _kept(super().fetchone())  # type: ignore[misc]

    def fetchmany(self, *args: Any, **kwargs: Any) -> Any:
        return _kept(super().fetchmany(*args, **kwargs))  # type: ignore[misc]

    def fetchall(self) -> Any:
        return _kept(super().fetchall())  # type: ignore[misc]

    def __next__(self) -> Any:
        return _kept(super().__next__())  # type: ignore[misc]


class _CheckedConnection:
    def cursor(self, factory: Any = sqlite3.Cursor) -> Any:
        return super().cursor(_checked_class(factory, sqlite3.Cursor, _CheckedCursor))  # type: ignore[misc]

    def execute(self, sql: Any, *args: Any, **kwargs: Any) -> Any:
        return self._shortcut("execute", sql, *args, **kwargs)

    def executemany(self, sql: Any, *args: Any, **kwargs: Any) -> Any:
        return self._shortcut("executemany", sql, *args, **kwargs)

    def executescript(self, sql: Any, *args: Any, **kwargs: Any) -> Any:
        return self._shortcut("executescript", sql, *args, **kwargs)

    def _shortcut(self, method: str, *args: Any, **kwargs: Any) -> Any:
        """What the C method does: a new cursor, and the call on it. The app's own override still runs."""
        own = getattr(super(), method)
        if inspect.isbuiltin(own):
            return getattr(sqlite3.Connection.cursor(self, _CheckedPlainCursor), method)(*args, **kwargs)  # type: ignore[arg-type]
        _check(args[0], "sqlite")
        return own(*args, **kwargs)


def _kept(result: Any) -> Any:
    stored.absorb(context.current(), result)
    return result


@functools.lru_cache(maxsize=64)
def _checked_class(factory: Any, base: type, checks: type) -> Any:
    """The app's own class (or sqlite3's) with the checks in front. A factory function is left as it is."""
    if not isinstance(factory, type) or not issubclass(factory, base) or issubclass(factory, checks):
        return factory
    return type(factory.__name__, (checks, factory), {"__module__": factory.__module__, "__doc__": factory.__doc__})


_CheckedPlainCursor = _checked_class(sqlite3.Cursor, sqlite3.Cursor, _CheckedCursor)
FACTORY_POSITION = 5  # connect(database, timeout, detect_types, isolation_level, check_same_thread, factory)


def _install_sqlite3() -> list[str]:
    original = sqlite3.connect
    if getattr(original, "_wiqa", False):
        return []

    @functools.wraps(original)
    def connect(*args: Any, **kwargs: Any) -> Any:
        if len(args) > FACTORY_POSITION:
            factory = _checked_class(args[FACTORY_POSITION], sqlite3.Connection, _CheckedConnection)
            args = (*args[:FACTORY_POSITION], factory, *args[FACTORY_POSITION + 1:])
        else:
            kwargs["factory"] = _checked_class(kwargs.get("factory", sqlite3.Connection), sqlite3.Connection,
                                               _CheckedConnection)
        return original(*args, **kwargs)

    _replace(sqlite3, "connect", original, connect)
    return ["sqlite3.connect"]


def _install_aiosqlite() -> list[str]:
    try:
        from aiosqlite.core import Connection
    except ImportError:
        return []
    original = Connection._execute
    if getattr(original, "_wiqa", False):
        return []

    @functools.wraps(original)
    async def _execute(self: Any, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        if context.current() is None:
            return await original(self, fn, *args, **kwargs)
        return await original(self, contextvars.copy_context().run, fn, *args, **kwargs)

    _execute._wiqa = True  # type: ignore[attr-defined]
    Connection._execute = _execute  # type: ignore[method-assign]
    return ["aiosqlite.Connection"]


def install_connects() -> None:
    """The drivers whose open connections cannot be patched: hooked as soon as wiqa is imported, because apps often
    connect at the top of a file, above the line that adds the middleware. Outside a request nothing is checked."""
    _install_sqlite3()
    _install_psycopg2()


def _is_open(connection: Any) -> bool:
    if not isinstance(connection, sqlite3.Connection):
        return not connection.closed
    try:
        connection.total_changes  # noqa: B018  raises on a closed connection, and asks the database nothing
    except sqlite3.ProgrammingError:
        return False
    return True


def warn_of_early_connections() -> int:
    """Say so when a connection was opened before `import wiqa`: SQL sent on it is not checked.

    Not asked in an app that uses SQLAlchemy or Django: they are checked at their own level, whatever the connection.
    """
    psycopg2 = sys.modules.get("psycopg2.extensions")
    unchecked = [(sqlite3.Connection, _CheckedConnection)]
    if psycopg2 is not None:
        unchecked.append((psycopg2.connection, _Psycopg2Connection))
    early = sum(any(issubclass(type(thing), base) and not issubclass(type(thing), checks) for base, checks in unchecked)
                and _is_open(thing) for thing in gc.get_objects())
    if early:
        logging.getLogger("wiqa").warning(
            "wiqa: %d sqlite3 or psycopg2 connection(s) were opened before `import wiqa`, so SQL sent on them is NOT "
            "checked. Put `import wiqa` above the line that connects.", early)
    return early


def install() -> list[str]:
    return (_install_psycopg() + _install_psycopg2() + _install_asyncpg() + _install_pymysql() + _install_mysql()
            + _install_sqlite3() + _install_aiosqlite())
