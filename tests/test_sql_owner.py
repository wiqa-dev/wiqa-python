"""Ownership in SQL written by hand and in bulk statements. Real servers: tests/test_databases.py (CI)."""
from __future__ import annotations

import asyncio
import logging
import sqlite3

import pytest
from sqlalchemy import Integer, String, create_engine, delete, select, text, update
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.pool import StaticPool

from wiqa import context, driver_guard, owned_by, set_user, sql_guard, sql_owner
from wiqa.idor import clear_rules


@pytest.fixture(autouse=True)
def _rules():
    driver_guard.install()
    sql_guard.install()
    clear_rules()
    owned_by("orders", "owner_id", sql=True)
    yield
    clear_rules()


def database() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.execute("create table orders (id integer primary key, owner_id text, total int)")
    db.executemany("insert into orders values (?, ?, ?)", [(1, "ali", 10), (2, "sara", 20), (3, "ali", 30)])
    return db


def as_ali(body, work):
    inputs = context.collect([], body, [], "/", [])
    inputs.mode = "block"
    token = context.activate(inputs)
    try:
        set_user("ali")
        return work()
    except context.WiqaBlocked as blocked:
        return blocked.finding.kind
    finally:
        context.deactivate(token)


@pytest.mark.parametrize("sql,params", [
    ("select * from orders where id = ?", (2,)), ("select total from orders o where o.id = ? and total > ?", (2, 1)),
    ("update orders set total = ? where id = ?", (0, 2)), ("delete from orders where id in (?, ?)", (1, 2)),
    ('update "orders" set total = 0 where ("orders"."id" = 2)', ()), ("delete from orders where id = :id", {"id": 2}),
])
def test_someone_elses_record_is_not_touched(sql, params):
    db = database()
    assert as_ali({"ids": [1, 2]}, lambda: db.execute(sql, params)) == "idor"
    assert as_ali({"ids": [1, 2]}, lambda: db.cursor().execute(sql, params)) == "idor"
    assert db.execute("select sum(total) from orders").fetchone() == (60,)


@pytest.mark.parametrize("sql,params", [
    ("select * from orders where id = ? or total = ?", (2, 999)), ("select * from orders where total = ? or (id = ? and total > 1)", (999, 2)),
    ("select * from orders where total > 0 and (id = ? or id = ?)", (1, 2)), ("select * from orders where cast(id as text) = ?", ("2",)),
    ("select * from orders o where ? = cast(o.id as varchar(20))", ("2",)), ("select * from orders where id = cast(? as integer)", ("2",)),
    ("select * from orders where id between ? and ?", (2, 2)), ("select * from orders where id between ? and ?", (1, 2)),
    ("select * from orders where id = :a or id = :b", {"a": 1, "b": 2}), ("select * from orders where id = cast(? as integer)", ("2abc",)),
    ("select * from orders where " + "id = ? or " * 40 + "id = ?", (1,) * 40 + (2,)),
])
def test_someone_elses_record_named_by_or_cast_or_between(sql, params):
    assert as_ali({"ids": [1, 2, "2abc"]}, lambda: database().execute(sql, params)) == "idor"


@pytest.mark.parametrize("sql,params", [
    ("select * from orders where id = ? or total = ?", (1, 999)), ("select * from orders where id = ? or owner_id = ?", (2, "ali")),
    ("select * from orders where cast(id as text) = ?", ("3",)), ("select * from orders where id between ? and ?", (1, 1)),
    ("select * from orders where not (id = ? or total = 1)", (2,)), ("select * from orders where id not between ? and ?", (2, 2)),
    ("select * from orders where id = ? and (id = ? or total = 10)", (1, 2)),
    # rows of others the app shows on purpose
    ("select * from orders where owner_id = ? or total = 1", ("sara",)), ("select * from orders where owner_id = ? or owner_id = ?", ("sara", "ali")),
])
def test_own_records_named_by_or_cast_or_between(sql, params):
    assert isinstance(as_ali({"ids": [1, 2, 3], "ownerId": "sara"}, lambda: database().execute(sql, params).fetchall()), list)


def test_executemany_is_judged_for_every_row():
    db = database()
    assert as_ali({"ids": [1, 2]}, lambda: db.executemany("delete from orders where id = ?", [(1,), (2,)])) == "idor"
    assert db.execute("select count(*) from orders").fetchone() == (3,)


def test_own_records_scoped_statements_and_lists_pass():
    db = database()
    assert as_ali({"id": 1}, lambda: db.execute("select total from orders where id = ?", (1,)).fetchone()) == (10,)
    assert as_ali({"id": 3}, lambda: db.execute("update orders set total = 1 where id = ?", (3,)).rowcount) == 1
    assert as_ali({"id": 2}, lambda: db.execute("select * from orders where id = ? and owner_id = ?", (2, "ali")).fetchone()) is None
    assert as_ali({"q": "x"}, lambda: db.execute("select total from orders where id = ?", (2,)).fetchone()) == (20,)
    assert len(as_ali({"id": 2}, lambda: db.execute("select * from orders").fetchall())) == 3
    owned_by("orders", "owner_id", sql=True, shared_if=lambda row: row["total"] == 20)
    assert as_ali({"id": 2}, lambda: db.execute("select id from orders where id = ?", (2,)).fetchone()) == (2,)
    db.row_factory = sqlite3.Row
    assert as_ali({"id": 2}, lambda: db.execute("select id from orders where id = ?", (2,)).fetchone())["id"] == 2


def test_the_owner_filter_taken_from_the_request():
    assert as_ali({"owner_id": "sara"}, lambda: database().execute("select * from orders where owner_id = ?", ("sara",))) == "idor"


def test_a_collection_rule_does_not_touch_sql():
    clear_rules()
    owned_by("orders", "owner_id")
    assert as_ali({"id": 2}, lambda: database().execute("select total from orders where id = ?", (2,)).fetchone()) == (20,)


def test_a_wrong_column_is_reported_once_and_the_app_goes_on(caplog):
    owned_by("orders", "nope", sql=True)
    with caplog.at_level(logging.WARNING, "wiqa"):
        for _ in range(2):
            assert as_ali({"id": 2}, lambda: database().execute("select total from orders where id = ?", (2,)).fetchone()) == (20,)
    assert sum("nope" in r.getMessage() for r in caplog.records) == 1


class Base(DeclarativeBase):
    pass


class Order(Base):
    __tablename__ = "orders"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner: Mapped[str] = mapped_column("owner_id", String(20))
    total: Mapped[int] = mapped_column(Integer)


def test_sqlalchemy_bulk_statements_and_columns():
    clear_rules()
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    owned_by(Order, "owner")
    with Session(engine) as session:
        session.add_all([Order(id=1, owner="ali", total=10), Order(id=2, owner="sara", total=20)])
        session.commit()
        for statement in (update(Order).where(Order.id == 2).values(total=0), delete(Order).where(Order.id.in_([1, 2])),
                          select(Order.total).where(Order.id == 2), text("delete from orders where id = 2")):
            assert as_ali({"ids": [1, 2]}, lambda: session.execute(statement)) == "idor"
        assert as_ali({"id": 1}, lambda: session.execute(select(Order.total).where(Order.id == 1)).scalar()) == 10
        assert as_ali({"id": 1}, lambda: session.execute(update(Order).where(Order.id == 1).values(total=5)).rowcount) == 1
        assert as_ali({"id": 1}, lambda: session.get(Order, 1).total) == 5
        assert as_ali({"id": 2}, lambda: session.get(Order, 2)) == "idor"


def test_aiosqlite():
    aiosqlite = pytest.importorskip("aiosqlite")

    async def main():
        async with aiosqlite.connect(":memory:") as db:
            await db.execute("create table orders (id integer primary key, owner_id text)")
            await db.execute("insert into orders values (1, 'ali'), (2, 'sara')")
            inputs = context.collect([], {"ids": [1, 2]}, [], "/", [])
            inputs.mode = "block"
            token = context.activate(inputs)
            try:
                set_user("ali")
                await db.execute("delete from orders where id = ?", (1,))
                with pytest.raises(context.WiqaBlocked):
                    await db.execute("delete from orders where id = ?", (2,))
            finally:
                context.deactivate(token)
    asyncio.run(main())


def test_connect_taken_by_name_before_wiqa():
    import subprocess
    import sys
    code = ("from sqlite3 import connect\nimport sqlite3, wiqa\nfrom wiqa import driver_guard\n"
            "driver_guard.install()\nprint(connect is sqlite3.connect, type(connect(':memory:')).__mro__[1].__name__)")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert out.split() == ["True", "_CheckedConnection"]


def test_psycopg2_checks_the_cursor_classes_an_app_names():
    extras = pytest.importorskip("psycopg2.extras")
    for factory in (extras.RealDictCursor, extras.DictCursor, extras.NamedTupleCursor):
        cls = driver_guard._checked_class(factory, extras._cursor, driver_guard._Psycopg2Cursor)
        assert issubclass(cls, factory) and cls.execute is driver_guard._Psycopg2Cursor.execute


@pytest.mark.parametrize("mode", ["monitor", "block"])
def test_when_the_owner_cannot_be_read(mode, caplog):
    sql = "select total from orders where id = ?"

    def lose_the_connection():
        context.current().mode = mode
        sql_owner.questions(sql, (2,), "sqlite", "?")[0].failed(TimeoutError("the server did not answer"))

    with caplog.at_level(logging.WARNING, "wiqa"):
        if mode == "block":  # nobody knows whose record it is, so the statement does not run
            with pytest.raises(TimeoutError):
                as_ali({"id": 2}, lose_the_connection)
        else:
            as_ali({"id": 2}, lose_the_connection)
            assert "unchecked" in caplog.text
    assert as_ali({"id": 2}, lambda: database().execute(sql, (2,))) == "idor"  # the rule stays on


def test_a_victim_hidden_in_a_very_long_list():
    ids = [2, *range(1000, 71_000)]

    def ask():
        asked = sql_owner.questions("delete from orders where id = ANY(%s)", (ids,), "postgresql", "%s")[0]
        assert asked.params == []
        asked.judge([dict(zip(("wiqa_owner",), row)) for row in database().execute(asked.text).fetchall()])
    assert as_ali({"ids": ids}, ask) == "idor"


def test_a_generator_of_rows_reaches_the_driver_whole():
    class Cursor:
        connection = None

        def executemany(self, query, params):
            return list(params)

    run = driver_guard._wrap(Cursor.executemany, "mysql")
    rows = [(1, "a"), (2, "b")]
    assert as_ali({"q": "x"}, lambda: run(Cursor(), "insert into orders values (%s, %s)", (r for r in rows))) == rows


@pytest.mark.parametrize("sql", [
    "select i.name, o.total from items i join orders o on o.id = i.order_id where o.id = ?",
    "select i.name, o.total from items i join orders o on o.id = i.order_id where i.order_id = ?",
    "select * from items i left join orders o on o.id = i.order_id where i.order_id = ?",
    "select * from (select * from orders where id = ?) x",
    "with o as (select * from orders where id = ?) select * from o",
    "select name, (select total from orders where id = ?) from items",
])
def test_a_record_reached_through_a_join_a_with_or_a_subquery(sql):
    db = database()
    db.executescript("create table items (id integer primary key, order_id int, name text);"
                     "insert into items values (7, 2, 'pen'), (8, 1, 'ink')")
    assert as_ali({"id": 2}, lambda: db.execute(sql, (2,)).fetchall()) == "idor"
    assert as_ali({"id": 1}, lambda: db.execute(sql, (1,)).fetchall())


def test_the_apps_own_check_may_stand_in_the_join():
    db = database()
    db.executescript("create table items (id integer primary key, order_id int); insert into items values (7, 2)")
    sql = "select * from items i join orders o on o.id = i.order_id and o.owner_id = ? where o.id = ?"
    assert as_ali({"id": 2}, lambda: db.execute(sql, ("ali", 2)).fetchall()) == []


def test_two_tables_with_owners_in_one_statement():
    db = database()
    db.executescript("create table bills (id integer primary key, order_id int, owner_id text);"
                     "insert into bills values (5, 1, 'sara'), (6, 1, 'ali')")
    owned_by("bills", "owner_id", sql=True)
    sql = "select * from orders o join bills b on b.order_id = o.id where o.id = ? and b.id = ?"
    read = lambda order, bill: as_ali({"order_id": order, "bill_id": bill}, lambda: db.execute(sql, (order, bill)).fetchall())  # noqa: E731
    assert read(1, 5) == "idor"
    assert read(2, 6) == "idor"
    assert len(read(1, 6)) == 1


@pytest.mark.parametrize("sql", [
    "select o.* from orders o left join favorites f on f.order_id = o.id and f.owner_id = ? where o.id = ?",
    "select o.total, (select count(*) from favorites where owner_id = ?) from orders o where o.id = ?",
    "select order_id from favorites where owner_id = ? union all select total from orders where id = ?",
])
def test_the_owner_column_of_another_table_is_no_check(sql):
    db = database()
    db.execute("create table favorites (order_id int, owner_id text)")
    assert as_ali({"id": 2}, lambda: db.execute(sql, ("ali", 2)).fetchall()) == "idor"
    assert len(as_ali({"id": 1}, lambda: db.execute(sql, ("ali", 1)).fetchall())) == 1


def test_owned_by_without_set_user_says_so_once(caplog):
    db = database()

    def anonymous():
        token = context.activate(context.collect([], {"id": 2}, [], "/", []))
        try:
            db.execute("select * from orders where id = ?", (2,)).fetchall()
            db.execute("select 1").fetchall()
        finally:
            context.deactivate(token)

    def said():
        return sum("set_user" in record.getMessage() for record in caplog.records)

    with caplog.at_level(logging.WARNING, logger="wiqa"):
        for _ in range(99):
            anonymous()
        assert said() == 0
        for _ in range(20):
            anonymous()
        assert said() == 1
        clear_rules()
        owned_by("orders", "owner_id", sql=True)
        as_ali({}, lambda: 0)
        for _ in range(150):
            anonymous()
        assert said() == 1  # an app that calls set_user is not told
