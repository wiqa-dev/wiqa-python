"""Every driver against a real server: PostgreSQL, MySQL and MongoDB. Runs where WIQA_DATABASES=1 (CI).

One table, one set of cases: an injected statement and someone else's record are refused before they run, and
the same statements with ordinary values, or on the user's own records, do their work.
"""
from __future__ import annotations

import asyncio
import inspect
import os

import pytest

from wiqa import context, idor, install_guards, owned_by, set_user

pytestmark = pytest.mark.skipif(not os.environ.get("WIQA_DATABASES"), reason="needs database servers")

PG = {"host": "127.0.0.1", "user": "wiqa", "password": "wiqa", "port": 5432}
MY = {"host": "127.0.0.1", "user": "root", "password": "wiqa", "port": 3306}
ROWS = [(1, "ali", 10), (2, "sara", 20), (3, "ali", 30)]
ATTACK = "1 OR 1=1"


@pytest.fixture(autouse=True)
def _rules():
    install_guards()
    idor.clear_rules()
    owned_by("orders", "owner_id", sql=True)
    yield
    idor.clear_rules()


async def _await(value):
    return await value if inspect.isawaitable(value) else value


async def as_ali(body, work):
    inputs = context.collect([], body, [], "/", [])
    inputs.mode = "block"
    token = context.activate(inputs)
    try:
        set_user("ali")
        return await _await(work())
    except context.WiqaBlocked as blocked:
        return blocked.finding.kind
    finally:
        context.deactivate(token)


async def judge(run, mark="%s"):
    """run(sql, params) -> rows, committed. mark: how this driver writes its first parameter."""
    await run("DROP TABLE IF EXISTS orders", ())
    await run("CREATE TABLE orders (id INT PRIMARY KEY, owner_id VARCHAR(20), total INT)", ())
    for row in ROWS:
        await run(f"INSERT INTO orders VALUES {row}", ())

    async def ali(body, sql, *params):
        return await as_ali(body, lambda: run(sql, params))

    async def total():
        return int((await run("SELECT SUM(total) FROM orders", ()))[0][0])

    assert await ali({"id": ATTACK}, f"DELETE FROM orders WHERE id = {ATTACK}") == "sql-injection"
    assert await ali({"id": 2}, f"SELECT total FROM orders WHERE id = {mark}", 2) == "idor"
    assert await ali({"id": 2}, f"UPDATE orders SET total = 0 WHERE id = {mark}", 2) == "idor"
    assert await ali({"id": 2}, f"DELETE FROM orders WHERE id = {mark}", 2) == "idor"
    for where, value in ((f"id = {mark} OR total = 999", 2), (f"CAST(id AS CHAR(20)) = {mark}", "2"), (f"id BETWEEN 2 AND {mark}", 2)):
        assert await ali({"id": 2}, f"DELETE FROM orders WHERE {where}", value) == "idor", where
        own = {2: 1, "2": "1"}[value]
        await ali({"id": 1}, f"SELECT total FROM orders WHERE {where.replace('2 AND', '1 AND')}", own)
    assert await total() == 60
    assert [tuple(r) for r in await ali({"id": 1}, f"SELECT total FROM orders WHERE id = {mark}", 1)] == [(10,)]
    await ali({"id": 3}, f"UPDATE orders SET total = 31 WHERE id = {mark}", 3)
    assert await total() == 61
    assert len(await ali({"id": 2}, "SELECT id FROM orders")) == 3


def dbapi(connection):
    async def run(sql, params):
        cursor = await _await(connection.cursor())
        try:
            await _await(cursor.execute(sql, tuple(params) or None))
            rows = list(await _await(cursor.fetchall())) if cursor.description else []
            await _await(connection.commit())
            return rows
        except BaseException:
            await _await(connection.rollback())
            raise
        finally:
            await _await(cursor.close())
    return run


def test_psycopg():
    import psycopg
    with psycopg.connect(dbname="wiqa", **PG) as connection:
        asyncio.run(judge(dbapi(connection)))


def test_psycopg_async():
    import psycopg

    async def main():
        async with await psycopg.AsyncConnection.connect(dbname="wiqa", **PG) as connection:
            await judge(dbapi(connection))
    loop = asyncio.SelectorEventLoop()  # psycopg's async side does not run on Windows' default loop
    try:
        loop.run_until_complete(main())
    finally:
        loop.close()


def test_psycopg2():
    import psycopg2
    import psycopg2.extras
    connection = psycopg2.connect(dbname="wiqa", **PG)
    asyncio.run(judge(dbapi(connection)))
    connection.close()
    # the app's own cursor class, for the connection and for one cursor
    connection = psycopg2.connect(dbname="wiqa", cursor_factory=psycopg2.extras.RealDictCursor, **PG)
    sql = "SELECT id FROM orders WHERE id = %s"
    for cursor in (connection.cursor(), connection.cursor(cursor_factory=psycopg2.extras.NamedTupleCursor)):
        assert asyncio.run(as_ali({"id": 2}, lambda c=cursor: c.execute(sql, (2,)))) == "idor"
        assert asyncio.run(as_ali({"id": 1}, lambda c=cursor: c.execute(sql, (1,)))) is None
        assert len(cursor.fetchall()) == 1
    connection.close()


def test_asyncpg():
    import asyncpg

    async def main():
        pool = await asyncpg.create_pool(database="wiqa", min_size=1, max_size=2, **PG)
        async with pool.acquire() as connection:
            await judge(lambda sql, params: connection.fetch(sql, *params), "$1")
        some = "SELECT count(*) FROM orders WHERE id = ANY($1)"
        assert await as_ali({"id": 2}, lambda: pool.fetchval("SELECT total FROM orders WHERE id = $1", 2)) == "idor"
        assert await as_ali({"ids": [1, 2]}, lambda: pool.fetchval(some, [1, 2])) == "idor"
        assert await as_ali({"ids": [1, 3]}, lambda: pool.fetchval(some, [1, 3])) == 2
        await pool.close()
    asyncio.run(main())


@pytest.mark.parametrize("name", ["pymysql", "MySQLdb", "mysql.connector"])
def test_mysql(name):
    module = pytest.importorskip(name)
    connection = module.connect(database="wiqa", **MY)
    asyncio.run(judge(dbapi(connection)))
    connection.close()


def test_aiomysql():
    import aiomysql

    async def main():
        connection = await aiomysql.connect(db="wiqa", **MY)
        await judge(dbapi(connection))
        connection.close()
    asyncio.run(main())


@pytest.mark.parametrize("url", ["postgresql+psycopg", "postgresql+psycopg2", "mysql+pymysql"])
def test_sqlalchemy(url):
    from sqlalchemy import Integer, String, create_engine, delete, select, update
    from sqlalchemy.orm import DeclarativeBase, Session, mapped_column

    class Base(DeclarativeBase):
        pass

    class Order(Base):
        __tablename__ = "orders"
        id = mapped_column(Integer, primary_key=True)
        owner_id = mapped_column(String(20))
        total = mapped_column(Integer)

    at = "wiqa:wiqa@127.0.0.1:5432" if url.startswith("post") else "root:wiqa@127.0.0.1:3306"
    engine = create_engine(f"{url}://{at}/wiqa")
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    idor.clear_rules()
    owned_by(Order, "owner_id")
    with Session(engine) as session:
        session.add_all([Order(id=i, owner_id=o, total=t) for i, o, t in ROWS])
        session.commit()
        for statement in (update(Order).where(Order.id == 2).values(total=0), delete(Order).where(Order.id.in_([1, 2])),
                          select(Order.total).where(Order.id == 2)):
            assert asyncio.run(as_ali({"ids": [1, 2]}, lambda s=statement: session.execute(s))) == "idor"
            session.rollback()
        own = select(Order.total).where(Order.id == 1)
        assert asyncio.run(as_ali({"id": 1}, lambda: session.execute(own).scalar())) == 10
    engine.dispose()


def test_mongodb():
    import motor.motor_asyncio
    import pymongo

    url = "mongodb://127.0.0.1:27017"
    idor.clear_rules()
    owned_by("orders", "owner_id")
    client = pymongo.MongoClient(url)
    orders = client["wiqa"]["orders"]
    orders.drop()
    orders.insert_many([{"_id": i, "owner_id": o, "total": t} for i, o, t in ROWS])
    own, his = pymongo.UpdateOne({"_id": 1}, {"$inc": {"total": 1}}), pymongo.DeleteOne({"_id": 2})
    both = [{"$match": {"_id": {"$in": [1, 2]}}}, {"$count": "n"}]
    sent = {"$ne": None}

    def check(body, work):
        return asyncio.run(as_ali(body, work))

    assert check({"t": sent}, lambda: orders.find_one({"total": sent})) == "nosql-injection"
    assert check({"id": 2}, lambda: orders.find_one({"_id": 2})) == "idor"
    assert check({"ids": [1, 2]}, lambda: orders.bulk_write([own, his])) == "idor"
    assert check({"ids": [1, 2]}, lambda: list(orders.aggregate(both))) == "idor"
    assert orders.count_documents({}) == 3 and orders.find_one({"_id": 1})["total"] == 10
    assert check({"id": 1}, lambda: orders.bulk_write([own])).modified_count == 1
    assert check({"id": 1}, lambda: orders.find_one({"_id": 1}))["total"] == 11
    client.close()

    async def with_motor():
        found = motor.motor_asyncio.AsyncIOMotorClient(url)["wiqa"]["orders"]
        assert await as_ali({"id": 2}, lambda: found.find_one({"_id": 2})) == "idor"
        assert (await as_ali({"id": 1}, lambda: found.find_one({"_id": 1})))["total"] == 11
    asyncio.run(with_motor())
