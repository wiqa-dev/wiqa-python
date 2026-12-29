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


# ---------- a dangerous text that was stored earlier, read back in each way a driver has ----------
STORED = "x' OR 1=1 -- "


def _seed(run):
    run("DROP TABLE IF EXISTS notes")
    run("CREATE TABLE notes (id INT, n VARCHAR(40))")
    run("INSERT INTO notes VALUES (0, 'bob'), (1, 'x'' OR 1=1 -- ')")


def _pg_ways():
    import psycopg
    import psycopg2
    three = psycopg.connect(dbname="wiqa", autocommit=True, **PG)
    two = psycopg2.connect(dbname="wiqa", **PG)
    two.autocommit = True
    _seed(three.execute)

    def use3(value):
        return three.execute(f"SELECT n FROM notes WHERE n = '{value}'").fetchall()

    def use2(value):
        cursor = two.cursor()
        cursor.execute(f"SELECT n FROM notes WHERE n = '{value}'")

    def iterate2(sql):
        cursor = two.cursor()
        cursor.execute(sql)
        return next(iter(cursor))

    def server(sql):
        with three.transaction(), three.cursor(name="c") as cursor:
            cursor.execute(sql)
            return next(iter(cursor))
    return {
        "psycopg fetchone": (lambda sql: three.execute(sql).fetchone(), use3),
        "psycopg for": (lambda sql: next(iter(three.execute(sql))), use3),
        "psycopg stream": (lambda sql: list(three.cursor().stream(sql))[0], use3),
        "psycopg server cursor": (server, use3),
        "psycopg2 for": (iterate2, use2),
    }


def _my_ways():
    import pymysql
    import pymysql.cursors
    connection = pymysql.connect(database="wiqa", autocommit=True, **MY)
    _seed(connection.cursor().execute)

    def use(value):
        connection.cursor().execute(f"SELECT n FROM notes WHERE n = '{value}'")

    def unbuffered(take):
        def read(sql):
            with connection.cursor(pymysql.cursors.SSCursor) as cursor:
                cursor.execute(sql)
                return take(cursor)
        return read
    return {
        "pymysql SSCursor for": (unbuffered(lambda c: next(iter(c))), use),
        "pymysql unbuffered": (unbuffered(lambda c: next(iter(c.fetchall_unbuffered()))), use),
        "pymysql read_next": (unbuffered(lambda c: c.read_next()), use),
    }


@pytest.mark.parametrize("ways", [_pg_ways, _my_ways])
def test_every_way_to_read_a_stored_attack(ways):
    for name, (read, use) in ways().items():
        for row, expected in ((0, None), (1, "second-order-injection")):
            answer = asyncio.run(as_ali({}, lambda: use(read(f"SELECT n FROM notes WHERE id = {row}")[0]) and None))
            assert answer == expected, name


def test_every_way_to_read_a_stored_attack_asyncpg_and_aiomysql():
    import aiomysql
    import asyncpg

    async def main():
        pg = await asyncpg.connect(database="wiqa", **PG)
        await pg.execute("DROP TABLE IF EXISTS notes")
        await pg.execute("CREATE TABLE notes (id INT, n VARCHAR(40))")
        await pg.execute("INSERT INTO notes VALUES (0, 'bob'), (1, 'x'' OR 1=1 -- ')")
        my = await aiomysql.connect(db="wiqa", autocommit=True, **MY)
        async with my.cursor() as cursor:
            for sql in ("DROP TABLE IF EXISTS notes", "CREATE TABLE notes (id INT, n VARCHAR(40))",
                        "INSERT INTO notes VALUES (0, 'bob'), (1, 'x'' OR 1=1 -- ')"):
                await cursor.execute(sql)

        async def prepared(sql):
            return await (await pg.prepare(sql)).fetchrow()

        async def iterated(sql):
            async with pg.transaction():
                return [row async for row in pg.cursor(sql)][0]

        async def by_hand(sql):
            async with pg.transaction():
                return await (await pg.cursor(sql)).fetchrow()

        async def many(sql):
            return (await pg.fetchmany(sql + " AND $1 = 1", [(1,)]))[0]

        async def pg_use(value):
            await pg.fetch(f"SELECT n FROM notes WHERE n = '{value}'")

        async def unbuffered(sql):
            async with my.cursor(aiomysql.SSCursor) as cursor:
                await cursor.execute(sql)
                return [row async for row in cursor][0]

        async def my_use(value):
            async with my.cursor() as cursor:
                await cursor.execute(f"SELECT n FROM notes WHERE n = '{value}'")

        for read, use in ((prepared, pg_use), (iterated, pg_use), (by_hand, pg_use), (many, pg_use), (unbuffered, my_use)):
            for row, expected in ((0, None), (1, "second-order-injection")):
                async def work(read=read, use=use, row=row):
                    await use((await read(f"SELECT n FROM notes WHERE id = {row}"))[0])
                assert await as_ali({}, work) == expected, read.__name__
        await pg.close()
        my.close()
    asyncio.run(main())


def test_statements_that_do_not_go_through_execute():
    """psycopg's stream() and copy(), psycopg2's copy_expert(), asyncpg's fetchmany() and copy_from_query()."""
    import io

    import asyncpg
    import psycopg
    import psycopg2
    three = psycopg.connect(dbname="wiqa", autocommit=True, **PG)
    two = psycopg2.connect(dbname="wiqa", **PG)
    _seed(three.execute)

    def sql(value):
        return f"SELECT n FROM notes WHERE id = {value}"

    def copy(value):
        with three.cursor().copy(f"COPY ({sql(value)}) TO STDOUT") as rows:
            return len(list(rows))
    for run in (lambda v: len(list(three.cursor().stream(sql(v)))), copy,
                lambda v: two.cursor().copy_expert(f"COPY ({sql(v)}) TO STDOUT", io.StringIO()) or 1):
        assert asyncio.run(as_ali({"id": ATTACK}, lambda r=run: r(ATTACK))) == "sql-injection"
        assert asyncio.run(as_ali({"id": "1"}, lambda r=run: r("1"))) == 1

    async def main():
        pg = await asyncpg.connect(database="wiqa", **PG)
        assert await as_ali({"id": ATTACK}, lambda: pg.fetchmany(sql(ATTACK) + " AND $1 = 1", [(1,)])) == "sql-injection"
        assert await as_ali({"id": ATTACK}, lambda: pg.copy_from_query(sql(ATTACK), output=io.BytesIO())) == "sql-injection"
        assert await as_ali({"id": "1"}, lambda: pg.copy_from_query(sql("1"), output=io.BytesIO())) == "COPY 1"
        await pg.close()
    asyncio.run(main())


@pytest.mark.parametrize("mode", ["block", "monitor"])
def test_async_copy_asks_whose_a_record_is(mode):
    import psycopg

    async def copied(record):
        connection = await psycopg.AsyncConnection.connect(dbname="wiqa", autocommit=True, **PG)
        async with connection, connection.cursor() as cursor:
            await cursor.execute("DROP TABLE IF EXISTS orders")
            await cursor.execute("CREATE TABLE orders (id INT, owner_id TEXT, total INT)")
            await cursor.execute("INSERT INTO orders VALUES (1, 'ali', 10), (2, 'sara', 20)")

            async def work():
                context.current().mode = mode
                query = "COPY (WITH x AS (SELECT * FROM orders WHERE id = %s) SELECT total FROM x) TO STDOUT"
                async with cursor.copy(statement=query, params=(record,)) as copy:
                    assert [row async for row in copy.rows()] == [("10",) if record == 1 else ("20",)]
            return await as_ali({"id": record}, work)

    assert asyncio.run(copied(1)) is None
    assert asyncio.run(copied(2)) == ("idor" if mode == "block" else None)


@pytest.mark.parametrize("mode", ["block", "monitor"])
def test_asyncpg_cursors_and_prepared_statements_ask_whose_a_record_is(mode):
    import asyncpg
    by_id = "SELECT total FROM orders WHERE id = $1"

    async def read_with(way, record):
        pg = await asyncpg.connect(database="wiqa", **PG)
        try:
            await pg.execute("DROP TABLE IF EXISTS orders")
            await pg.execute("CREATE TABLE orders (id INT, owner_id TEXT, total INT)")
            await pg.execute("INSERT INTO orders VALUES (1, 'ali', 10), (2, 'sara', 20)")

            async def work():
                context.current().mode = mode
                async with pg.transaction():
                    assert await way(pg, record) == record * 10
            return await as_ali({"id": record}, work)
        finally:
            await pg.close()

    async def each(pg, record):
        return [row["total"] async for row in pg.cursor(by_id, record)][0]

    async def written_out(pg, record):
        return [row["total"] async for row in pg.cursor(f"SELECT total FROM orders WHERE id = {int(record)}")][0]

    async def opened(pg, record):
        return (await (await pg.cursor(by_id, record)).fetchrow())["total"]

    async def prepared(pg, record):
        return await (await pg.prepare(by_id)).fetchval(record)

    async def prepared_rows(pg, record):
        return (await (await pg.prepare(by_id)).fetch(record, timeout=5))[0]["total"]

    async def prepared_cursor(pg, record):
        return [row["total"] async for row in (await pg.prepare(by_id)).cursor(record, prefetch=2)][0]

    async def prepared_many(pg, record):
        statement = await pg.prepare("UPDATE orders SET total = total WHERE id = $1")
        await statement.executemany(iter([(record,)]))
        return record * 10

    for way in (each, written_out, opened, prepared, prepared_rows, prepared_cursor, prepared_many):
        assert asyncio.run(read_with(way, 1)) is None, way.__name__
        assert asyncio.run(read_with(way, 2)) == ("idor" if mode == "block" else None), way.__name__
