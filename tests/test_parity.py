"""What wiqa-node covered and wiqa-python did not: direct sqlite3 / aiosqlite / MySQL drivers, and ownership
for lists, $in, $or, hidden owners, many-record writes and other spellings of an id. Every attack has a
harmless twin that must pass. Real drivers: sqlite3, aiosqlite, MySQLdb, mysql.connector, aiomysql, pymongo
(sync and async) and Motor."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager

import pytest

from wiqa import WiqaBlocked, owned_by, set_user
from wiqa.context import activate, collect, deactivate
from wiqa.core import install_guards
from wiqa.idor import clear_rules

from mongo_server import mongo_server

INJECTION = "x' OR '1'='1"
ORDERS = [{"_id": n, "owner_id": "ali" if n < 2000 else "sara", "customer_id": 7, "total": n}
          for n in (1001, 1002, 1003, 2001, 2002, 2003)]


@pytest.fixture(autouse=True)
def _guards():
    install_guards()
    clear_rules()
    owned_by("orders", "owner_id")
    yield
    clear_rules()


@contextmanager
def request(*values, body=None, path="/", user=None, mode="block"):
    inputs = collect([("q", v) for v in values], body, [], path, [])
    inputs.mode = mode
    inputs.found = []
    inputs.report = inputs.found.append
    token = activate(inputs)
    try:
        if user:
            set_user(user)
        yield inputs
    finally:
        deactivate(token)


@contextmanager
def refused(kind):
    with pytest.raises(WiqaBlocked) as caught:
        yield
    assert caught.value.finding.kind == kind


# ---------- sqlite3 ----------

def _users(**options):
    db = sqlite3.connect(":memory:", **options)
    db.executescript("CREATE TABLE users (name TEXT, role TEXT); INSERT INTO users VALUES ('ali', 'user'), ('sara', 'user');")
    return db


class AppConnection(sqlite3.Connection):
    pass


class AppCursor(sqlite3.Cursor):
    pass


@pytest.mark.parametrize("options", [{}, {"factory": AppConnection}])
def test_sqlite3_injection_is_refused_on_every_method(options):
    db = _users(**options)
    bad = f"SELECT * FROM users WHERE name = '{INJECTION}'"
    with request(INJECTION):
        for run in (db.execute, db.cursor().execute, db.cursor(AppCursor).execute, db.executescript, db.cursor().executescript):
            with refused("sql-injection"):
                run(bad)
        with refused("sql-injection"):
            db.executemany(f"INSERT INTO users VALUES ('{INJECTION}', ?)", [("user",)])


def test_sqlite3_bound_values_and_normal_text_pass():
    db = _users()
    assert isinstance(_users(factory=AppConnection), AppConnection)
    assert isinstance(db.cursor(AppCursor), AppCursor)
    with request(INJECTION, "ali"):
        assert db.execute("SELECT * FROM users WHERE name = ?", (INJECTION,)).fetchall() == []
        assert db.execute("SELECT name FROM users WHERE name = :n", {"n": "ali"}).fetchone() == ("ali",)
        assert [r[0] for r in db.execute("SELECT name FROM users WHERE name = 'ali'")] == ["ali"]
        db.executemany("INSERT INTO users VALUES (?, ?)", [(INJECTION, "user")])
    assert db.execute(f"SELECT count(*) FROM users WHERE name = '{INJECTION}'").fetchone()  # outside a request


def test_sqlite3_row_factory_and_transactions_still_work():
    db = _users()
    db.row_factory = sqlite3.Row
    with request("ali"):
        with db:
            db.execute("UPDATE users SET role = ? WHERE name = ?", ("editor", "ali"))
        row = db.execute("SELECT * FROM users WHERE name = 'ali'").fetchone()
    assert row["role"] == "editor" and row.keys() == ["name", "role"]


@pytest.mark.parametrize("row_factory", [None, sqlite3.Row])
def test_sqlite3_stored_text_used_in_a_later_query_is_refused(row_factory):
    db = _users()
    db.execute("INSERT INTO users VALUES (?, 'user')", (INJECTION,))
    db.row_factory = row_factory
    reads = (lambda c: c.fetchone(), lambda c: c.fetchall()[0], lambda c: c.fetchmany(1)[0], lambda c: next(iter(c)))
    for read in reads:
        with request("hello"):
            name = read(db.execute("SELECT name FROM users WHERE rowid = 3"))[0]
            assert db.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()
            with refused("second-order-injection"):
                db.execute(f"SELECT * FROM users WHERE name = '{name}'")


def test_sqlite3_mass_assignment_is_logged():
    db = _users()
    with request(body={"name": "ali", "role": "admin"}) as inputs:
        noted = []
        inputs.warn = noted.append
        db.execute("INSERT INTO users (name, role) VALUES (?, ?)", ("ali", "user"))
        assert noted == []
        db.execute("INSERT INTO users (name, role) VALUES (?, ?)", ("ali", "admin"))
        assert [f.kind for f in noted] == ["mass-assignment"]


@pytest.mark.asyncio
async def test_aiosqlite_injection_is_refused_and_bound_values_pass():
    import aiosqlite

    async with aiosqlite.connect(":memory:") as db:
        await db.executescript("CREATE TABLE users (name TEXT); INSERT INTO users VALUES ('ali');")
        bad = f"SELECT * FROM users WHERE name = '{INJECTION}'"
        with request(INJECTION, "ali"):
            cursor = await db.cursor()
            for run in (db.execute, db.executescript, db.execute_fetchall, cursor.execute, cursor.executescript):
                with refused("sql-injection"):
                    await run(bad)
            with refused("sql-injection"):
                async with db.execute(bad):
                    pass
            assert await db.execute_fetchall("SELECT * FROM users WHERE name = ?", (INJECTION,)) == []
            assert await db.execute_fetchall("SELECT * FROM users WHERE name = 'ali'") == [("ali",)]


# ---------- MySQL drivers: the attack is refused before any connection is used ----------

def _mysql_cursors():
    import aiomysql.cursors
    import mysql.connector.cursor as pure
    import mysql.connector.aio.cursor as aio
    found = [pure.MySQLCursor, pure.MySQLCursorBufferedDict,
             pure.MySQLCursorPrepared, aio.MySQLCursor, aiomysql.cursors.Cursor, aiomysql.cursors.SSDictCursor]
    try:  # needs the MySQL client library, so CI has it on Windows only
        import MySQLdb.cursors

        found += [MySQLdb.cursors.Cursor, MySQLdb.cursors.SSDictCursor]
    except ImportError:
        pass
    try:
        import mysql.connector.cursor_cext as cext

        found += [cext.CMySQLCursor, cext.CMySQLCursorDict]
    except ImportError:
        pass
    return found


@pytest.mark.parametrize("cls", _mysql_cursors(), ids=lambda c: f"{c.__module__}.{c.__name__}")
@pytest.mark.parametrize("method", ["execute", "executemany"])
@pytest.mark.asyncio
async def test_mysql_drivers(cls, method):
    async def call(sql, params):
        result = getattr(cls.__new__(cls), method)(sql, params)
        if hasattr(result, "__await__"):
            await result

    params = [(INJECTION,)] if method == "executemany" else (INJECTION,)
    with request(INJECTION):
        with refused("sql-injection"):
            await call(f"SELECT * FROM users WHERE name = '{INJECTION}'", params)
        with pytest.raises(Exception) as other:  # no connection behind this cursor: the driver's own error
            await call("SELECT * FROM users WHERE name = %s", params)
        assert not isinstance(other.value, WiqaBlocked)


@pytest.mark.asyncio
async def test_aiomysql_rows_are_kept_for_the_second_order_check():
    import asyncio

    from aiomysql.cursors import Cursor

    cursor = Cursor.__new__(Cursor)
    cursor._loop, cursor._rows, cursor._rownumber, cursor._executed = asyncio.get_running_loop(), [(INJECTION,)], 0, "x"
    with request("hello") as inputs:
        assert await cursor.fetchone() == (INJECTION,)
        assert INJECTION in inputs.stored


# ---------- ownership: other spellings of an id ----------

@pytest.mark.parametrize("sent, stored", [
    ("02001", "2001"), (" 2001 ", "2001"), ("+2001", "2001"), ("2_001", "2001"), ("٢٠٠١", "2001"), ("2001.0", "2001"),
    ("65F0AA11BB22CC33DD44EE55", "65f0aa11bb22cc33dd44ee55"),
    ("6F9619FF8B86D011B42D00C04FC964FF", "6f9619ff-8b86-d011-b42d-00c04fc964ff"),
    ("{6F9619FF-8B86-D011-B42D-00C04FC964FF}", "6f9619ff-8b86-d011-b42d-00c04fc964ff"),
])
def test_an_id_is_recognised_however_it_is_written(sent, stored):
    assert stored in collect([("id", sent)], None, [], "/", []).id_values
    assert stored in collect([], {"order_id": sent}, [], "/", []).id_values
    assert stored in collect([], None, [], f"/orders/{sent}", []).id_values


def test_a_json_number_with_a_decimal_point_is_the_same_id():
    assert "2001" in collect([], {"order_id": 2001.0}, [], "/", []).id_values
    ids = collect([], {"order_id": True, "price": 12.5}, [], "/", []).id_values
    assert not ids & {"1", "12", "12.5"}


# ---------- ownership: MongoDB, against the real drivers ----------

MINE, HIS = {"path": "/orders/1001"}, {"path": "/orders/2001"}
BOTH = {"body": {"ids": [1001, 2001]}}

REFUSED_READS = [
    (HIS, {"_id": 2001}, None),
    (HIS, {"_id": 2001}, {"total": 1}),                       # the owner is not read back
    (HIS, {"_id": 2001}, {"total": 1, "_id": 0}),
    (BOTH, {"_id": {"$in": [1001, 2001]}}, None),
    (BOTH, {"_id": {"$in": [1001, 2001]}}, {"total": 1}),
    (BOTH, {"_id": {"$in": [1001, 2001]}}, {"total": 1, "_id": 0}),
    (HIS, {"$or": [{"_id": 2001}, {"total": -1}]}, None),
]
ALLOWED_READS = [
    (MINE, {"_id": 1001}, {"total": 1}),
    ({"body": {"ids": [1001, 1002]}}, {"_id": {"$in": [1001, 1002]}}, {"total": 1}),
    ({"body": {"ids": [1001, 1002]}}, {"_id": {"$in": [1001, 1002]}}, {"total": 1, "_id": 0}),
    (HIS, {"_id": 2001, "owner_id": "ali"}, None),
    (HIS, {"$or": [{"owner_id": "ali"}, {"_id": -1}]}, None),  # the app asked the ownership question itself
    ({"path": "/customers/7/orders"}, {"customer_id": 7}, None),  # a list under a parent
    ({"path": "/orders"}, {}, None),
]


def _sync_reads(collection):
    return {
        "for": lambda s, p: list(collection.find(s, p)),
        "to_list": lambda s, p: collection.find(s, p).to_list(),
        "next": lambda s, p: collection.find(s, p, batch_size=1).next() and list(collection.find(s, p, batch_size=1)),
        "find_one": lambda s, p: collection.find_one(s, p),
    }


@pytest.mark.parametrize("read", ["for", "to_list", "next", "find_one"])
def test_pymongo_reads(read):
    import pymongo

    with mongo_server(ORDERS) as server, pymongo.MongoClient(server.url) as client:
        run = _sync_reads(client.shop.orders)[read]
        for facts, spec, projection in REFUSED_READS:
            if read == "find_one" and "$in" in str(spec):
                continue  # one record comes back, and it is ali's
            with request(user="ali", **facts), refused("idor"):
                run(spec, projection)
        for facts, spec, projection in ALLOWED_READS:
            with request(user="ali", mode="monitor", **facts) as inputs:
                if spec.get("_id") == 2001:
                    list(client.shop.orders.find(spec, projection))
                else:
                    assert run(spec, projection)
                assert inputs.found == [], spec


@pytest.mark.parametrize("driver", ["pymongo", "motor"])
@pytest.mark.asyncio
async def test_async_reads(driver):
    import pymongo
    from motor.motor_asyncio import AsyncIOMotorClient

    with mongo_server(ORDERS) as server:
        client = pymongo.AsyncMongoClient(server.url) if driver == "pymongo" else AsyncIOMotorClient(server.url)
        orders = client.shop.orders

        async def loop(spec, projection):
            return [doc async for doc in orders.find(spec, projection)]

        async def to_list(spec, projection):
            return await orders.find(spec, projection).to_list(None)

        for run in (loop, to_list):
            for facts, spec, projection in REFUSED_READS:
                with request(user="ali", **facts), refused("idor"):
                    await run(spec, projection)
            for facts, spec, projection in ALLOWED_READS:
                with request(user="ali", mode="monitor", **facts) as inputs:
                    await run(spec, projection)
                    assert inputs.found == [], spec
        with request(user="ali", **HIS), refused("idor"):
            await orders.find_one({"_id": 2001}, {"total": 1})
        closing = client.close()
        if closing is not None:
            await closing


def test_pymongo_writes_to_many_records():
    import pymongo

    with mongo_server(ORDERS) as server, pymongo.MongoClient(server.url) as client:
        orders = client.shop.orders
        both = {"_id": {"$in": [1001, 2001]}}
        with request(user="ali", **BOTH):
            for write in (lambda: orders.delete_many(both), lambda: orders.update_many(both, {"$set": {"total": 0}}),
                          lambda: orders.update_one({"$or": [{"_id": 2001}]}, {"$set": {"total": 0}})):
                with refused("idor"):
                    write()
        assert not {"update", "delete"} & set(server.commands), "nothing was written"
        with request(user="ali", body={"ids": [1001, 1002]}):
            assert orders.delete_many({"_id": {"$in": [1001, 1002]}}).deleted_count == 2
        with request(user="ali", path="/customers/7/orders"):
            assert orders.update_many({"customer_id": 7}, {"$set": {"total": 0}}).modified_count == 4


def test_a_finding_is_reported_once_per_call():
    import pymongo

    with mongo_server(ORDERS) as server, pymongo.MongoClient(server.url) as client:
        with request(user="ali", mode="monitor", **HIS) as inputs:
            assert client.shop.orders.find_one({"_id": 2001})
        assert [f.location for f in inputs.found] == ["mongo.orders.find_one"]


def test_mongomock_behaves_the_same():
    import mongomock

    orders = mongomock.MongoClient().shop.orders
    orders.insert_many(ORDERS)
    for facts, spec, projection in REFUSED_READS:
        with request(user="ali", **facts), refused("idor"):
            list(orders.find(spec, projection))
    for facts, spec, projection in ALLOWED_READS:
        with request(user="ali", mode="monitor", **facts) as inputs:
            list(orders.find(spec, projection))
            assert inputs.found == []


MOTOR_ORDER = '''
import asyncio, sys
sys.path.insert(0, "tests")
import motor.motor_asyncio                      # the app's own import comes first
import wiqa
wiqa.install_guards()                           # what add_middleware(WiqaMiddleware) does
from mongo_server import mongo_server
from wiqa.context import activate, collect

async def main():
    bad = {"name": {"$ne": ""}}
    with mongo_server([{"_id": 1, "name": "ali"}]) as server:
        users = motor.motor_asyncio.AsyncIOMotorClient(server.url).shop.users
        inputs = collect([], {"name": {"$ne": ""}}, [], "/", [])
        inputs.mode = "block"
        activate(inputs)
        for call in (lambda: users.find_one(bad), lambda: users.find(bad).to_list(None),
                     lambda: users.aggregate([{"$match": bad}]).to_list(None), lambda: users.delete_many(bad),
                     lambda: users.update_one(bad, {"$set": {"x": 1}}), lambda: users.count_documents(bad),
                     lambda: users.find_one_and_update(bad, {"$set": {"x": 1}})):
            try:
                await call()
            except wiqa.WiqaBlocked:
                pass
        assert server.commands == [], server.commands
        await users.delete_many({"name": "ali"})
        assert server.commands == ["delete"]

asyncio.run(main())
'''


def test_motor_imported_before_wiqa_is_still_guarded():
    import subprocess
    import sys
    from pathlib import Path

    done = subprocess.run([sys.executable, "-c", MOTOR_ORDER], cwd=Path(__file__).parent.parent, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


PNG = b"\x89PNG\r\n\x1a\n" + bytes(40)
SVG = b'<svg xmlns="http://www.w3.org/2000/svg">'


def judged(name, kind, content):
    from wiqa.upload_guard import Upload, check_upload

    finding = check_upload(Upload("f", name, kind, content))
    return finding and finding.detail


@pytest.mark.parametrize("name, kind, content", [
    ("s.php", "image/png", b"A" * 200_000 + b"<?php echo 1;"),
    ("s.php", "text/plain", b"<? echo 1;"),
    ("a.jpg", "image/jpeg", PNG + bytes(200_000) + b"<?php echo 1;"),
    ("a.svg", "image/svg+xml", b"<svg><!--" + b"x" * 200_000 + b"--><script>alert(1)</script></svg>"),
    ("a.svg", "image/svg+xml", b"<svg><!--" + b"x" * 2_000_000 + b'--><g onclick="alert(1)"/></svg>'),
    ("a.svg", "image/svg+xml", b'<svg><a href="java&#115;cript:alert(1)">x</a></svg>'),
    ("a.svg", "image/svg+xml", b'<svg><a href="javascript&colon;alert(1)">x</a></svg>'),
    ("a.svg", "image/svg+xml", b'<!DOCTYPE svg [<!ENTITY j "javascript:alert(1)">]><svg><a href="&j;">x</a></svg>'),
    ("a.svg", "image/svg+xml", "<svg><script>alert(1)</script></svg>".encode("utf-16")),
    ("a.pdf", "application/pdf", b"\xef\xbb\xbf<html><body onload=alert(1)>"),
    ("a.svg", "image/svg+xml", b"<svg><!--" + b"x" * 2_000_000 + b'--><set attributeName="onclick" to="alert(1)"/></svg>'),
])
def test_padding_and_spelling_hide_nothing_in_an_upload(name, kind, content):
    assert judged(name, kind, content)


@pytest.mark.parametrize("name, kind, content", [
    ("a.svg", "image/svg+xml", SVG + b"<title>javascript: the good parts, on = off</title></svg>"),
    ("a.svg", "image/svg+xml", SVG + b'<a href="/orders?a=1&amp;b=&#50;"><rect/></a></svg>'),
    ("a.svg", "image/svg+xml", SVG + b'<path d="M0 0L9 9"/>' * 80_000 + b"</svg>"),
    ("a.svg", "image/svg+xml", SVG + b'<animate attributeName="opacity" from="0" to="1"/>' * 30_000 + b"</svg>"),
    ("a.svg", "image/svg+xml", SVG + b'<a href="&amp;x">t</a></svg>'),
    ("a.html", "text/html", b"<p>if one = two, once = 1</p>" * 60_000),
    ("a.txt", "text/plain", b"start with <?php_info in the docs"),
    ("a.png", "image/png", PNG + bytes(range(256)) * 8_000),
])
def test_ordinary_files_pass_whatever_their_size(name, kind, content):
    assert judged(name, kind, content) is None


def test_any_number_of_slashes_is_another_site():
    from wiqa.context import collect
    from wiqa.redirect import judge

    for location in ("///evil.example", "////evil.example/x", "/\\/evil.example"):
        assert judge(location, collect([("next", location)], None, [], "/", []), []), location
    assert judge("/a//b", collect([("next", "/a//b")], None, [], "/", []), []) is None


def test_an_apps_own_sqlite_classes_keep_their_keywords():
    class Cursor(sqlite3.Cursor):
        def execute(self, sql, params=(), *, tag=None):
            self.tag = tag
            return super().execute(sql, params)

    class Connection(sqlite3.Connection):
        def execute(self, sql, params=(), *, tag=None):
            return self.cursor(Cursor).execute(sql, params, tag=tag)

    db = sqlite3.connect(":memory:", factory=Connection)
    assert db.execute("SELECT ?", params=(1,), tag="a").fetchone() == (1,)
    assert db.cursor(Cursor).execute("SELECT 1", tag="b").tag == "b"
    with request(INJECTION), refused("sql-injection"):
        db.execute(f"SELECT '{INJECTION}'", tag="c")
