"""Query-level guards: findings only when user input actually reaches a query in a dangerous shape."""
from __future__ import annotations

import logging
from typing import Any

import pytest
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from mongomock_motor import AsyncMongoMockClient
from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import StaticPool

from wiqa import WiqaBlocked, WiqaMiddleware, context, mongo_guard
from wiqa.context import RequestInputs


def _app(mode: str, findings: list) -> FastAPI:
    app = FastAPI()
    app.add_middleware(WiqaMiddleware, mode=mode, on_finding=lambda f, p: findings.append(f))
    return app


async def _client(app: FastAPI) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


# ---------- MongoDB ----------

def _mongo_app(mode: str, findings: list) -> FastAPI:
    app = _app(mode, findings)
    db = AsyncMongoMockClient()["shop"]

    @app.post("/login")
    async def login(request: Request) -> dict:
        body = await request.json()  # vulnerable: raw dict straight into the filter
        user = await db.users.find_one({"username": body.get("username"), "password": body.get("password")})
        return {"ok": user is not None}

    @app.get("/adults")
    async def adults(name: str = "") -> dict:  # safe: operators written by the app
        await db.users.count_documents({"age": {"$gt": 18}, "name": name})
        return {"ok": True}

    @app.get("/js")
    async def js(name: str = "") -> dict:  # vulnerable: user text inside $where
        await db.users.find_one({"$where": f"this.name == '{name}'"})
        return {"ok": True}

    @app.post("/ignore")
    async def ignore(request: Request) -> dict:  # receives operators but never uses them
        await request.json()
        await db.users.find_one({"username": "fixed"})
        return {"ok": True}

    return app


@pytest.mark.asyncio
async def test_operator_that_reaches_the_query_is_confirmed():
    findings: list = []
    async with await _client(_mongo_app("monitor", findings)) as client:
        await client.post("/login", json={"username": "admin", "password": {"$ne": ""}})
    kinds = {f.kind for f in findings}
    assert "nosql-operator" in kinds and "nosql-injection" in kinds
    confirmed = next(f for f in findings if f.kind == "nosql-injection")
    assert confirmed.location == "mongo.users.find_one" and confirmed.detail == "$ne"


@pytest.mark.asyncio
async def test_operator_that_never_reaches_a_query_is_only_an_attempt():
    findings: list = []
    async with await _client(_mongo_app("monitor", findings)) as client:
        await client.post("/ignore", json={"username": {"$ne": ""}})
    assert {f.kind for f in findings} == {"nosql-operator"}


@pytest.mark.asyncio
async def test_app_written_operators_and_arabic_text_are_silent():
    findings: list = []
    async with await _client(_mongo_app("monitor", findings)) as client:
        for name in ["محمد عبد الرحمن", "O'Brien", "$15 discount", "أحمد (الصغير)"]:
            response = await client.get("/adults", params={"name": name})
            assert response.status_code == 200
    assert findings == []


@pytest.mark.asyncio
async def test_user_text_inside_where_is_js_injection_and_blocked():
    findings: list = []
    async with await _client(_mongo_app("block", findings)) as client:
        response = await client.get("/js", params={"name": "x' || '1'=='1"})
    assert response.status_code == 403
    assert response.json()["kind"] == "js-injection"


def test_real_pymongo_collection_is_guarded_before_any_network_call():
    from pymongo import MongoClient

    mongo_guard.install()
    collection = MongoClient("mongodb://127.0.0.1:1", connect=False, serverSelectionTimeoutMS=50)["db"]["users"]
    attack = {"$ne": ""}
    token = context.activate(RequestInputs(operator_values=[attack], mode="block"))
    try:
        with pytest.raises(WiqaBlocked):
            collection.find({"password": attack})  # find() is lazy; the guard runs at call time
    finally:
        context.deactivate(token)


def test_guards_do_nothing_outside_a_request():
    from pymongo import MongoClient

    mongo_guard.install()
    collection = MongoClient("mongodb://127.0.0.1:1", connect=False, serverSelectionTimeoutMS=50)["db"]["users"]
    collection.find({"password": {"$ne": ""}})  # no request context: background jobs are never touched


# ---------- SQL ----------

def _sql_app(mode: str, findings: list) -> FastAPI:
    app = _app(mode, findings)
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE users (name TEXT, secret TEXT)"))
        conn.execute(text("INSERT INTO users VALUES ('admin', 's3cret'), ('محمد', 'x')"))

    @app.get("/unsafe")
    def unsafe(name: str = "") -> dict:  # sync endpoint: runs in a thread, context must follow it
        with engine.connect() as conn:
            rows = conn.execute(text(f"SELECT name FROM users WHERE name = '{name}'")).fetchall()
        return {"rows": len(rows)}

    @app.get("/safe")
    def safe(name: str = "") -> dict:
        with engine.connect() as conn:
            rows = conn.execute(text("SELECT name FROM users WHERE name = :n"), {"n": name}).fetchall()
        return {"rows": len(rows)}

    return app


@pytest.mark.asyncio
async def test_sql_string_breakout_is_detected_in_a_threadpool_endpoint():
    findings: list = []
    async with await _client(_sql_app("monitor", findings)) as client:
        response = await client.get("/unsafe", params={"name": "' OR '1'='1"})
    assert response.json()["rows"] == 2  # monitor mode: the injection really ran
    assert [f.kind for f in findings] == ["sql-injection"]
    assert findings[0].detail == "quote-breakout"


@pytest.mark.asyncio
async def test_sql_injection_is_blocked_before_the_database():
    findings: list = []
    async with await _client(_sql_app("block", findings)) as client:
        response = await client.get("/unsafe", params={"name": "x' UNION SELECT secret FROM users --"})
    assert response.status_code == 403
    assert response.json()["kind"] == "sql-injection"


@pytest.mark.asyncio
async def test_parameterized_queries_never_trigger_whatever_the_input():
    findings: list = []
    async with await _client(_sql_app("block", findings)) as client:
        for name in ["' OR '1'='1", "1; DELETE FROM users", "محمد", "O'Brien"]:
            assert (await client.get("/safe", params={"name": name})).status_code == 200
        assert (await client.get("/unsafe", params={"name": "محمد"})).json()["rows"] == 1
    assert findings == []


@pytest.mark.asyncio
async def test_async_sqlalchemy_engine_is_guarded():
    findings: list = []
    app = _app("monitor", findings)
    engine = create_async_engine("sqlite+aiosqlite://")

    @app.get("/a")
    async def endpoint(q: str = "") -> dict:
        async with engine.connect() as conn:
            await conn.execute(text(f"SELECT 1 WHERE 'a' = '{q}'"))
        return {"ok": True}

    async with await _client(app) as client:
        await client.get("/a", params={"q": "a' OR 1=1 --"})
    await engine.dispose()
    assert [f.kind for f in findings] == ["sql-injection"]


# ---------- XSS and forms ----------

@pytest.mark.asyncio
async def test_xss_in_json_and_form_bodies():
    findings: list = []
    app = _app("block", findings)

    @app.post("/comment")
    async def comment(request: Request) -> dict:
        return {"ok": True}

    async with await _client(app) as client:
        r1 = await client.post("/comment", json={"text": "<img src=x onerror=alert(1)>"})
        r2 = await client.post("/comment", data={"text": "<script>alert(1)</script>"})
        r3 = await client.post("/comment", json={"text": "منتج حلو جدا <3 وسعره $15"})
    assert (r1.status_code, r2.status_code, r3.status_code) == (403, 403, 200)
    assert [f.location for f in findings] == ["body.text", "body.text"]


@pytest.mark.asyncio
async def test_query_guard_can_be_turned_off(caplog: Any):
    findings: list = []
    app = FastAPI()
    app.add_middleware(WiqaMiddleware, mode="monitor", guard_queries=False,
                       on_finding=lambda f, p: findings.append(f))

    @app.get("/x")
    async def x() -> dict:
        assert context.current() is None
        return {"ok": True}

    async with await _client(app) as client:
        assert (await client.get("/x")).status_code == 200


# ---------- user text used as a regex (seen in a real FastAPI + Motor app) ----------

def _search_app(mode: str, findings: list) -> FastAPI:
    import re

    app = _app(mode, findings)
    db = AsyncMongoMockClient()["shop"]

    @app.get("/raw")
    async def raw(q: str) -> dict:  # vulnerable: {"$regex": q}
        await db.items.count_documents({"$or": [{"title": {"$regex": q, "$options": "i"}}]})
        return {"ok": True}

    @app.get("/compiled")
    async def compiled(q: str) -> dict:  # vulnerable: re.compile(q), as $regex and as the field value
        await db.items.count_documents({"description": {"$regex": re.compile(q, re.IGNORECASE)}})
        await db.items.count_documents({"title": re.compile(q)})
        return {"ok": True}

    @app.get("/escaped")
    async def escaped(q: str) -> dict:  # safe
        await db.items.count_documents({"title": {"$regex": re.escape(q), "$options": "i"}})
        await db.items.count_documents({"title": q})  # plain equality, never a regex
        return {"ok": True}

    return app


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["/raw", "/compiled"])
async def test_user_regex_with_nested_quantifiers_is_blocked(route: str) -> None:
    findings: list = []
    async with await _client(_search_app("block", findings)) as client:
        assert (await client.get(route, params={"q": "مطبخ (خشب)"})).status_code == 200
        assert (await client.get(route, params={"q": "(a+)+$"})).status_code == 403
    # monitor mode lets the request run, so the query-level guard sees the regex reach MongoDB
    findings.clear()
    async with await _client(_search_app("monitor", findings)) as client:
        await client.get(route, params={"q": "(a+)+$"})
    assert any(f.kind == "regex-dos" and f.location.startswith("mongo.") for f in findings)


@pytest.mark.asyncio
async def test_escaped_search_never_reaches_the_query_guard() -> None:
    findings: list = []
    async with await _client(_search_app("monitor", findings)) as client:
        await client.get("/escaped", params={"q": "(a+)+$"})
    # the request-level scan still reports the suspicious value, but no query used it as a regex
    assert not [f for f in findings if f.location.startswith("mongo.")]


def test_mysql_string_literals_are_tokenized_with_backslash_escapes() -> None:
    from wiqa.sql_guard import check, tokenize

    sql = r"SELECT * FROM u WHERE n = 'it\'s ok' AND x = 1"  # MySQL escapes a quote with a backslash
    tokens = [(t.kind, sql[t.start:t.end]) for t in tokenize(sql, "mysql") if t.kind != "ws"]
    assert ("string", r"'it\'s ok'") in tokens
    assert ("op", "=") in tokens and ("word", "AND") in tokens

    safe = RequestInputs(strings=["محمد - الدور 2"])
    assert check("SELECT * FROM u WHERE n = 'محمد - الدور 2'", safe, "mysql") == []
    attack = RequestInputs(strings=["x' OR 1=1 -- "])
    assert check("SELECT * FROM u WHERE n = 'x' OR 1=1 -- '", attack, "mysql")
