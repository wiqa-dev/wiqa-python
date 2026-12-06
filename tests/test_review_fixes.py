"""0.8.0 review: false positives and gaps found by an independent review, each pinned by a test."""
from __future__ import annotations

import asyncio
import hashlib
import socket
import subprocess
import sys

import pytest
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from mongomock_motor import AsyncMongoMockClient
from starlette.applications import Starlette
from starlette.routing import Route
from werkzeug.test import Client

from wiqa import WiqaMiddleware, WiqaWSGIMiddleware, owned_by, set_user
from wiqa.command_guard import check_shell
from wiqa.context import RequestInputs
from wiqa.core import Engine
from wiqa.idor import ID_KEY, clear_rules

PEER = ("203.0.113.7", 5000)


def _client(app, peer=PEER) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, client=peer), base_url="http://test")


# ---------- SSRF ----------

def _ssrf_app(findings: list) -> FastAPI:
    app = FastAPI()
    app.add_middleware(WiqaMiddleware, mode="block", on_finding=lambda f, p: findings.append(f))

    @app.get("/sidecar")
    async def sidecar(url: str = "") -> dict:
        socket.getaddrinfo("localhost", 8001)  # the app's own call to a sibling service
        return {"ok": True}

    @app.get("/fetch-ip")
    async def fetch_ip(url: str) -> dict:
        try:
            await asyncio.open_connection("127.0.0.1", 9)  # IP literal: asyncio skips getaddrinfo
        except OSError:
            pass
        return {"ok": True}

    return app


@pytest.mark.asyncio
async def test_a_referer_or_the_apps_own_host_is_never_a_user_chosen_target():
    findings: list = []
    async with _client(_ssrf_app(findings)) as client:
        response = await client.get("/sidecar", headers={"referer": "http://localhost:3000/page",
                                                         "host": "localhost:8000"})
        assert response.status_code == 200
        response = await client.get("/sidecar", params={"url": "https://wiqa.dev/x"},
                                    headers={"referer": "http://localhost:3000/"})
        assert response.status_code == 200
    assert findings == []


@pytest.mark.asyncio
async def test_async_connect_to_a_user_ip_literal_is_blocked():
    async with _client(_ssrf_app([])) as client:
        response = await client.get("/fetch-ip", params={"url": "http://127.0.0.1/admin"})
    assert response.status_code == 403 and response.json()["kind"] == "ssrf"


# ---------- client address behind a proxy ----------

def test_forwarded_for_is_read_from_the_right():
    one = Engine(client_ip_header="x-forwarded-for", guard_queries=False)
    two = Engine(client_ip_header="x-forwarded-for", trusted_proxies=2, guard_queries=False)
    header = {"x-forwarded-for": "6.6.6.6, 198.51.100.4"}  # the client typed 6.6.6.6, nginx appended
    assert one.client_ip(header, "10.0.0.1") == "198.51.100.4"
    assert two.client_ip(header, "10.0.0.1") == "6.6.6.6"
    assert one.client_ip({"x-forwarded-for": "198.51.100.4"}, "10.0.0.1") == "198.51.100.4"
    assert one.client_ip({}, "10.0.0.1") == "10.0.0.1"


# ---------- login brute force ----------

def _login_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(WiqaMiddleware, mode="block", login_limit=3)

    @app.post("/login")
    async def login(request: Request):
        from fastapi import HTTPException

        body = await request.json()
        if (body["email"], body["password"]) != ("me@example.com", "mine"):
            raise HTTPException(401)
        return {"token": "t"}

    return app


@pytest.mark.asyncio
async def test_logging_into_your_own_account_does_not_clear_guesses_at_another():
    async with _client(_login_app()) as client:
        for _ in range(3):
            await client.post("/login", json={"email": "victim@example.com", "password": "guess"})
            assert (await client.post("/login", json={"email": "me@example.com", "password": "mine"})
                    ).status_code == 200
        locked = await client.post("/login", json={"email": "victim@example.com", "password": "guess"})
    assert locked.status_code == 429


@pytest.mark.asyncio
async def test_trying_many_accounts_from_one_address_locks_too():
    async with _client(_login_app()) as client:
        codes = [(await client.post("/login", json={"email": f"user{n}@example.com", "password": "123456"})
                  ).status_code for n in range(14)]
    assert codes[:12] == [401] * 12 and codes[12:] == [429, 429]


# ---------- error pages ----------

@pytest.mark.asyncio
async def test_starlette_debug_traceback_is_replaced():
    async def boom(request):
        raise RuntimeError("db password is hunter2")

    app = Starlette(debug=True, routes=[Route("/boom", boom)])
    app.add_middleware(WiqaMiddleware, mode="block")
    transport = ASGITransport(app=app, client=PEER, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/boom")
    assert response.status_code == 500
    assert "Traceback" not in response.text and "hunter2" not in response.text
    assert response.json()["error"] == "server_error"


# ---------- the guards never break normal code ----------

def test_hashlib_with_an_odd_buffer_outside_a_request_still_works():
    class Buffer(bytes):
        def __bool__(self) -> bool:
            raise ValueError("truth value is ambiguous")

    assert hashlib.md5(Buffer(b"abc")).hexdigest() == hashlib.md5(b"abc").hexdigest()
    assert hashlib.new("sha1", Buffer(b"abc")).hexdigest() == hashlib.sha1(b"abc").hexdigest()


def test_wsgi_write_callable_delivers_every_chunk():
    def app(environ, start_response):
        write = start_response("200 OK", [("content-type", "text/plain")])
        write(b"a")
        write(b"b")
        write(b"c")
        return []

    response = Client(WiqaWSGIMiddleware(app, mode="block")).get("/")
    assert response.data == b"abc"


# ---------- command injection ----------

def _inputs(*strings: str) -> RequestInputs:
    return RequestInputs(strings=list(strings))


def test_user_text_that_becomes_an_option_of_a_shell_command():
    name = "a.png -write /tmp/x"
    assert check_shell(f"convert {name} out.png", _inputs(name), windows=False)[0].detail == "option-injection"
    assert check_shell(f"convert '{name}' out.png", _inputs(name), windows=False) == []
    assert check_shell(f"convert -- {name}", _inputs(name), windows=False) == []


def test_plain_text_with_spaces_and_percent_signs_never_fires():
    assert check_shell("grep محمد علي notes.txt", _inputs("محمد علي"), windows=False) == []
    assert check_shell('findstr "50%" prices.txt', _inputs("50%"), windows=True) == []
    assert check_shell("echo خصم - 20", _inputs("خصم - 20"), windows=False) == []
    assert check_shell('findstr "%PATH%" f.txt', _inputs("%PATH%"), windows=True)[0].kind == "command-injection"


@pytest.mark.skipif(sys.platform != "win32", reason="cmd.exe joins list arguments only on Windows")
@pytest.mark.asyncio
async def test_windows_list_with_shell_true_checks_every_argument():
    app = FastAPI()
    app.add_middleware(WiqaMiddleware, mode="block")

    @app.get("/echo")
    async def echo(text: str) -> dict:
        subprocess.run(["echo", text], shell=True, capture_output=True)
        return {"ok": True}

    async with _client(app) as client:
        # list2cmdline escapes " as \" which cmd.exe does not understand: the quote ends the quoting
        assert (await client.get("/echo", params={"text": 'x" & calc & "'})).status_code == 403
        assert (await client.get("/echo", params={"text": "x & y"})).status_code == 200  # stays inside quotes
        assert (await client.get("/echo", params={"text": "مرحبا"})).status_code == 200


# ---------- IDOR ----------

def test_words_that_merely_end_in_id_are_not_id_fields():
    for word in ("paid", "valid", "android", "kid", "grid", "said", "avoid"):
        assert not ID_KEY.search(word), word
    for word in ("id", "ID", "orderId", "order_id", "userIDs", "pk", "uuid", "user-uid"):
        assert ID_KEY.search(word), word


@pytest.mark.asyncio
async def test_find_one_with_a_bare_id_is_checked():
    clear_rules()
    owned_by("orders", "owner_id")
    db = AsyncMongoMockClient()["shop"]
    await db.orders.insert_many([{"_id": 1, "owner_id": "ali"}, {"_id": 2, "owner_id": "sara"}])
    app = FastAPI()
    app.add_middleware(WiqaMiddleware, mode="block")

    @app.get("/orders/{order_id}")
    async def get_order(order_id: int) -> dict:
        set_user("ali")
        return {"found": await db.orders.find_one(order_id) is not None}

    try:
        async with _client(app) as client:
            assert (await client.get("/orders/1")).status_code == 200
            assert (await client.get("/orders/2")).status_code == 403
    finally:
        clear_rules()
