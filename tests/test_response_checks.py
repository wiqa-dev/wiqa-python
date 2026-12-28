"""0.7.0: login brute force, leaked error pages and risky settings."""
from __future__ import annotations

import traceback

import asyncio

import pytest
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from httpx import ASGITransport, AsyncClient
from werkzeug.test import Client

from wiqa import WiqaMiddleware, WiqaWSGIMiddleware
from wiqa.response_guard import header_warnings, is_login_attempt, leak_detail

PEER = ("203.0.113.7", 5000)
GOOD = {"email": "ali@example.com", "password": "correct horse"}
BAD = {"email": "ali@example.com", "password": "wrong"}


def _client(app, peer=PEER) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, client=peer), base_url="http://test")


def _app(findings: list | None = None, **options) -> FastAPI:
    app = FastAPI()
    if findings is not None:
        options["on_finding"] = lambda f, p: findings.append(f)
    app.add_middleware(WiqaMiddleware, **options)

    @app.post("/login")
    async def login(request: Request) -> dict:
        body = await request.json()
        if body.get("password") != GOOD["password"]:
            raise HTTPException(401, "wrong email or password")
        return {"token": "t"}

    @app.get("/me")
    async def me(authorization: str | None = Header(None)) -> dict:
        raise HTTPException(401, "token expired")

    @app.get("/crash")
    async def crash() -> Response:
        try:
            1 / 0
        except ZeroDivisionError:
            return PlainTextResponse(traceback.format_exc(), status_code=500)  # a leaky error handler

    @app.get("/clean-error")
    async def clean_error() -> Response:
        return JSONResponse({"detail": "try again later"}, status_code=503)

    @app.get("/cookie")
    async def cookie(response: Response) -> dict:
        response.set_cookie("session_id", "abc")  # no httponly, no secure
        response.set_cookie("csrftoken", "x")  # must stay readable by JS: not a warning
        return {"ok": True}

    @app.get("/cors")
    async def cors() -> Response:
        return JSONResponse({}, headers={"access-control-allow-origin": "*",
                                         "access-control-allow-credentials": "true"})

    return app


# ---------- login brute force ----------

def test_login_attempt_needs_a_password_like_field():
    assert is_login_attempt({"email": "a", "password": "x"}, [])
    assert is_login_attempt(None, [("otp", "1234")])
    assert is_login_attempt({"newPassword": "x"}, [])
    assert not is_login_attempt({"email": "a"}, [])
    assert not is_login_attempt({"password": ""}, [])
    assert not is_login_attempt({"passport_no": "A1"}, [])


@pytest.mark.asyncio
async def test_repeated_failures_lock_that_login_for_that_address():
    async with _client(_app(mode="block", login_limit=3, login_minutes=10)) as client:
        for _ in range(3):
            assert (await client.post("/login", json=BAD)).status_code == 401
        locked = await client.post("/login", json=GOOD)
    assert locked.status_code == 429
    assert locked.json()["error"] == "login_locked_by_wiqa"
    assert int(locked.headers["retry-after"]) > 500
    async with _client(_app(mode="block", login_limit=3), ("198.51.100.4", 1)) as other:
        assert (await other.post("/login", json=GOOD)).status_code == 200


@pytest.mark.asyncio
async def test_a_lock_leaves_other_pages_working():
    app = _app(mode="block", login_limit=2)
    async with _client(app) as client:
        for _ in range(2):
            await client.post("/login", json=BAD)
        assert (await client.post("/login", json=GOOD)).status_code == 429
        assert (await client.get("/clean-error")).status_code == 503  # the rest of the app is untouched


@pytest.mark.asyncio
async def test_a_typo_then_success_resets_the_count():
    async with _client(_app(mode="block", login_limit=3)) as client:
        for _ in range(4):
            await client.post("/login", json=BAD)
            await client.post("/login", json=BAD)
            assert (await client.post("/login", json=GOOD)).status_code == 200  # 2 typos, then in
        final = await client.post("/login", json=GOOD)
    assert final.status_code == 200


@pytest.mark.asyncio
async def test_guesses_at_once_or_to_other_spellings_or_next_to_made_up_accounts_do_not_slip_by():
    async with _client(_app(mode="block", login_limit=3)) as client:
        sent = await asyncio.gather(*(client.post("/login", json=BAD) for _ in range(12)))
        assert sorted(r.status_code for r in sent) == [401] * 3 + [429] * 9
        for path in ("/login?x=1", "/%6Cogin", "/login/", "/LOGIN"):
            assert (await client.post(path, json=BAD)).status_code == 429, path
        assert (await client.post("/login", json={**BAD, "username": "someone-new"})).status_code == 429


SIGN_UP = {"email": "mona@example.com", "password": "Long-pass 1", "phone": "1"}


@pytest.mark.parametrize("wsgi", (False, True))
@pytest.mark.parametrize("options, count, change, answered", (
    ({}, 8, lambda i: {"phone": f"0100123{1000 + i}"}, 8),  # the phone is being corrected
    ({}, 20, lambda i: {"phone": f"0100123{1000 + i}"}, 12),  # the address still has its limit
    ({}, 8, lambda i: {"password": f"guess {i}"}, 3),
    ({}, 8, lambda i: {"code": f"x{i}"}, 3),  # a second step
    ({}, 8, lambda i: {"step": 1000 + i}, 3),  # a second step under another name
    ({}, 8, lambda i: {"postalCode": f"{11000 + i}"}, 8),  # the postal code is being corrected
    ({}, 8, lambda i: {"phone_code": 1000 + i}, 3),  # a code sent to the phone
    ({}, 20, lambda i: {"email": f"u{i}@example.com"}, 12),  # one password on many accounts
    ({"paths": {"/form": ["brute-force"]}}, 20, lambda i: {"password": f"weak {i}"}, 20),
))
@pytest.mark.asyncio
async def test_a_form_sent_again_with_the_same_password_is_no_new_guess(wsgi, options, count, change, answered):
    options = {"mode": "block", "login_limit": 3, **options}
    if wsgi:
        def form(environ, start_response):
            start_response("400 Bad Request", [])
            return [b"{}"]

        client = Client(WiqaWSGIMiddleware(form, **options))
        statuses = [client.post("/form", json={**SIGN_UP, **change(i)}, environ_base={"REMOTE_ADDR": PEER[0]}).status_code
                    for i in range(count)]
    else:
        app = _app(**options)
        app.post("/form")(lambda: JSONResponse({}, 400))
        async with _client(app) as client:
            statuses = [(await client.post("/form", json={**SIGN_UP, **change(i)})).status_code for i in range(count)]
    assert statuses.count(400) == answered


@pytest.mark.asyncio
async def test_expired_tokens_never_count_as_failed_logins():
    async with _client(_app(mode="block", login_limit=2)) as client:
        for _ in range(20):
            assert (await client.get("/me", headers={"authorization": "Bearer old"})).status_code == 401
        assert (await client.post("/login", json=GOOD)).status_code == 200


@pytest.mark.asyncio
async def test_monitor_mode_never_locks(caplog):
    findings: list = []
    async with _client(_app(findings, mode="monitor", login_limit=2)) as client:
        for _ in range(5):
            await client.post("/login", json=BAD)
        assert (await client.post("/login", json=GOOD)).status_code == 200
    assert any(f.kind == "brute-force" and f.detail == "would-lock-login" for f in findings)


@pytest.mark.asyncio
async def test_login_limit_is_off_by_default():
    async with _client(_app(mode="block")) as client:
        for _ in range(30):
            await client.post("/login", json=BAD)
        assert (await client.post("/login", json=GOOD)).status_code == 200


# ---------- error leaks ----------

def test_leak_detail():
    assert leak_detail(b'Traceback (most recent call last):\n  File "/app/main.py", line 3') == "traceback"
    assert leak_detail(b"psycopg2.errors.UndefinedTable: relation users") == "database-error"
    assert leak_detail(b'{"detail": "Internal Server Error"}') is None
    assert leak_detail("حصل خطأ، حاول تاني".encode()) is None


@pytest.mark.asyncio
async def test_traceback_pages_are_replaced_in_block_mode():
    findings: list = []
    async with _client(_app(findings, mode="block")) as client:
        leaky = await client.get("/crash")
        clean = await client.get("/clean-error")
    assert leaky.status_code == 500
    assert "Traceback" not in leaky.text and leaky.json()["error"] == "server_error"
    assert len(leaky.json()["reference"]) == 8
    assert clean.status_code == 503 and clean.json() == {"detail": "try again later"}
    assert [f.kind for f in findings] == ["error-leak"]


@pytest.mark.asyncio
async def test_monitor_mode_only_logs_the_leak():
    findings: list = []
    async with _client(_app(findings, mode="monitor")) as client:
        leaky = await client.get("/crash")
    assert "Traceback" in leaky.text
    assert [f.kind for f in findings] == ["error-leak"]


@pytest.mark.asyncio
async def test_hide_errors_can_be_turned_off():
    async with _client(_app(mode="block", hide_errors=False)) as client:
        assert "Traceback" in (await client.get("/crash")).text


# ---------- settings ----------

def test_header_warnings():
    warned = header_warnings([("set-cookie", "session_id=abc; Path=/")], https=True)
    assert {d for _, d in warned} == {"cookie-without-httponly:session_id", "cookie-without-secure:session_id"}
    assert header_warnings([("set-cookie", "session_id=abc; HttpOnly; Secure; SameSite=Lax")], https=True) == []
    assert header_warnings([("set-cookie", "theme=dark")], https=True) == []
    assert header_warnings([("set-cookie", "session_id=; Max-Age=0")], https=True) == []
    assert header_warnings([("access-control-allow-origin", "https://app.example.com"),
                            ("access-control-allow-credentials", "true")], https=True) == []


@pytest.mark.asyncio
async def test_settings_are_warned_once_per_process():
    findings: list = []
    async with _client(_app(findings, mode="block")) as client:
        for _ in range(3):
            assert (await client.get("/cookie", headers={"x-forwarded-proto": "https"})).status_code == 200
        assert (await client.get("/cors")).status_code == 200
    details = sorted(f.detail for f in findings if f.kind == "misconfig")
    assert details == ["cookie-without-httponly:session_id", "cookie-without-secure:session_id",
                       "cors-credentials-*"]


# ---------- the same on WSGI (Flask) ----------

def test_flask_login_lock_and_error_leak():
    flask = pytest.importorskip("flask")
    app = flask.Flask(__name__)

    @app.post("/login")
    def login():
        ok = flask.request.form.get("password") == "right"
        return ({"ok": True}, 200) if ok else ({"error": "wrong"}, 401)

    @app.get("/crash")
    def crash():
        return 'Traceback (most recent call last):\n  File "/srv/app.py", line 9', 500

    app.wsgi_app = WiqaWSGIMiddleware(app.wsgi_app, mode="block", login_limit=2)
    client = Client(app)
    peer = {"REMOTE_ADDR": "203.0.113.9"}
    for _ in range(2):
        assert client.post("/login", data={"user": "a", "password": "x"}, environ_base=peer).status_code == 401
    assert client.post("/login", data={"user": "a", "password": "right"}, environ_base=peer).status_code == 429
    leaky = client.get("/crash", environ_base=peer)
    assert leaky.status_code == 500 and b"Traceback" not in leaky.data


@pytest.mark.parametrize("guard_queries", [True, False])
def test_an_app_that_says_its_status_late_locks_only_wrong_passwords(guard_queries):
    def app(environ, start_response):  # a generator: nothing of it runs before the first piece is asked for
        right = b"right" in environ["wsgi.input"].read()
        start_response("200 OK" if right else "401 Unauthorized", [("Content-Type", "text/plain")])
        yield b"done"

    client = Client(WiqaWSGIMiddleware(app, mode="block", login_limit=3, guard_queries=guard_queries))

    def sign_in(password):
        return client.post("/login", data={"email": "a@b.example", "password": password},
                           environ_base={"REMOTE_ADDR": "203.0.113.9"}).status_code

    assert [sign_in("right") for _ in range(6)] == [200] * 6
    assert [sign_in("wrong") for _ in range(4)] == [401, 401, 401, 429]
