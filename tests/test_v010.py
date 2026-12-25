"""0.10.0: the bypasses closed in the red-team review of wiqa-node, and three new checks.

Closed tricks: padding a request, over-long values, deep nesting, a spoofed Host header, redirects to an
internal address, multipart fields behind a mixed-case boundary, cookies and custom headers, base64 and
JSON inside a value, text bodies, Windows path spellings, slow regexes on crafted files, nested logins,
eval of user text. New checks: open redirect, mass assignment, second-order injection.
Payloads are inert: blocked calls never run and nothing leaves the machine.
"""
from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
import time
from urllib.parse import urljoin, urlsplit

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, Response
from httpx import ASGITransport, AsyncClient
from mongomock_motor import AsyncMongoMockClient
from sqlalchemy import create_engine, text
from sqlalchemy.pool import StaticPool
from werkzeug.test import Client

from wiqa import Finding, WiqaBlocked, WiqaMiddleware, WiqaWSGIMiddleware, explain, set_user, ssrf_guard
from wiqa.context import RequestInputs, activate, collect, deactivate
from wiqa.redirect import as_browser
from wiqa.response_guard import is_login_attempt, leak_detail, login_accounts
from wiqa.upload_guard import Upload, check_upload

PEER = ("203.0.113.7", 5000)
ATTACK = "x' OR 1=1--"


def _client(app, peer=PEER) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, client=peer), base_url="http://shop.test")


def _db():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE users (name TEXT, role TEXT, is_admin INTEGER, balance INTEGER)"))
        conn.execute(text("INSERT INTO users (name, role, is_admin, balance) VALUES ('ali', 'user', 0, 0), "
                          "('mona', 'user', 0, 0)"))
    return engine


def _search_app(**options) -> WiqaMiddleware:
    engine = _db()
    app = FastAPI()

    def search(name: str) -> list[str]:
        with engine.connect() as conn:  # vulnerable on purpose: user text pasted into SQL
            return [r[0] for r in conn.execute(text(f"SELECT name FROM users WHERE name = '{name}'"))]

    @app.post("/search")
    async def post_search(request: Request):
        return search((await request.json())["name"])

    @app.get("/tenant")
    async def tenant(request: Request):
        return search(request.headers.get("x-tenant", ""))

    @app.get("/cookie")
    async def cookie(request: Request):
        return search(request.cookies.get("tenant", ""))

    @app.get("/page")
    async def page(cursor: str):
        return search(base64.b64decode(cursor).decode())

    @app.post("/filters")
    async def filters(request: Request):
        return search(json.loads((await request.json())["f300"])["name"])

    @app.get("/filter")
    async def filter_(f: str):
        return search(json.loads(f)["name"])

    @app.get("/trim")
    async def trim(name: str):
        return search(name.strip())

    @app.post("/raw")
    async def raw(request: Request):
        return search(json.loads(await request.body())["name"])  # a text/plain body the app parses

    @app.post("/form")
    async def form(request: Request):
        return search((await request.form())["name"])

    return WiqaMiddleware(app, mode="block", **options)


# ---------- padding, long values, deep nesting ----------

@pytest.mark.asyncio
async def test_padding_the_request_does_not_hide_an_injection():
    pad = [f"p{i}" for i in range(5_000)]
    async with _client(_search_app()) as client:
        assert (await client.post("/search", json={"pad": pad, "name": ATTACK})).status_code == 403
        assert (await client.post("/search", json={"pad": pad, "name": "ali"})).json() == ["ali"]


@pytest.mark.asyncio
async def test_a_value_longer_than_any_old_cap_is_checked_whole():
    async with _client(_search_app()) as client:
        assert (await client.post("/search", json={"name": "a" * 20_000 + ATTACK})).status_code == 403
        statement_pad = "a" * 250_000  # past the old 200,000-character statement cap
        assert (await client.post("/search", json={"name": statement_pad + ATTACK})).status_code == 403


@pytest.mark.asyncio
async def test_a_request_too_deep_to_inspect_is_refused_an_ordinary_nested_one_passes():
    deep: object = ATTACK
    for _ in range(300):
        deep = [deep]
    async with _client(_search_app()) as client:
        refused = await client.post("/search", json={"deep": deep, "name": "ali"})
        assert refused.status_code == 403 and refused.json()["kind"] == "oversized-input"
        nested = {"a": {"b": {"c": [1, 2, {"d": "x"}]}}, "name": "ali"}
        assert (await client.post("/search", json=nested)).status_code == 200


@pytest.mark.asyncio
async def test_a_json_body_over_max_body_is_refused_not_passed_unread():
    async with _client(_search_app(max_body=1_000)) as client:
        response = await client.post("/search", json={"name": "a" * 2_000})
        assert response.status_code == 403 and response.json()["kind"] == "oversized-input"
        assert (await client.post("/search", json={"name": "ali"})).json() == ["ali"]


# ---------- what the user controls besides query and body ----------

@pytest.mark.asyncio
async def test_cookies_custom_headers_base64_json_in_a_value_and_trimmed_values_are_tracked():
    async with _client(_search_app()) as client:
        assert (await client.get("/tenant", headers={"x-tenant": ATTACK})).status_code == 403
        assert (await client.get("/cookie", headers={"cookie": f"tenant={ATTACK}"})).status_code == 403
        dummies = "; ".join(f"c{i}=v{i}" for i in range(200))
        assert (await client.get("/cookie", headers={"cookie": f"{dummies}; tenant={ATTACK}"})).status_code == 403
        cursor = base64.b64encode(ATTACK.encode()).decode()
        assert (await client.get("/page", params={"cursor": cursor})).status_code == 403
        assert (await client.get("/filter", params={"f": json.dumps({"name": ATTACK})})).status_code == 403
        assert (await client.get("/trim", params={"name": f"  {ATTACK}  "})).status_code == 403
        assert (await client.get("/tenant", headers={"x-tenant": "ali"})).json() == ["ali"]
        ali = base64.b64encode(b"ali").decode()
        assert (await client.get("/page", params={"cursor": ali})).json() == ["ali"]


@pytest.mark.asyncio
async def test_padding_cannot_push_the_real_value_past_a_limit():
    async with _client(_search_app()) as client:
        dummies = "; ".join(f"c{i}=v{i}" for i in range(200))
        assert (await client.get("/cookie", headers={"cookie": f"{dummies}; tenant={ATTACK}"})).status_code == 403
        long_cursor = base64.b64encode(f"{ATTACK}{' ' * 6_000}".encode()).decode()
        assert (await client.get("/page", params={"cursor": long_cursor})).status_code == 403
        fields = {f"f{i}": "{}" for i in range(300)} | {"f300": json.dumps({"name": ATTACK})}
        assert (await client.post("/filters", json=fields)).status_code == 403


def test_a_padded_mongo_filter_cannot_hide_an_injected_operator():
    from wiqa import mongo_guard
    from wiqa.context import collect

    body = {"tags": [f"t{i}" for i in range(6_000)], "password": {"$ne": ""}}
    inputs = collect([], body, [], "/login", [])
    # the app writes its own $all around the user's long list, then copies the password field over
    spec = {"active": True, "tags": {"$all": body["tags"]}, "password": body["password"]}
    assert any(f.kind == "nosql-injection" for f in mongo_guard.check(spec, inputs, "mongo.users.find"))


@pytest.mark.asyncio
async def test_a_text_body_the_app_parses_itself_is_tracked():
    headers = {"content-type": "text/plain"}
    async with _client(_search_app()) as client:
        bad = await client.post("/raw", content=json.dumps({"name": ATTACK}), headers=headers)
        assert bad.status_code == 403
        fine = await client.post("/raw", content=json.dumps({"name": "ali"}), headers=headers)
        assert fine.json() == ["ali"]


@pytest.mark.asyncio
async def test_multipart_fields_with_a_browser_style_boundary_are_read():
    boundary = "----WebKitFormBoundaryAbCdEf123XyZ"  # mixed case, as browsers send it

    def body(name: str) -> bytes:
        return (f"--{boundary}\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n{'a' * 20_000}\r\n"
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\n{name}\r\n"
                f"--{boundary}--\r\n").encode()

    headers = {"content-type": f"multipart/form-data; boundary={boundary}"}
    async with _client(_search_app()) as client:
        assert (await client.post("/form", content=body(ATTACK), headers=headers)).status_code == 403
        assert (await client.post("/form", content=body("ali"), headers=headers)).json() == ["ali"]


def test_flask_text_body_and_padding_are_checked_too():
    flask = pytest.importorskip("flask")
    engine = _db()
    app = flask.Flask(__name__)

    @app.post("/search")
    def search():
        name = json.loads(flask.request.get_data())["name"]
        with engine.connect() as conn:
            return {"rows": [r[0] for r in conn.execute(text(f"SELECT name FROM users WHERE name = '{name}'"))]}

    client = Client(WiqaWSGIMiddleware(app, mode="block"))
    payload = json.dumps({"pad": ["p"] * 5_000, "name": ATTACK})
    assert client.post("/search", data=payload, content_type="text/plain").status_code == 403
    fine = client.post("/search", data=json.dumps({"name": "ali"}), content_type="text/plain")
    assert fine.json == {"rows": ["ali"]}


# ---------- request-level false positives ----------

@pytest.mark.asyncio
async def test_prose_about_a_regex_and_json_schema_keys_pass_operator_abuse_does_not():
    app = FastAPI()

    @app.post("/note")
    async def note():
        return {"ok": True}

    async with _client(WiqaMiddleware(app, mode="block")) as client:
        assert (await client.post("/note", json={"body": "my regex is (a+)+ which is slow"})).status_code == 200
        schema = {"schema": {"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": "#/a"}}
        assert (await client.post("/note", json=schema)).status_code == 200
        assert (await client.post("/note", json={"q": "(a+)+$"})).status_code == 403
        assert (await client.post("/note", json={"password": {"$ne": None}})).status_code == 403
        assert (await client.post("/note", json={"user": {"password[$ne]": "x"}})).status_code == 403


# ---------- SSRF ----------

def test_a_spoofed_host_header_does_not_switch_ssrf_protection_off():
    inputs = RequestInputs(strings=["http://169.254.169.254/latest/"], own_host="169.254.169.254")
    assert "169.254.169.254" in ssrf_guard.request_hosts(inputs)


def test_a_redirect_from_a_public_page_to_the_metadata_address_is_stopped():
    ssrf_guard.install()
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if request.url.host == "93.184.216.34":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
        return httpx.Response(200, text="secret")

    token = activate(RequestInputs(strings=["http://93.184.216.34/page"], mode="block"))
    try:
        with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True) as client:
            with pytest.raises(WiqaBlocked):
                client.get("http://93.184.216.34/page")
    finally:
        deactivate(token)
    assert calls == ["http://93.184.216.34/page"]

    def moved(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/page":
            return httpx.Response(301, headers={"location": "/moved"})
        return httpx.Response(200, text="fine")

    token = activate(RequestInputs(strings=["http://93.184.216.34/page"], mode="block"))
    try:
        with httpx.Client(transport=httpx.MockTransport(moved), follow_redirects=True) as client:
            assert client.get("http://93.184.216.34/page").text == "fine"
    finally:
        deactivate(token)


def test_redirect_hooks_are_on_for_requests_and_urllib():
    import urllib.request

    from requests.sessions import SessionRedirectMixin

    ssrf_guard.install()
    assert getattr(SessionRedirectMixin.get_redirect_target, "_wiqa", False)
    assert getattr(urllib.request.HTTPRedirectHandler.redirect_request, "_wiqa", False)


# ---------- files, responses, code ----------

@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform != "win32", reason="Windows path spellings")
async def test_windows_paths_with_forward_slashes_or_a_long_prefix_are_caught(tmp_path):
    from pathlib import Path

    files = tmp_path / "files"
    files.mkdir()
    (files / "a.txt").write_text("A")
    secret = tmp_path / "secret.txt"
    secret.write_text("SECRET")
    app = FastAPI()

    @app.get("/file")
    async def read(name: str):
        with open(Path(files, name).resolve(), encoding="utf-8") as handle:  # vulnerable on purpose
            return handle.read()

    forward = str(secret).replace("\\", "/")
    async with _client(WiqaMiddleware(app, mode="block")) as client:
        for name in (forward, forward[2:], "//?/" + forward):
            assert (await client.get("/file", params={"name": name})).status_code == 403, name
        assert (await client.get("/file", params={"name": "a.txt"})).json() == "A"


def test_upload_markup_checks_are_fast_and_see_svg_animation_and_xhtml_script():
    def upload(name: str, content: str) -> Upload:
        return Upload("f", name, "", content.encode())

    started = time.perf_counter()
    assert check_upload(upload("a.svg", "<svg>" + "<a" * 32_000)) is None
    assert check_upload(upload("a.html", "<html>" + "<a\t" * 32_000)) is None
    assert time.perf_counter() - started < 0.5
    for name, content in [
        ("a.svg", '<svg><set attributeName="onmouseover" to="alert(1)"/></svg>'),
        ("a.svg", '<svg><a><animate attributeName="href" values="javascript:alert(1)"/></a></svg>'),
        ("a.xml", '<x:script xmlns:x="http://www.w3.org/1999/xhtml">alert(1)</x:script>'),
        ("a.png", "GIF89a/*<script>alert(1)</script>*/"),
        ("a.svg", '<svg title="<" onload="alert(1)"></svg>'),
    ]:
        assert check_upload(upload(name, content)) is not None, content
    assert check_upload(upload("a.svg", "<svg><title>javascript: is a scheme</title></svg>")) is None


def test_error_leak_check_stays_fast_on_an_echoing_page():
    started = time.perf_counter()
    leak_detail(('File "' + "a" * 20).encode() * 20_000)
    leak_detail(("<title>" + "x " * 100_000).encode())
    assert time.perf_counter() - started < 0.5
    assert leak_detail(b'Traceback (most recent call last):\n  File "/app/main.py", line 3') == "traceback"


def test_nested_and_graphql_login_forms_count_as_login_attempts():
    assert is_login_attempt({"user": {"email": "a@b.co", "password": "x"}}, [])
    assert is_login_attempt({"query": "mutation", "variables": {"input": {"email": "a@b.co", "password": "x"}}}, [])
    assert is_login_attempt({"passphrase": "x"}, [])
    assert login_accounts({"user": {"email": "A@b.co", "password": "x"}}, []) == ["a@b.co"]
    assert not is_login_attempt({"title": "hello"}, [])


def test_eval_of_user_text_is_caught_ordinary_words_are_not():
    from wiqa.unsafe_guard import install

    install()
    token = activate(RequestInputs(strings=["__import__('os').getcwd()"], mode="block"))
    try:
        with pytest.raises(WiqaBlocked):
            eval("(__import__('os').getcwd())")  # noqa: S307 - the attack under test; blocked before it runs
    finally:
        deactivate(token)
    token = activate(RequestInputs(strings=["settings", "dashboard"], mode="block"))
    try:
        assert eval("'settings' + ' ' + 'dashboard'") == "settings dashboard"  # noqa: S307
        local = 41
        assert eval("local + 1") == 42  # noqa: S307 - the caller's names still work
    finally:
        deactivate(token)


def test_new_kinds_are_explained_in_both_languages():
    for kind in ("open-redirect", "mass-assignment", "second-order-injection", "oversized-input"):
        words = explain(Finding(kind, "sql", "x"))
        assert words["ar"] and words["en"] and words["fix_ar"]


# ---------- open redirect ----------

OPEN_REDIRECTS = [
    "https://evil.example", "//evil.example", "/\\evil.example", "\\\\evil.example", "https:/\\evil.example",
    "https:evil.example", "https:///evil.example", "https://shop.test@evil.example", "//evil.example/%2f..",
    " //evil.example", "/\t/evil.example", "HTTPS://EVIL.EXAMPLE",
]


def _redirect_app(**options) -> WiqaMiddleware:
    app = FastAPI()

    @app.get("/login")
    async def login(next: str = "/"):
        return RedirectResponse(next, status_code=302)  # vulnerable on purpose

    @app.get("/raw-login")
    async def raw_login(next: str = "/"):
        return Response(status_code=302, headers={"location": next})  # Location sent exactly as given

    @app.get("/pay")
    async def pay():
        return RedirectResponse("https://pay.partner.example/checkout", status_code=302)

    @app.get("/partner")
    async def partner(to: str):
        return RedirectResponse(f"https://{to}/start", status_code=302)

    return WiqaMiddleware(app, mode="block", **options)


@pytest.mark.asyncio
@pytest.mark.parametrize("target", OPEN_REDIRECTS)
async def test_open_redirect_spellings_are_stopped(target):
    async with _client(_redirect_app()) as client:
        raw = await client.get("/raw-login", params={"next": target})
        encoded = await client.get("/login", params={"next": target})
    assert raw.status_code == 403 and raw.json()["kind"] == "open-redirect", target
    # Starlette's RedirectResponse %-encodes \, spaces and tabs, which keeps the browser on this site:
    # then the redirect is either blocked or harmless
    if encoded.status_code != 403:
        read = as_browser(encoded.headers["location"])
        # browsers take whatever follows "https:" and its slashes as the host
        special = re.match(r"(?i)^https?:/*([^/?#]*)", read)
        host = special.group(1) if special else urlsplit(urljoin("http://shop.test/", read)).hostname
        assert host.lower() != "evil.example", read


@pytest.mark.asyncio
async def test_back_to_the_page_the_visitor_came_from_passes_and_hides_nothing():
    app = FastAPI()

    @app.get("/back")
    async def back(request: Request):
        return RedirectResponse(request.headers["referer"], status_code=302)

    @app.get("/login")
    async def login(next: str):
        return RedirectResponse(next, status_code=302)

    headers = {"referer": "https://accounts.example/OAuth?for=Shop"}
    async with _client(WiqaMiddleware(app, mode="block")) as client:
        assert (await client.get("/back", headers=headers)).status_code == 302
        assert (await client.get("/login", params={"next": headers["referer"]}, headers=headers)).status_code == 403


def test_a_value_the_address_names_is_the_users_though_a_header_repeats_it():
    url = "http://billing.internal/x"
    headers = [(b"referer", url.encode()), (b"x-tenant", b"Acme")]
    assert collect([("url", url)], None, [], "/", headers).header_values == {"Acme", "acme"}
    late = collect([], None, [], "/", headers)
    assert url in late.header_values
    late.add_form([("url", url)])
    assert url not in late.header_values


@pytest.mark.asyncio
async def test_script_scheme_redirects_are_stopped_and_legitimate_ones_pass():
    async with _client(_redirect_app(redirect_hosts=[".partner.example"])) as client:
        assert (await client.get("/login", params={"next": "javascript:alert(1)"})).status_code == 403
        assert (await client.get("/login", params={"next": "/orders/5"})).status_code == 302
        assert (await client.get("/login", params={"next": "https://shop.test/orders"})).status_code == 302
        assert (await client.get("/pay")).status_code == 302  # the app's own choice
        assert (await client.get("/partner", params={"to": "pay.partner.example"})).status_code == 302


@pytest.mark.asyncio
async def test_open_redirect_in_monitor_mode_is_only_logged(caplog):
    app = FastAPI()

    @app.get("/login")
    async def login(next: str):
        return RedirectResponse(next, status_code=302)

    async with _client(WiqaMiddleware(app, mode="monitor")) as client:
        response = await client.get("/login", params={"next": "https://evil.example"})
    assert response.status_code == 302
    assert "open-redirect" in caplog.text


def test_flask_open_redirect_is_stopped():
    flask = pytest.importorskip("flask")
    app = flask.Flask(__name__)

    @app.get("/login")
    def login():
        return flask.redirect(flask.request.args["next"])

    client = Client(WiqaWSGIMiddleware(app, mode="block"))
    assert client.get("/login?next=//evil.example").status_code == 403
    assert client.get("/login?next=/home").status_code == 302


# ---------- mass assignment ----------

def _signup_app(mass_assignment: str = "block"):
    engine = _db()
    app = FastAPI()

    @app.post("/signup")
    async def signup(request: Request):
        data = await request.json()
        columns = ", ".join(data)
        marks = ", ".join(f":{k}" for k in data)
        with engine.begin() as conn:  # vulnerable on purpose: every field the client sent is saved
            conn.execute(text(f"INSERT INTO users ({columns}) VALUES ({marks})"), data)
        return {"ok": True}

    @app.post("/safe-signup")
    async def safe_signup(request: Request):
        data = await request.json()
        with engine.begin() as conn:  # the app sets the role itself
            conn.execute(text("INSERT INTO users (name, role) VALUES (:name, :role)"),
                         {"name": data["name"], "role": "user"})
        return {"ok": True}

    @app.post("/admin/promote")
    async def promote(request: Request):
        set_user("root", admin=True)
        data = await request.json()
        with engine.begin() as conn:
            conn.execute(text("UPDATE users SET role = :role WHERE name = :name"), data)
        return {"ok": True}

    return WiqaMiddleware(app, mode="block", mass_assignment=mass_assignment), engine


@pytest.mark.asyncio
async def test_mass_assignment_through_sql_is_stopped_legitimate_writes_pass():
    app, engine = _signup_app()
    async with _client(app) as client:
        for extra in ({"role": "admin"}, {"is_admin": True}, {"balance": 99999}):
            response = await client.post("/signup", json={"name": "eve", **extra})
            assert response.status_code == 403 and response.json()["kind"] == "mass-assignment", extra
        assert (await client.post("/signup", json={"name": "sara"})).status_code == 200
        assert (await client.post("/safe-signup", json={"name": "omar", "role": "admin"})).status_code == 200
        assert (await client.post("/admin/promote", json={"name": "ali", "role": "admin"})).status_code == 200
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM users WHERE name = 'eve'")).scalar() == 0
        assert conn.execute(text("SELECT role FROM users WHERE name = 'omar'")).scalar() == "user"


@pytest.mark.asyncio
async def test_mass_assignment_is_logged_by_default(caplog):
    app, _ = _signup_app(mass_assignment="log")
    async with _client(app) as client:
        assert (await client.post("/signup", json={"name": "eve", "role": "admin"})).status_code == 200
    assert "mass-assignment" in caplog.text


@pytest.mark.asyncio
async def test_mass_assignment_through_mongodb_is_stopped():
    db = AsyncMongoMockClient()["shop"]
    app = FastAPI()

    @app.post("/profile")
    async def profile(request: Request):
        await db.users.update_one({"name": "ali"}, {"$set": await request.json()})  # vulnerable on purpose
        return {"ok": True}

    @app.post("/register")
    async def register(request: Request):
        await db.users.insert_one(await request.json())  # vulnerable on purpose
        return {"ok": True}

    async with _client(WiqaMiddleware(app, mode="block", mass_assignment="block")) as client:
        assert (await client.post("/profile", json={"bio": "hi", "isAdmin": True})).status_code == 403
        assert (await client.post("/register", json={"name": "eve", "plan": "enterprise"})).status_code == 403
        assert (await client.post("/profile", json={"bio": "مرحبا"})).status_code == 200
        assert (await client.post("/register", json={"name": "sara"})).status_code == 200


# ---------- second-order injection ----------

@pytest.mark.asyncio
async def test_second_order_injection_through_sql_is_stopped():
    engine = _db()
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO users (name, role) VALUES (:n, 'user')"), {"n": "x' OR '1'='1"})
    app = FastAPI()

    @app.get("/report/{row}")
    async def report(row: int):
        with engine.connect() as conn:
            name = conn.execute(text("SELECT name FROM users WHERE rowid = :r"), {"r": row}).scalar()
            # the stored name is pasted into a second statement by hand
            return [r[0] for r in conn.execute(text(f"SELECT role FROM users WHERE name = '{name}'"))]

    async with _client(WiqaMiddleware(app, mode="block")) as client:
        response = await client.get("/report/3")
        assert response.status_code == 403 and response.json()["kind"] == "second-order-injection"
        assert (await client.get("/report/1")).json() == ["user"]


@pytest.mark.asyncio
async def test_second_order_injection_through_a_stored_title_in_a_shell_command():
    db = AsyncMongoMockClient()["shop"]
    await db.files.insert_one({"id": "1", "title": "report & echo pwned"})  # & separates commands in sh and in cmd.exe
    await db.files.insert_one({"id": "2", "title": "تقرير الشهر"})
    app = FastAPI()

    @app.get("/files/{file_id}/echo")
    async def echo(file_id: str):
        doc = await db.files.find_one({"id": file_id})
        out = subprocess.run(f"echo {doc['title']}", shell=True, capture_output=True, text=True)  # noqa: S602
        return {"out": out.stdout.strip()}

    async with _client(WiqaMiddleware(app, mode="block")) as client:
        assert (await client.get("/files/1/echo")).status_code == 403
        assert (await client.get("/files/2/echo")).status_code == 200


def test_a_stored_text_padded_past_any_length_is_still_caught():
    from wiqa import sql_guard, stored

    inputs = RequestInputs(strings=["5"])
    payload = "a" * 10_000 + "' OR 1=1--"
    stored.absorb(inputs, [(payload,)])
    found = sql_guard.check(f"SELECT * FROM t WHERE name = '{payload}'", inputs, "sqlite")
    assert found and found[0].kind == "second-order-injection"


def test_stored_text_used_safely_never_fires():
    from wiqa import sql_guard, stored

    inputs = RequestInputs(strings=["5"])
    stored.absorb(inputs, [("O'Brien",), ("x' OR 1=1--",)])
    assert sql_guard.check("SELECT * FROM t WHERE name = ?", inputs, "sqlite") == []
    assert sql_guard.check("SELECT * FROM t WHERE name = 'O''Brien'", inputs, "sqlite") == []
    found = sql_guard.check("SELECT * FROM t WHERE name = 'x' OR 1=1--'", inputs, "sqlite")
    assert found and found[0].kind == "second-order-injection"
