"""Found by a trial shop and blog: ordinary requests that were refused, and spellings that passed."""
import http.server
import re
import sqlite3
import threading

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

import wiqa
from wiqa import WiqaMiddleware, idor


def _client(app):
    app.add_middleware(WiqaMiddleware, mode="block")
    return TestClient(app, raise_server_exceptions=False)


def test_checked_lists_typed_json_and_odata_pass_and_what_hides_in_them_does_not():
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript("CREATE TABLE p (id INTEGER, name TEXT, price REAL); INSERT INTO p VALUES (1,'a',1),(2,'b',2),(3,'c',3)")
    app = FastAPI()

    @app.get("/ids")
    async def ids(ids: str):
        return db.execute(f"SELECT id FROM p WHERE id IN ({ids})").fetchall()

    @app.get("/sort")
    async def sort(sort: str):
        return db.execute(f"SELECT id FROM p ORDER BY {sort}").fetchall()

    @app.api_route("/any", methods=["GET", "POST"])
    async def anything():
        return "ok"

    client = _client(app)
    assert client.get("/ids", params={"ids": "1,3"}).json() == [[1], [3]]
    assert client.get("/sort", params={"sort": "price,name desc"}).status_code == 200
    assert client.get("/any", params={"$top": "10", "$filter": "name eq 'a'", "$select": "name"}).status_code == 200
    assert client.post("/any", json={"_id": {"$oid": "65f000000000000000000001"}, "at": {"$date": "2026-01-01"}}).status_code == 200
    assert client.get("/ids", params={"ids": "1,id"}).status_code == 403
    assert client.get("/ids", params={"ids": "1) OR (1=1"}).status_code == 403
    assert client.get("/sort", params={"sort": "id,(select 1)"}).status_code == 403
    assert client.post("/any", json={"password": {"$ne": ""}}).status_code == 403
    assert client.post("/any", json={"show": {"$filter": {"input": "$tokens", "cond": True}}}).status_code == 403
    assert client.post("/any", json={"url": "javascript:\talert(1)"}).status_code == 403
    for link in ("jav&#x09;ascript:x", "java&Tab;script:x", "java&NewLine;script:x", "java\tscript:x", "\x01javascript:x"):
        assert client.post("/any", json={"text": f'<a href="{link}">x</a>'}).status_code == 403, link
    assert client.post("/any", json={"text": "JavaScript:\n- arrays\n- maps"}).status_code == 200


@pytest.fixture
def inner():
    calls = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            self.send_response(200)
            self.send_header("content-length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], calls
    server.shutdown()
    server.server_close()


def test_a_mentioned_host_does_not_stop_the_apps_own_call_and_an_async_refusal_is_a_403(inner):
    port, calls = inner
    app = FastAPI()

    @app.post("/notify")
    async def notify():
        async with httpx.AsyncClient(trust_env=False) as client:
            await client.get(f"http://127.0.0.1:{port}/")
        return "sent"

    @app.post("/preview")
    async def preview(request: Request):
        async with httpx.AsyncClient(trust_env=False) as client:
            await client.get(re.search(r"http\S+", (await request.json())["msg"])[0])
        return "seen"

    client = _client(app)
    assert client.post("/notify", json={"msg": "it fails at http://127.0.0.1:1/x on my machine"}).status_code == 200
    assert client.post("/notify", json={"msg": "it fails at http://127.0.0.1/x on my machine"}).status_code == 200
    assert len(calls) == 2
    assert client.post("/preview", json={"msg": f"look at http://127.0.0.1:{port}/ please"}).status_code == 403
    assert client.post("/preview", json={"msg": f"http://127.0.0.1:{port}/"}).status_code == 403
    assert len(calls) == 2


def test_a_url_cut_by_a_tab_or_completed_by_the_app_counts_for_every_port():
    from wiqa import context, ssrf_guard

    def judged(value, port, host="10.0.0.5"):
        inputs = context.RequestInputs(strings=[value])
        return bool(ssrf_guard.check(host, [(None, None, None, None, (host, port))], inputs))
    for value in ("http://10.0.0.5:63\t79/", "http://10.0.0.5:63\n79/", "see redis://10.0.0.5/0", "10.0.0.5/admin x",
                  "ht\ttp://10.0.0.5/", "https\n://10.0.0.5/", "//10.0.0.5/a b", "http://10.0.0.5:1/ x"):
        assert judged(value, 6379), value
    assert not judged("it fails at http://10.0.0.5:3000/x here", 6379)
    assert judged("it fails at http://10.0.0.5:3000/x here", 3000)


def test_ownership_when_the_id_stands_outside_and_in_a_list():
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript("CREATE TABLE orders (id INTEGER PRIMARY KEY, owner_id INTEGER, note TEXT);"
                     "INSERT INTO orders VALUES (1,1,'a'),(2,2,'b'),(3,2,'c')")
    shapes = ["WITH x AS (SELECT * FROM orders) SELECT note FROM x WHERE id = ?",
              "SELECT note FROM (SELECT * FROM orders) t WHERE t.id = ?",
              "WITH x AS (SELECT id AS order_id, note FROM orders) SELECT note FROM x WHERE order_id = ?",
              "SELECT note FROM orders WHERE rowid = ?"]
    app = FastAPI()

    @app.get("/orders/{shape}/{order_id}")
    async def order(shape: int, order_id: int):
        wiqa.set_user(2)
        return db.execute(shapes[shape], (order_id,)).fetchall()

    @app.get("/list")
    async def several(ids: str):
        wiqa.set_user(2)
        wanted = [int(i) for i in ids.split(",")]
        return db.execute(f"SELECT note FROM orders WHERE id IN ({','.join('?' * len(wanted))})", wanted).fetchall()

    wiqa.owned_by("orders", "owner_id", sql=True)
    try:
        client = _client(app)
        for i, sql in enumerate(shapes):
            assert client.get(f"/orders/{i}/1").status_code == 403, sql
            assert client.get(f"/orders/{i}/2").status_code == 200, sql
        assert client.get("/list", params={"ids": "2,3"}).status_code == 200
        assert client.get("/list", params={"ids": "2,1"}).status_code == 403
    finally:
        idor.clear_rules()
