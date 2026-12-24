"""0.11.0: answers made while they are sent, bans in a file, redirects in more HTTP clients, uvloop."""
from __future__ import annotations

import asyncio
import http.server
import sqlite3
import threading
import time

import pytest
from werkzeug.test import Client

from wiqa import WiqaWSGIMiddleware, context, install_guards, ssrf_guard
from wiqa.ban import BanList, BansFile

install_guards()
PEER = {"REMOTE_ADDR": "203.0.113.7"}
BREAKOUT = "x' OR '1'='1"


# ---------- WSGI answers made while they are sent ----------

def _streaming(pieces_before=0, swallow=False, **options):
    flask = pytest.importorskip("flask")
    app = flask.Flask(__name__)
    closed = []

    @app.get("/")
    def export():
        name = flask.request.args["name"]

        def rows():
            db = sqlite3.connect(":memory:")
            db.execute("create table users (name text)")
            db.execute("insert into users values ('ali'), ('mona')")
            try:
                for n in range(pieces_before):
                    yield f"head{n};"
                try:
                    for (found,) in db.execute(f"select name from users where name = '{name}'"):
                        yield found
                except Exception:
                    if not swallow:
                        raise
            finally:
                closed.append(True)
        return flask.Response(rows(), mimetype="text/csv")

    app.wsgi_app = WiqaWSGIMiddleware(app.wsgi_app, **{"mode": "block", **options})
    return Client(app), closed


@pytest.mark.parametrize("swallow", [False, True])
def test_a_query_made_while_the_answer_is_sent(swallow):
    client, closed = _streaming(swallow=swallow)
    assert client.get("/", query_string={"name": "ali"}, environ_base=PEER).text == "ali"
    refused = client.get("/", query_string={"name": BREAKOUT}, environ_base=PEER)
    assert refused.status_code == 403 and refused.get_json()["kind"] == "sql-injection"
    assert len(closed) == 2
    assert context.current() is None


def test_after_the_first_piece_the_query_still_does_not_run():
    client, _ = _streaming(pieces_before=2)
    response = client.get("/", query_string={"name": BREAKOUT}, environ_base=PEER)
    got = b""
    with pytest.raises(context.WiqaBlocked):
        for piece in response.response:
            got += piece
    assert b"ali" not in got and context.current() is None


def test_an_attack_in_a_streamed_answer_counts_for_a_ban():
    client, _ = _streaming(ban_after=2)
    codes = [client.get("/", query_string={"name": BREAKOUT}, environ_base=PEER, buffered=True)
             for _ in range(3)]
    assert [c.get_json()["error"] for c in codes][-1] == "banned_by_wiqa"


def test_an_app_that_is_a_generator():
    def app(_environ, start_response):
        start_response("201 Created", [("X-One", "1")])
        yield b"a"
        yield b"b"
    response = Client(WiqaWSGIMiddleware(app, mode="block")).get("/")
    assert (response.status_code, response.headers["X-One"], response.data) == (201, "1", b"ab")


# ---------- bans in a file ----------

def test_a_ban_holds_in_another_process_and_after_a_restart(tmp_path):
    path = tmp_path / "bans"
    first, second = (BanList(2, 15, file=BansFile(path)) for _ in range(2))
    assert second.remaining("203.0.113.7") == 0
    first.strike("203.0.113.7")
    assert first.strike("203.0.113.7") is True
    second._file._next = 0  # a second later
    assert 890 < second.remaining("203.0.113.7") <= 900
    assert 890 < BanList(2, 15, file=BansFile(path)).remaining("203.0.113.7") <= 900
    assert BanList(2, 15, file=BansFile(path)).remaining("203.0.113.8") == 0


def test_a_damaged_or_huge_bans_file(tmp_path, monkeypatch):
    path = tmp_path / "bans"
    until = int(time.time()) + 600
    path.write_text(f"nonsense\n\n{until} not-an-ip\n1 203.0.113.1\n{until} 127.0.0.1\n{until} 203.0.113.2\n{until} 203.0.113.3")
    bans = BanList(2, 15, file=BansFile(path))
    assert [bans.remaining(f"203.0.113.{n}") > 0 for n in (1, 2, 3)] == [False, True, False]  # 3: an unfinished line
    path.write_text("".join(f"1 203.0.113.{n % 200 + 1}\n" for n in range(100)) + f"{until} 203.0.113.250\n")
    monkeypatch.setattr(BansFile, "MAX_SIZE", 100)
    assert BanList(2, 15, file=BansFile(path)).remaining("203.0.113.250") > 0
    assert path.read_text() == f"{float(until)} 203.0.113.250\n"
    missing = BanList(1, 15, file=BansFile(tmp_path / "no" / "such"))
    assert missing.strike("203.0.113.9") is True and missing.remaining("203.0.113.9") > 0


# ---------- outbound requests ----------

@pytest.fixture
def moved(monkeypatch):
    """A page on 127.0.0.1, played as a public address, that redirects to 127.0.0.2, played as an internal one."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            inside = self.headers["Host"].startswith("127.0.0.2")
            self.send_response(200 if inside else 302)
            if not inside:
                self.send_header("Location", f"http://127.0.0.2:{self.server.server_port}/secret")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args):
            pass
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(ssrf_guard, "classify", lambda address: "loopback" if address == "127.0.0.2" else None)
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()


def _during_a_request(url, work):
    inputs = context.collect([("url", url)], None, [], "/", [])
    inputs.mode = "block"
    token = context.activate(inputs)
    try:
        return work()
    except context.WiqaBlocked as blocked:
        return blocked.finding.kind
    finally:
        context.deactivate(token)


def test_redirects_followed_by_urllib3(moved):
    import urllib3
    assert _during_a_request("x", lambda: urllib3.PoolManager().request("GET", moved).data) == b"ok"
    assert _during_a_request(moved, lambda: urllib3.PoolManager().request("GET", moved).data) == "ssrf"
    assert _during_a_request(moved, lambda: urllib3.PoolManager().request("GET", moved, redirect=False).status) == 302


def _aiohttp_get(url):
    aiohttp = pytest.importorskip("aiohttp")

    async def get():
        async with aiohttp.ClientSession() as session, session.get(url) as response:
            return await response.read()
    return get


def test_redirects_followed_by_aiohttp(moved):
    get = _aiohttp_get(moved)
    assert _during_a_request("x", lambda: asyncio.run(get())) == b"ok"
    assert _during_a_request(moved, lambda: asyncio.run(get())) == "ssrf"


class _OwnLoop(asyncio.SelectorEventLoop):
    """Resolves names by itself, where the asyncio hooks do not see it, as uvloop does."""

    getaddrinfo = ssrf_guard._original_loop_getaddrinfo

    async def create_connection(self, protocol_factory, host=None, port=None, **kwargs):
        return await ssrf_guard._original_create_connection(self, protocol_factory, host, port, **kwargs)


def _reach_inside(new_loop):
    async def connect():
        await asyncio.get_running_loop().create_connection(asyncio.Protocol, "localhost", 9)
    loop = new_loop()
    try:
        return _during_a_request("http://localhost:9/", lambda: loop.run_until_complete(connect()))
    except OSError:
        return "connected"
    finally:
        loop.close()


def test_an_event_loop_that_resolves_names_by_itself():
    assert _reach_inside(_OwnLoop) == "connected"
    ssrf_guard.watch_loop(_OwnLoop)
    assert _reach_inside(_OwnLoop) == "ssrf"


def test_uvloop():
    uvloop = pytest.importorskip("uvloop")
    assert _reach_inside(uvloop.new_event_loop) == "ssrf"
