"""paths={...}: one path is only watched, or spared one check, and every other path is still refused."""
from __future__ import annotations

import io
import logging
import sqlite3
from urllib.parse import parse_qs, quote

import pytest
from starlette.responses import PlainTextResponse

from wiqa import WiqaMiddleware, WiqaWSGIMiddleware, driver_guard

XSS = "<img src=x onerror=alert(1)>"
SQL = "x' OR '1'='1"
PATHS = {"/hooks/git": "monitor", "/posts/*": ["xss"]}


def search(name: str) -> str:
    db = sqlite3.connect(":memory:")
    db.execute("create table users (name text)")
    return str(len(db.execute(f"select name from users where name = '{name}'").fetchall()))


async def _asgi_app(scope, receive, send):
    from urllib.parse import parse_qs
    name = parse_qs(scope["query_string"].decode()).get("name", [""])[0]
    await PlainTextResponse(search(name))(scope, receive, send)


def _wsgi_app(environ, start_response):
    from urllib.parse import parse_qs
    body = search(parse_qs(environ["QUERY_STRING"]).get("name", [""])[0]).encode()
    start_response("200 OK", [("content-type", "text/plain")])
    return [body]


def asgi(**options):
    import asyncio
    app = WiqaMiddleware(_asgi_app, mode="block", paths=PATHS, **options)

    def ask(path, value):
        sent = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)
        scope = {"type": "http", "method": "GET", "path": path, "query_string": b"name=" + quote(value).encode(), "headers": [],
                 "client": ("203.0.113.9", 1), "scheme": "http", "server": ("app.test", 80)}
        asyncio.run(app(scope, receive, send))
        return sent[0]["status"]
    return ask


def wsgi(**options):
    app = WiqaWSGIMiddleware(_wsgi_app, mode="block", paths=PATHS, **options)

    def ask(path, value):
        status = []
        list(app({"REQUEST_METHOD": "GET", "PATH_INFO": path, "QUERY_STRING": "name=" + quote(value), "REMOTE_ADDR": "203.0.113.9",
                  "wsgi.input": io.BytesIO(), "wsgi.url_scheme": "http"}, lambda line, headers, exc=None: status.append(int(line[:3]))))
        return status[0]
    return ask


@pytest.fixture(params=[asgi, wsgi])
def client(request):
    driver_guard.install()
    return request.param


def test_the_excepted_path_passes_and_is_logged(client, caplog):
    ask = client()
    with caplog.at_level(logging.WARNING, "wiqa"):
        for value in (XSS, SQL):
            assert (ask("/hooks/git", value), ask("/hooks/git/", value), ask("/hooks/other", value)) == (200, 200, 403)
        assert " xss /hooks/git" in caplog.text and " sql-injection /hooks/git" in caplog.text
        assert (ask("/posts/7", XSS), ask("/posts/7", SQL)) == (200, 403)
        assert " xss /posts/7" in caplog.text


@pytest.mark.parametrize("path", ["/Hooks/git", "//hooks/git", "/hooks//git", "/hooks/git//", "/hooks", "/hooks/git/x", "/x/../hooks/git",
                                  "/hooks/./git", "/hooks/git;a", "/posts", "/posts/", "/posts/7/x", "/posts/..", "/posts/a\\b", "/posts/a;b", "/posts/#", "/posts/?",
                                  "/posts/%2e%2e"])
def test_another_spelling_is_not_excepted(client, path):
    assert client()(path, XSS) == 403


def test_attacks_on_an_excepted_path_ban_nobody(client):
    ask = client(ban_after=2)
    for _ in range(5):
        assert (ask("/hooks/git", SQL), ask("/posts/7", XSS)) == (200, 200)
    assert [ask("/a", "mona"), ask("/a", SQL), ask("/a", SQL), ask("/a", "mona")] == [200, 403, 403, 403]
    assert ask("/hooks/git", "mona") == 200  # a path that is only watched refuses nobody


PART = '--XX\r\nContent-Disposition: form-data; name="{}"{}\r\n\r\n{}\r\n'
PHP = PART.format("f", '; filename="a.php"', "<?php echo 1; ?>")


def _posting(kind, paths):
    """path, form parts -> status. The app searches for the field q as it finds it in the bytes."""
    def answer(body: bytes) -> str:
        q = body.decode().split('name="q"\r\n\r\n')
        return search(q[1].split("\r\n")[0] if len(q) > 1 else "mona")

    def wsgi_app(environ, start_response):
        found = answer(environ["wsgi.input"].read(int(environ["CONTENT_LENGTH"]))).encode()
        start_response("200 OK", [])
        return [found]

    async def asgi_app(scope, receive, send):
        body, more = b"", True
        while more:
            message = await receive()
            body, more = body + message.get("body", b""), message.get("more_body", False)
        await PlainTextResponse(answer(body))(scope, receive, send)

    app = (WiqaWSGIMiddleware(wsgi_app, mode="block", paths=paths) if kind is wsgi else WiqaMiddleware(asgi_app, mode="block", paths=paths))

    def ask(path, *parts):
        body = ("".join(parts) + "--XX--\r\n").encode()
        if kind is wsgi:
            status = []
            list(app({"REQUEST_METHOD": "POST", "PATH_INFO": path, "QUERY_STRING": "", "CONTENT_TYPE": "multipart/form-data; boundary=XX",
                      "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body), "wsgi.url_scheme": "http"},
                     lambda line, headers, exc=None: status.append(int(line[:3]))))
            return status[0]
        import asyncio
        sent, pieces = [], [body[i:i + 60] for i in range(0, len(body), 60)]

        async def receive():
            piece = pieces.pop(0) if pieces else b""
            return {"type": "http.request", "body": piece, "more_body": bool(pieces)}

        async def send(message):
            sent.append(message)
        asyncio.run(app({"type": "http", "method": "POST", "path": path, "query_string": b"", "client": ("203.0.113.9", 1), "scheme": "http",
                         "headers": [(b"content-type", b"multipart/form-data; boundary=XX")], "server": ("app.test", 80)}, receive, send))
        return sent[0]["status"]
    return ask


def test_an_excepted_check_spares_no_other_check(client):
    ask = _posting(client, {"/up": ["malicious-upload"], "/watched": "monitor"})

    def q(value):
        return PART.format("q", "", value)
    n = client.__name__  # statements seen by one of the two are known to the other
    assert [ask("/up", PHP, q("mona")), ask("/other", PHP)] == [200, 403]
    assert ask("/up", PHP, PART.format("t", "", XSS)) == 403
    assert ask("/up", PHP, q(f"x' OR '7{n}'='7{n}")) == 403
    assert ask("/up", "--XX\n\nx\n", q(f"x' OR '6{n}'='6{n}")) == 403  # read by nobody in one way
    # what a watched path let through is not learned as the app's own statement
    assert ask("/watched", PHP, q(f"x' OR '5{n}'='5{n}")) == 200
    assert ask("/watched", PART.format("t", "", "x")[:-2] + "\n", q(f"x' OR '4{n}'='4{n}")) == 200
    assert [ask("/other", q(f"x' OR '{i}{n}'='{i}{n}")) for i in (4, 5)] == [403, 403]


def test_what_was_not_read_is_not_learned_as_the_apps_own():
    def app(environ, start_response):
        sent = parse_qs(environ["QUERY_STRING"]).get("q") or environ["wsgi.input"].read(int(environ["CONTENT_LENGTH"])).decode().split("|")[1:]
        found = search(sent[0]).encode()
        start_response("200 OK", [])
        return [found]
    guarded = WiqaWSGIMiddleware(app, mode="block", max_body=1000, paths={"/up": ["oversized-input"]})

    def ask(path, kind, body, query=""):
        status = []
        list(guarded({"REQUEST_METHOD": "POST", "PATH_INFO": path, "QUERY_STRING": query, "CONTENT_TYPE": kind, "CONTENT_LENGTH": str(len(body)),
                      "wsgi.input": io.BytesIO(body.encode()), "wsgi.url_scheme": "http"},
                     lambda line, headers, exc=None: status.append(int(line[:3]))))
        return status[0]
    driver_guard.install()
    pad = "a" * 2000
    assert ask("/import", "text/csv", f"{pad}|x' OR 'c'='c|") == 200  # passed on unread, and noted
    assert ask("/up", "application/json", f'{{"{pad}":"|x\' OR \'d\'=\'d|"}}') == 200
    assert [ask("/b", "text/plain", "-", "q=" + quote(f"x' OR '{n}'='{n}")) for n in "cd"] == [403, 403]


def test_text_read_back_is_still_judged_where_the_users_own_is_excepted():
    from wiqa import command_guard, context, sql_guard
    inputs = context.RequestInputs(strings=["y' or 'b'='b", "ok; id"], mode="block", eased=frozenset({"sql-injection", "command-injection"}))
    inputs.stored = {"x' or '1'='1": None, "a; rm b": None}
    sql = "select v from t where v = 'x' or '1'='1' or v = 'y' or 'b'='b'"
    assert [f.kind for f in sql_guard.check(sql, inputs, "sqlite")] == ["second-order-injection"]
    assert [f.kind for f in command_guard.check_shell("echo ok; id; echo a; rm b", inputs, windows=False)] == ["second-order-injection"]


@pytest.mark.parametrize("paths", [{"hooks/git": "monitor"}, {"/a": "off"}, {"/a": []}, {"/a": ["sqli"]}, {"/a": ["xss", "misconfig"]}])
def test_a_mistake_is_said_at_start(paths):
    for middleware in (WiqaMiddleware, WiqaWSGIMiddleware):
        with pytest.raises(ValueError, match="paths"):
            middleware(lambda: None, paths=paths)
