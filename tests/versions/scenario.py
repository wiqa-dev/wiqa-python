"""Run by run.py inside an environment with one version of one library: python scenario.py TARGET MODE.

MODE is off (wiqa is never imported), monitor or block. Prints one JSON line: what each small request got.
A request is a call made while a request is on (context.collect + activate), or a whole HTTP round trip for the
frameworks. The same line must come out in off and monitor; in block only the attacks may differ, as "blocked:KIND".
"""
import asyncio
import json
import os
import sys
import tempfile

target, mode = sys.argv[1:3]
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
ATTACK = "x' OR '1'='1"
OPERATOR = {"$ne": ""}
MYSQL = {"host": "127.0.0.1", "user": "root", "password": "wiqa", "port": 3306}
PG = {"host": "127.0.0.1", "user": "wiqa", "password": "wiqa", "port": 5432, "dbname": "agent_py_psycopg"}
ROWS = [("ali", 10), ("mona", 20)]
answers = []

if mode != "off":
    import wiqa
    from wiqa import context
    wiqa.install_guards()


def request(name, q, work, body=None):
    """work(q) with the request on; returns what it returned, or blocked:KIND."""
    if mode == "off":
        token = None
    else:
        inputs = context.collect([("q", q)] if body is None else [], body, [], "/", [])
        inputs.mode = mode
        token = context.activate(inputs)
    try:
        result = work(q)
        if asyncio.iscoroutine(result):
            result = asyncio.run(result) if mode == "off" else run_in_request(result, inputs)
    except Exception as error:
        result = f"blocked:{error.finding.kind}" if mode != "off" and isinstance(error, context.WiqaBlocked) \
            else f"error:{type(error).__name__}"
    finally:
        if token is not None:
            context.deactivate(token)
    answers.append([name, normal(result)])


def run_in_request(coroutine, inputs):
    async def inside():
        token = context.activate(inputs)
        try:
            return await coroutine
        finally:
            context.deactivate(token)
    return asyncio.run(inside())


def normal(value):
    if isinstance(value, str):
        return value.strip()
    return json.loads(json.dumps(value, default=lambda o: sorted(o) if isinstance(o, set) else str(o)))


def sql_requests(select_bound, select_built):
    request("bound", "ali", select_bound)
    request("built", "ali", select_built)
    request("attack-bound", ATTACK, select_bound)
    request("attack-built", ATTACK, select_built)


def sqlalchemy_target():
    import sqlalchemy
    engine = sqlalchemy.create_engine("sqlite://")
    with engine.begin() as connection:
        connection.execute(sqlalchemy.text("create table users (name text, total int)"))
        for name, total in ROWS:
            connection.execute(sqlalchemy.text("insert into users values (:n, :t)"), {"n": name, "t": total})

    def run(sql, params=None):
        with engine.connect() as connection:
            return [list(r) for r in connection.execute(sqlalchemy.text(sql), params or {})]
    sql_requests(lambda q: run("select name, total from users where name = :n", {"n": q}),
                 lambda q: run(f"select name, total from users where name = '{q}'"))


def dbapi_target(connect, mark):
    """psycopg2, psycopg, PyMySQL: a table of our own, cursors as the driver gives them."""
    connection = connect()
    cursor = connection.cursor()
    cursor.execute("drop table if exists agent_py_versions")
    cursor.execute("create table agent_py_versions (name varchar(20), total int)")
    for row in ROWS:
        cursor.execute(f"insert into agent_py_versions values ({mark}, {mark})", row)
    connection.commit()

    def run(sql, params=None):
        cur = connection.cursor()
        try:
            cur.execute(sql, params)
            rows = [list(r) for r in cur.fetchall()] if cur.description else []
            connection.commit()
            return rows
        except BaseException:
            connection.rollback()
            raise
    try:
        sql_requests(lambda q: run(f"select name, total from agent_py_versions where name = {mark}", (q,)),
                     lambda q: run(f"select name, total from agent_py_versions where name = '{q}'"))
        request("insert", "zed", lambda q: run(f"insert into agent_py_versions values ({mark}, {mark})", (q, 1)) or "inserted")
    finally:
        cursor.execute("drop table if exists agent_py_versions")
        connection.commit()
        connection.close()


def pymysql_target():
    import pymysql
    with pymysql.connect(**MYSQL) as setup, setup.cursor() as cursor:
        cursor.execute("create database if not exists agent_py_versions")
    dbapi_target(lambda: pymysql.connect(database="agent_py_versions", **MYSQL), "%s")


def psycopg2_target():
    import psycopg2
    dbapi_target(lambda: psycopg2.connect(**{**PG, "database": PG["dbname"], "dbname": None} if False else
                                          dict(host=PG["host"], user=PG["user"], password=PG["password"], port=PG["port"],
                                               dbname=PG["dbname"])), "%s")


def psycopg_target():
    import psycopg
    dbapi_target(lambda: psycopg.connect(**PG), "%s")


def asyncpg_target():
    import asyncpg

    async def connection():
        return await asyncpg.connect(host=PG["host"], user=PG["user"], password=PG["password"], port=PG["port"],
                                     database=PG["dbname"])

    async def setup():
        c = await connection()
        await c.execute("drop table if exists agent_py_versions")
        await c.execute("create table agent_py_versions (name varchar(20), total int)")
        for name, total in ROWS:
            await c.execute("insert into agent_py_versions values ($1, $2)", name, total)
        await c.close()

    async def run(sql, *params):
        c = await connection()
        try:
            return [list(r) for r in await c.fetch(sql, *params)]
        finally:
            await c.close()
    asyncio.run(setup())
    try:
        sql_requests(lambda q: run("select name, total from agent_py_versions where name = $1", q),
                     lambda q: run(f"select name, total from agent_py_versions where name = '{q}'"))
    finally:
        async def drop():
            c = await connection()
            await c.execute("drop table if exists agent_py_versions")
            await c.close()
        asyncio.run(drop())


def pymongo_target():
    import pymongo
    client = pymongo.MongoClient("mongodb://127.0.0.1:27017", serverSelectionTimeoutMS=5000)
    users = client["agent_py_versions"]["users"]
    users.delete_many({})
    users.insert_many([{"name": n, "total": t} for n, t in ROWS])
    try:
        find = lambda filter_: sorted(d["name"] for d in users.find(filter_))  # noqa: E731
        request("plain", "ali", lambda q: find({"name": q}))
        request("operator-from-app", "ali", lambda q: find({"total": {"$gt": 5}}))
        body = {"name": OPERATOR}
        request("operator-from-user", "", lambda q: find({"name": body["name"]}), body=body)
        request("count", "ali", lambda q: users.count_documents({"name": q}))
        request("update", "ali", lambda q: users.update_one({"name": q}, {"$set": {"total": 11}}).modified_count)
    finally:
        users.drop()
        client.close()


def call_wsgi(app, path, q):
    import io
    from urllib.parse import urlencode
    from wsgiref.util import setup_testing_defaults
    environ = {"REQUEST_METHOD": "GET", "PATH_INFO": path, "QUERY_STRING": urlencode({"q": q}), "REMOTE_ADDR": "203.0.113.7",
               "wsgi.input": io.BytesIO(b""), "SERVER_NAME": "test", "SERVER_PORT": "80"}
    setup_testing_defaults(environ)
    status = []
    chunks = app(environ, lambda s, h, e=None: status.append(s))
    try:
        body = b"".join(chunks)  # wiqa sends the status with the first piece
        return int(status[0][:3]), body.decode()
    finally:
        getattr(chunks, "close", lambda: None)()


def call_asgi(app, path, q):
    from urllib.parse import urlencode
    out = {"body": b"", "status": 0}

    async def go():
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "http", "path": path,
                 "raw_path": path.encode(), "query_string": urlencode({"q": q}).encode(), "headers": [(b"host", b"test")],
                 "client": ("203.0.113.7", 50000), "server": ("test", 80)}

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                out["status"] = message["status"]
            else:
                out["body"] += message.get("body", b"")
        await app(scope, receive, send)
    asyncio.run(go())
    return out["status"], out["body"].decode()


def http_requests(call, app):
    def one(name, path, q):
        status, text = call(app, path, q)
        if status == 403 and "blocked_by_wiqa" in text:
            text = "blocked:" + json.loads(text)["kind"]
        answers.append([name, [status, text.strip()]])
    one("bound", "/bound", "ali")
    one("built", "/built", "ali")
    one("attack-built", "/built", ATTACK)
    one("greet", "/greet", "Ali")


def database():
    import sqlite3
    connection = sqlite3.connect(":memory:")
    connection.execute("create table users (name text, total int)")
    connection.executemany("insert into users values (?, ?)", ROWS)
    return connection


def flask_target():
    import flask
    app = flask.Flask(__name__)

    @app.get("/bound")
    def bound():
        return flask.jsonify([list(r) for r in database().execute("select * from users where name = ?", (flask.request.args["q"],))])

    @app.get("/built")
    def built():
        return flask.jsonify([list(r) for r in database().execute(f"select * from users where name = '{flask.request.args['q']}'")])

    @app.get("/greet")
    def greet():
        return flask.render_template_string("Hi {{ who }}", who=flask.request.args["q"])
    if mode != "off":
        app.wsgi_app = wiqa.WiqaWSGIMiddleware(app.wsgi_app, mode=mode)
    http_requests(call_wsgi, app)


def django_target():
    import django
    from django.conf import settings
    settings.configure(DEBUG=False, SECRET_KEY="x", ALLOWED_HOSTS=["*"], ROOT_URLCONF=__name__, USE_TZ=True,
                       DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
                       MIDDLEWARE=[], INSTALLED_APPS=[],
                       TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates"}])
    django.setup()
    from django.db import connection
    from django.http import JsonResponse
    from django.template import Context, Template
    from django.urls import path
    with connection.cursor() as cursor:
        cursor.execute("create table users (name text, total int)")
        cursor.executemany("insert into users values (%s, %s)", ROWS)

    def bound(request):
        with connection.cursor() as cursor:
            cursor.execute("select * from users where name = %s", [request.GET["q"]])
            return JsonResponse([list(r) for r in cursor.fetchall()], safe=False)

    def built(request):
        with connection.cursor() as cursor:
            cursor.execute(f"select * from users where name = '{request.GET['q']}'")
            return JsonResponse([list(r) for r in cursor.fetchall()], safe=False)

    def greet(request):
        from django.http import HttpResponse
        return HttpResponse(Template("Hi {{ who }}").render(Context({"who": request.GET["q"]})))
    globals()["urlpatterns"] = [path("bound", bound), path("built", built), path("greet", greet)]
    from django.core.wsgi import get_wsgi_application
    app = get_wsgi_application()
    if mode != "off":
        app = wiqa.WiqaWSGIMiddleware(app, mode=mode)
    http_requests(call_wsgi, app)


def starlette_target():
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse, PlainTextResponse
    from starlette.routing import Route

    async def bound(request):
        return JSONResponse([list(r) for r in database().execute("select * from users where name = ?", (request.query_params["q"],))])

    async def built(request):
        return JSONResponse([list(r) for r in database().execute(f"select * from users where name = '{request.query_params['q']}'")])

    async def greet(request):
        return PlainTextResponse("Hi " + request.query_params["q"])
    app = Starlette(routes=[Route("/bound", bound), Route("/built", built), Route("/greet", greet)])
    if mode != "off":
        app = wiqa.WiqaMiddleware(app, mode=mode)
    http_requests(call_asgi, app)


def fastapi_target():
    import fastapi
    app = fastapi.FastAPI()

    @app.get("/bound")
    def bound(q: str):
        return [list(r) for r in database().execute("select * from users where name = ?", (q,))]

    @app.get("/built")
    async def built(q: str):
        return [list(r) for r in database().execute(f"select * from users where name = '{q}'")]

    @app.get("/greet")
    def greet(q: str):
        return {"hi": q}
    if mode != "off":
        app.add_middleware(wiqa.WiqaMiddleware, mode=mode)
    http_requests(call_asgi, app)


TARGETS = {"sqlalchemy": sqlalchemy_target, "pymysql": pymysql_target, "psycopg2": psycopg2_target, "psycopg": psycopg_target,
           "asyncpg": asyncpg_target, "pymongo": pymongo_target, "flask": flask_target, "django": django_target,
           "starlette": starlette_target, "fastapi": fastapi_target}
if __name__ == "__main__":
    import warnings
    warnings.simplefilter("ignore")
    TARGETS[target]()
    print(json.dumps({"answers": answers, "wiqa": "wiqa" in sys.modules}))
