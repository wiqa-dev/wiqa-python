"""Run by test_loading.py in a fresh interpreter: a small app, asked the same questions however wiqa is loaded.

    python loading_scenario.py FRAMEWORK ORDER MODE      FRAMEWORK: flask | starlette    MODE: off | monitor | block
    ORDER: before (wiqa is set up first)  after (the libraries are imported, wiqa last)
           by-name (from sqlite3 import connect ... taken before wiqa)  twice (set up twice, wrapped twice)
Prints one JSON line: what each request got, and how many times each check ran for one call.
"""
import json
import os
import sys
import tempfile

framework, order, mode = sys.argv[1:4]
ROOT = tempfile.mkdtemp()
os.makedirs(os.path.join(ROOT, "uploads"))
for name, text in (("uploads/a.txt", "hello"), ("secret.txt", "secret")):
    with open(os.path.join(ROOT, name), "w") as out:
        out.write(text)


def wiqa_first():
    import wiqa
    wiqa.install_guards()
    return wiqa


if mode != "off" and order == "before":
    wiqa = wiqa_first()
if order == "by-name":  # a module that took these names before wiqa existed
    from os import system as os_system  # noqa: F401
    from socket import getaddrinfo as by_name_lookup  # noqa: F401
    from sqlite3 import connect as sqlite_connect
    from subprocess import check_output as run_shell
else:
    import sqlite3
    import subprocess
    sqlite_connect, run_shell = sqlite3.connect, subprocess.check_output

if framework == "flask":
    import flask
else:
    import starlette.applications
    import starlette.responses
    import starlette.routing
    import starlette.testclient
    import jinja2

calls = {}


def judge_sql(connection, sql):
    return [list(row) for row in connection.execute(sql)]


def database():
    connection = sqlite_connect(":memory:")
    connection.execute("create table users (name text, secret text)")
    connection.executemany("insert into users values (?, ?)", [("ali", "a-secret"), ("mona", "m-secret")])
    return connection


def render(source):
    if framework == "flask":
        return flask.render_template_string(source)
    return jinja2.Environment().from_string(source).render()


def handlers():
    def bound(name):
        return [list(r) for r in database().execute("select name from users where name = ?", (name,))]

    def built(name):
        return judge_sql(database(), f"select name from users where name = '{name}'")

    def greet(name):
        return render("Hi {{ who }}") if not name else render("Hi " + name)

    def read(name):
        with open(os.path.join(ROOT, "uploads", name)) as source:
            return source.read()

    def echo(text):
        return run_shell("echo " + text, shell=True, text=True).strip().splitlines()

    return {"bound": bound, "built": built, "greet": greet, "read": read, "echo": echo}


ROUTES = handlers()
REQUESTS = [
    ("/bound", "ali"), ("/built", "ali"), ("/greet", "Ali"), ("/read", "a.txt"), ("/echo", "hello"),
    ("/built", "x' OR '1'='1"), ("/greet", "{{ 7 * 7 }}"), ("/read", "../secret.txt"), ("/echo", "ok && echo pwned"),
]


def make_app():
    if framework == "flask":
        app = flask.Flask(__name__)
        for path, handler in ROUTES.items():
            app.add_url_rule("/" + path, path, lambda handler=handler: flask.jsonify(handler(flask.request.args["q"])))
        return app

    def view(handler):
        async def endpoint(request):
            return starlette.responses.JSONResponse(handler(request.query_params["q"]))
        return endpoint
    return starlette.applications.Starlette(routes=[starlette.routing.Route("/" + p, view(h)) for p, h in ROUTES.items()])


def wrap(app):
    if mode == "off":
        return app
    if order != "before":
        import wiqa as loaded
        globals()["wiqa"] = loaded
    wrapped = 1 if order != "twice" else 2
    if framework == "flask":
        for _ in range(wrapped):
            app.wsgi_app = wiqa.WiqaWSGIMiddleware(app.wsgi_app, mode=mode)
        return app
    for _ in range(wrapped):
        app = wiqa.WiqaMiddleware(app, mode=mode)
    return app


app = make_app()
if mode != "off" and order == "twice":
    wiqa = wiqa_first()
    wiqa.install_guards()
app = wrap(app)
if mode != "off" and order == "twice":
    wiqa.install_guards()

if mode != "off":  # how often each check runs for one call: twice means a hook was put in twice
    from wiqa import command_guard, path_guard, sql_guard, template_guard
    for module, name in ((sql_guard, "check"), (command_guard, "_check"), (path_guard, "_check"), (template_guard, "check")):
        def counted(*args, _original=getattr(module, name), _key=f"{module.__name__}.{name}", **kwargs):
            calls[_key] = calls.get(_key, 0) + 1
            return _original(*args, **kwargs)
        setattr(module, name, counted)

if framework == "flask":
    from werkzeug.test import Client
    client = Client(app)
    get = lambda path, q: client.get(path, query_string={"q": q}, environ_base={"REMOTE_ADDR": "203.0.113.7"})  # noqa: E731
    body = lambda response: response.get_data(as_text=True)  # noqa: E731
else:
    client = starlette.testclient.TestClient(app, client=("203.0.113.7", 50000))
    get = lambda path, q: client.get(path, params={"q": q})  # noqa: E731
    body = lambda response: response.text  # noqa: E731

answers = []
per_call = []
for path, q in REQUESTS:
    calls.clear()
    response = get(path, q)
    text = body(response)
    if response.status_code == 403 and "blocked_by_wiqa" in text:
        text = "blocked:" + json.loads(text)["kind"]
    answers.append([path, q, response.status_code, text])
    per_call.append(dict(calls))
print(json.dumps({"answers": answers, "calls": per_call, "wiqa_loaded": "wiqa" in sys.modules}))
