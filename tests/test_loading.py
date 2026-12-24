"""Wiqa loaded in every order must leave the app as it was: same answers, each hook put in once, attacks still refused.

Each case runs in a fresh interpreter (tests/loading_scenario.py and tests/loading_probe.py), because the order of
imports is the thing under test. The libraries in play are the ones no server is needed for: sqlite3, subprocess,
open, jinja2 (through Flask and plain), Flask and Starlette.
"""
from __future__ import annotations

import functools
import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
ATTACKS = {"/built": "sql-injection", "/greet": "template-injection", "/read": "path-traversal", "/echo": "command-injection"}


def python(*args: str, timeout: int = 180) -> str:
    done = subprocess.run([sys.executable, "-W", "ignore", *args], capture_output=True, text=True, timeout=timeout,
                          cwd=TESTS.parent, encoding="utf-8", errors="replace")
    assert done.returncode == 0, done.stderr[-2000:]
    return done.stdout.strip().splitlines()[-1]


@functools.lru_cache(maxsize=None)
def scenario(framework: str, order: str, mode: str) -> dict:
    return json.loads(python(str(TESTS / "loading_scenario.py"), framework, order, mode))


def benign(answers: list) -> list:
    return [a for a in answers if not (a[0] in ATTACKS and a[1] in ("x' OR '1'='1", "{{ 7 * 7 }}", "../secret.txt", "ok && echo pwned"))]


ORDERS = ["before", "after", "by-name", "twice"]
FRAMEWORKS = ["flask", "starlette"]


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_the_app_without_wiqa_is_what_we_compare_with(framework):
    off = scenario(framework, "before", "off")
    assert off["wiqa_loaded"] is False
    answers = {(a[0], a[1]): (a[2], a[3].strip()) for a in off["answers"]}
    assert answers[("/built", "x' OR '1'='1")] == (200, '[["ali"],["mona"]]')  # the attack works when nothing guards
    assert answers[("/read", "../secret.txt")] == (200, '"secret"')


@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_monitor_mode_changes_no_answer(framework, order):
    assert scenario(framework, order, "monitor")["answers"] == scenario(framework, "before", "off")["answers"]


@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_block_mode_changes_no_answer_but_refuses_the_attacks(framework, order):
    off = scenario(framework, "before", "off")["answers"]
    got = scenario(framework, order, "block")["answers"]
    assert benign(got) == benign(off)
    refused = {a[0]: a[3] for a in got if a not in benign(got)}
    assert refused == {path: f"blocked:{kind}" for path, kind in ATTACKS.items()}
    assert all(a[2] == 403 for a in got if a not in benign(got))


@pytest.mark.parametrize("mode", ["monitor", "block"])
@pytest.mark.parametrize("order", ORDERS[1:])
@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_each_check_runs_once_per_call_whatever_the_order(framework, order, mode):
    """A hook put in twice would run its check twice: the counts are the same as when wiqa came first."""
    assert scenario(framework, order, mode)["calls"] == scenario(framework, "before", mode)["calls"]
    assert any(scenario(framework, "before", mode)["calls"]), "nothing was counted"


def test_setting_up_twice_puts_no_hook_in_twice():
    code = textwrap.dedent("""
        import json, os, subprocess, socket, sqlite3, builtins
        import wiqa
        first = wiqa.install_guards()
        second = wiqa.install_guards()
        wiqa.WiqaMiddleware(lambda *a: None)
        wiqa.WiqaWSGIMiddleware(lambda *a: None)
        third = wiqa.install_guards()
        chain = []
        for fn in (os.remove, os.system, builtins.open, socket.getaddrinfo, sqlite3.connect, subprocess.Popen.__init__):
            n, seen = 0, fn
            while hasattr(seen, "__wrapped__"):
                n, seen = n + 1, seen.__wrapped__
            chain.append(n)
        print(json.dumps({"first": len(first), "later": [second, third], "chain": chain}))
    """)
    result = json.loads(python("-c", code))
    assert result["first"] > 5
    assert result["later"] == [[], []]
    assert result["chain"] == [1] * 6          # one wrapper over the original, never a wrapper over a wrapper


def test_what_install_guards_changes_about_the_functions_it_replaces():
    result = json.loads(python(str(TESTS / "loading_probe.py")))
    assert result["changed"] > 50
    assert result["problems"] == []


BY_NAME = '''
import base64, json, os, pickle, socket, tempfile
from os import listdir, remove, system
from io import open as io_open
from pickle import loads
from socket import getaddrinfo
import wiqa
from wiqa import context
wiqa.install_guards()
here = tempfile.mkdtemp()
data = pickle.dumps({"a": 1})
cases = {
    "os.system": ("ok && echo pwned", lambda: system("echo ok && echo pwned")),
    "os.remove": ("../nothing", lambda: remove(os.path.join(here, "..", "nothing"))),
    "os.listdir": ("../", lambda: listdir(here + "/../")),
    "io.open": ("../x", lambda: io_open(os.path.join(here, "..", "x"))),
    "pickle.loads": (base64.b64encode(data).decode(), lambda: loads(data)),
    "socket.getaddrinfo": ("169.254.169.254", lambda: getaddrinfo("169.254.169.254", 80)),
}
out = {}
for name, (user, call) in cases.items():
    inputs = context.collect([("q", user)], None, [], "/", [])
    inputs.mode = "block"
    token = context.activate(inputs)
    try:
        call()
        out[name] = "ran"
    except context.WiqaBlocked as blocked:
        out[name] = blocked.finding.kind
    except Exception as error:
        out[name] = type(error).__name__
    finally:
        context.deactivate(token)
print(json.dumps(out))
'''


def test_a_function_taken_by_name_before_wiqa_still_refuses_the_attack():
    """from os import system, from io import open...: the module that took them gets the guarded ones."""
    refused = json.loads(python("-c", BY_NAME))
    assert refused == {"os.system": "command-injection", "os.remove": "path-traversal", "os.listdir": "path-traversal",
                       "io.open": "path-traversal", "pickle.loads": "unsafe-deserialization", "socket.getaddrinfo": "ssrf"}


def test_a_library_that_took_sqlite_connect_before_wiqa_gets_the_hooked_one(tmp_path):
    (tmp_path / "early_library.py").write_text("from sqlite3 import connect\n\ndef run(sql):\n    return list(connect(':memory:').execute(sql))\n")
    code = textwrap.dedent(f"""
        import sys, json
        sys.path.insert(0, {str(tmp_path)!r})
        import early_library
        import wiqa
        from wiqa import context
        wiqa.install_guards()
        inputs = context.collect([("q", "x' OR '1'='1")], None, [], "/", [])
        inputs.mode = "block"
        token = context.activate(inputs)
        try:
            early_library.run("select 1 where 'a' = 'x' OR '1'='1'")
            print(json.dumps("ran"))
        except context.WiqaBlocked as blocked:
            print(json.dumps(blocked.finding.kind))
    """)
    assert json.loads(python("-c", code)) == "sql-injection"


def test_nothing_is_judged_outside_a_request_after_any_order():
    """No request on: the same calls an app makes at start-up or in a job must run as they did."""
    code = textwrap.dedent("""
        import json, os, sqlite3, subprocess, tempfile, sys
        import wiqa
        wiqa.install_guards()
        here = tempfile.mkdtemp()
        out = {}
        out["sql"] = list(sqlite3.connect(":memory:").execute("select 1 where 'a' = 'x' OR '1'='1'"))
        out["shell"] = subprocess.check_output("echo ok && echo fine", shell=True, text=True).split()
        out["path"] = os.listdir(os.path.join(here, "..")) != []
        print(json.dumps(out, default=str))
    """)
    assert json.loads(python("-c", code)) == {"sql": [[1]], "shell": ["ok", "fine"], "path": True}


EXEC_FRAME = '''
import json, traceback
from jinja2 import DictLoader, Environment
env = Environment(loader=DictLoader({"broken.html": "a\\n{{ fail() }}\\n"}))


def shown():
    try:
        env.get_template("broken.html").render(fail=lambda: 1 / 0)
    except ZeroDivisionError:
        text = traceback.format_exc()
        return 'File "<template>", line 2' in text and "unsafe_guard" not in text


before = shown()
import wiqa
wiqa.install_guards()
print(json.dumps([before, shown()]))
'''


def test_a_template_error_still_names_the_template_and_no_frame_of_wiqa():
    assert json.loads(python("-c", EXEC_FRAME)) == [True, True]


IDENTITY = '''
import hashlib, json
from hashlib import md5, sha1
BY_LENGTH = {16: md5, 20: sha1}  # aiohttp keeps its digests like this and asks `hashfunc is md5`
import wiqa
wiqa.install_guards()
print(json.dumps([BY_LENGTH[16] is md5, BY_LENGTH[20] is sha1, hashlib.md5(b"x").hexdigest() == md5(b"x").hexdigest()]))
'''


def test_a_function_kept_in_a_table_is_still_the_one_the_module_names():
    """aiohttp refuses md5 fingerprints by `hashfunc is md5`; a module's name and its table must not part."""
    assert json.loads(python("-c", IDENTITY)) == [True, True, True]


def test_a_stored_quoted_identifier_used_as_one_is_not_second_order_injection():
    code = textwrap.dedent("""
        import json, sqlite3, wiqa
        from wiqa import context
        wiqa.install_guards()
        inputs = context.collect([], None, [], "/", [])
        inputs.mode = "block"
        context.activate(inputs)
        db = sqlite3.connect(":memory:")
        db.execute("create table t (name text)")
        db.execute("insert into t values (?)", ('"a-b"',))
        name = db.execute("select name from t").fetchone()[0]
        try:
            print(json.dumps(db.execute(f"select 1 as {name}").fetchall()))
        except context.WiqaBlocked as blocked:
            print(json.dumps(blocked.finding.kind))
    """)
    assert json.loads(python("-c", code)) == [[1]]


def test_eval_and_exec_take_their_namespaces_by_name_as_python_3_13_allows():
    code = "import wiqa; wiqa.install_guards(); print(eval('a', globals={'a': 5}))"
    assert python("-c", code).strip() == "5"


EARLY = """
import json, logging, sys
said = []
class Keep(logging.Handler):
    def emit(self, record): said.append(record.getMessage())
logging.getLogger("wiqa").addHandler(Keep())
from werkzeug.test import Client
from werkzeug.wrappers import Request, Response
import sqlite3
if {order!r} == "before import": db = sqlite3.connect(":memory:", check_same_thread=False)
import wiqa
if {order!r} == "before set-up": db = sqlite3.connect(":memory:", check_same_thread=False)

def app(environ, start):
    sql = "select 1 where 'a' = '%s'" % Request(environ).args["n"]
    return Response(str(len(db.{call}(sql).fetchall())))(environ, start)

guarded = wiqa.WiqaWSGIMiddleware(app, mode={mode!r})
status = Client(guarded).get("/", query_string={{"n": "x' OR '1'='1"}}).status_code
print(json.dumps([status, any("opened before" in line for line in said)]))
"""


@pytest.mark.parametrize("call", ["execute", "cursor().execute"])
def test_a_connection_opened_above_the_middleware_is_checked(call):
    code = EARLY.format(order="before set-up", call=call, mode="block")
    assert json.loads(python("-c", code)) == [403, False]


@pytest.mark.parametrize("mode", ["monitor", "block"])
def test_a_connection_opened_before_wiqa_is_imported_is_named_in_the_log(mode):
    """It cannot be given the checks any more, so it must never be silent."""
    code = EARLY.format(order="before import", call="execute", mode=mode)
    assert json.loads(python("-c", code)) == [200, True]


def test_a_connection_closed_before_wiqa_is_not_reported():
    code = textwrap.dedent("""
        import json, logging, sqlite3
        closed, still_open = sqlite3.connect(":memory:"), sqlite3.connect(":memory:")
        closed.close()
        logging.disable(logging.CRITICAL)
        from wiqa import driver_guard
        first = driver_guard.warn_of_early_connections()
        still_open.close()
        print(json.dumps([first, driver_guard.warn_of_early_connections()]))
    """)
    assert json.loads(python("-c", code)) == [1, 0]
