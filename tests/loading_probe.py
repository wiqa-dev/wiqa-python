"""Run by test_loading.py in a fresh interpreter: what install_guards() changes about the callables it replaces.

Everything the libraries expose is recorded before the hooks go in; each callable the hooks replaced is then compared
with its original: still a coroutine, generator or plain function as it was, still found by pickle (which looks a
function up by its module and name: multiprocessing sends os.remove that way), still a member of os.supports_fd
and its relatives (shutil.rmtree reads them).
Prints one JSON line: {"changed": number replaced, "late": modules loaded by install, "problems": [...]}.
"""
import asyncio
import importlib
import inspect
import json
import os
import pickle
import sys

LIBS = [
    "builtins", "io", "os", "socket", "subprocess", "sqlite3", "hashlib", "asyncio.base_events", "urllib.request",
    "http.client", "yaml", "jwt", "jose.jwt", "jinja2", "mako.template", "lxml.etree", "django.template.base",
    "django.db.backends.signals", "psycopg", "psycopg2", "psycopg2.extensions", "asyncpg.connection", "pymysql.cursors",
    "MySQLdb.cursors", "mysql.connector.cursor", "mysql.connector.cursor_cext", "mysql.connector.aio.cursor",
    "mysql.connector.aio.cursor_cext", "aiomysql.cursors", "aiosqlite.core", "pymongo.collection",
    "pymongo.asynchronous.collection", "pymongo.synchronous.collection", "motor.motor_asyncio", "mongomock.collection",
    "sqlalchemy.engine", "sqlalchemy.engine.cursor", "requests", "httpx", "aiohttp", "urllib3", "uvloop", "shutil",
]
for name in LIBS:
    try:
        importlib.import_module(name)
    except Exception:
        pass


def unwrap(value):
    return getattr(value, "__func__", value) if type(value) in (staticmethod, classmethod) else value


def kind(value):
    """function, class or other; a lazy object (Django's settings) that raises when asked is other."""
    try:
        return "function" if inspect.isfunction(value) or inspect.isbuiltin(value) else "class" if inspect.isclass(value) else ""
    except Exception:
        return ""


def entries():
    seen = {}
    for module_name, module in list(sys.modules.items()):
        held = getattr(module, "__dict__", None)
        if not isinstance(held, dict) or module_name.startswith("wiqa") or module_name.startswith("_pytest"):
            continue
        for name, value in list(held.items()):
            value = unwrap(value)
            if kind(value) == "function":
                seen.setdefault((module_name, name), value)
            elif kind(value) == "class" and getattr(value, "__module__", None) == module_name:
                for attribute, member in list(vars(value).items()):
                    member = unwrap(member)
                    if kind(member) == "function":
                        seen.setdefault((module_name, f"{name}.{attribute}"), member)
    return seen


def shape(value):
    def attempt(fn):
        try:
            return fn()
        except Exception as error:
            return f"{type(error).__name__}"
    return {
        "coroutine": inspect.iscoroutinefunction(value), "generator": inspect.isgeneratorfunction(value),
        "asyncgen": inspect.isasyncgenfunction(value), "builtin": inspect.isbuiltin(value),
        "name": getattr(value, "__name__", None), "qualname": getattr(value, "__qualname__", None),
        "module": getattr(value, "__module__", None), "doc": getattr(value, "__doc__", None),
        "signature": attempt(lambda: str(inspect.signature(value))),
    }


def by_reference(value):
    """pickle writes a function as its module and name, and reads back the object found there."""
    try:
        return pickle.loads(pickle.dumps(value)) is value
    except Exception:
        return False


FAMILIES = ("supports_fd", "supports_dir_fd", "supports_follow_symlinks", "supports_effective_ids")
for name in ("open", "remove", "unlink", "rmdir", "listdir", "scandir", "rename", "replace"):
    for family in FAMILIES:  # as on Linux, where these sets are full
        getattr(os, family).add(getattr(os, name))
before = entries()
members = {family: {name for name, fn in vars(os).items() if callable(fn) and fn in getattr(os, family)} for family in FAMILIES}
shapes = {key: (shape(value), by_reference(value)) for key, value in before.items()}
loaded = set(sys.modules)

import wiqa  # noqa: E402

wiqa.install_guards()
after = entries()
problems = []
changed = 0
for key, original in before.items():
    now = after.get(key)
    if now is None or now is original:
        continue
    changed += 1
    was, was_ref = shapes[key]
    is_now, is_ref = shape(now), by_reference(now)
    for field in ("coroutine", "generator", "asyncgen"):
        if was[field] != is_now[field]:
            problems.append({"what": ".".join(key), "field": field, "was": str(was[field]), "now": str(is_now[field])})
    if was_ref and not is_ref and key[0] != "mongomock.collection":  # its next is an alias of __next__
        problems.append({"what": ".".join(key), "field": "pickle", "was": "by reference", "now": "cannot"})
for family in FAMILIES:
    for name in members[family]:
        if getattr(os, name) not in getattr(os, family):  # the set holds the original
            problems.append({"what": f"os.{name}", "field": f"os.{family}", "was": "member", "now": "not a member"})
print(json.dumps({"changed": changed, "late": sorted(m for m in sys.modules if m not in loaded and not m.startswith("wiqa"))[:60], "problems": problems}))
