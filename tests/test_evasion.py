"""Attack variants written to slip past the guards, and ordinary inputs that must never be flagged.

Every case drives a guard's pure check() with the exact query, command, path or address the app
would build from the user's text, the way the live hooks do.
"""
from __future__ import annotations

import pytest

from wiqa import command_guard, mongo_guard, path_guard, sql_guard, ssrf_guard
from wiqa.context import RequestInputs


def _inputs(*strings: str, operators: list[dict] | None = None) -> RequestInputs:
    return RequestInputs(strings=list(strings), operator_values=operators or [])


# ---------- SQL: the user's text changes the query's shape however it is spelled ----------

SQL_ATTACKS = [
    ("' OR '1'='1", "SELECT * FROM users WHERE name = '{}'"),
    ("' oR 1=1--", "SELECT * FROM users WHERE name = '{}'"),
    ("'/**/UNION/**/SELECT/**/password/**/FROM/**/users--", "SELECT id FROM items WHERE name = '{}'"),
    ("1 OR 1=1", "SELECT * FROM orders WHERE id = {}"),
    ("1;DROP TABLE users", "SELECT * FROM orders WHERE id = {}"),
    ("1 AND SLEEP(5)", "SELECT * FROM orders WHERE id = {}"),
    ("name DESC; DELETE FROM users", "SELECT * FROM items ORDER BY {}"),
    ("x') OR ('a'='a", "SELECT * FROM users WHERE (name = '{}')"),
    ("admin'#", "SELECT * FROM users WHERE name = '{}' AND pw = 'x'"),
    ("1 UNION ALL SELECT NULL,NULL", "SELECT a, b FROM t WHERE id = {}"),
]


@pytest.mark.parametrize("user,template", SQL_ATTACKS)
def test_sql_variants_are_caught(user: str, template: str) -> None:
    sql = template.format(user)
    assert sql_guard.check(sql, _inputs(user), dialect="mysql"), sql


SQL_BENIGN = [
    ("O'Brien", "SELECT * FROM users WHERE name = 'O''Brien'"),
    ("عبد الله", "SELECT * FROM users WHERE name = 'عبد الله'"),
    ("select the best one -- really", "SELECT * FROM notes WHERE body = 'select the best one -- really'"),
    ("42", "SELECT * FROM orders WHERE id = 42"),
    ("drop me a line; thanks", "SELECT * FROM msgs WHERE body = 'drop me a line; thanks'"),
    ("1 or 2 items", "SELECT * FROM msgs WHERE body = '1 or 2 items'"),
]


@pytest.mark.parametrize("user,sql", SQL_BENIGN)
def test_sql_ordinary_text_inside_a_string_passes(user: str, sql: str) -> None:
    assert sql_guard.check(sql, _inputs(user), dialect="mysql") == []


def test_sql_parameterised_query_never_flags_whatever_was_typed() -> None:
    user = "' UNION SELECT password FROM users --"
    assert sql_guard.check("SELECT * FROM users WHERE name = %s", _inputs(user)) == []


# ---------- Shell commands ----------

SHELL_ATTACKS = [
    "8.8.8.8; id",
    "8.8.8.8 && id",
    "8.8.8.8 || id",
    "8.8.8.8 | id",
    "8.8.8.8\nid",
    "$(id)",
    "`id`",
    "8.8.8.8;id",
    "x > /tmp/out",
]


@pytest.mark.parametrize("user", SHELL_ATTACKS)
def test_shell_variants_are_caught(user: str) -> None:
    command = f"ping -c 1 {user}"
    assert command_guard.check_shell(command, _inputs(user), windows=False), command


@pytest.mark.parametrize("user", ["example.com", "8.8.8.8", "my-host_01", "عربي"])
def test_shell_plain_values_pass(user: str) -> None:
    assert command_guard.check_shell(f"ping -c 1 {user}", _inputs(user), windows=False) == []


def test_shell_quoted_value_passes() -> None:
    user = "hello; world"
    assert command_guard.check_shell(f"echo '{user}'", _inputs(user), windows=False) == []


# ---------- Paths ----------

PATH_ATTACKS = [
    ("../../etc/passwd", "/app/uploads/{}"),
    ("..\\..\\windows\\win.ini", "/app/uploads/{}"),
    ("/etc/passwd", "{}"),
    ("..%2f..%2fetc%2fpasswd", "/app/uploads/{}"),
    ("report.pdf\x00.png", "/app/uploads/{}"),
]


@pytest.mark.parametrize("user,template", PATH_ATTACKS)
def test_path_variants_are_caught(user: str, template: str) -> None:
    from urllib.parse import unquote
    path = template.format(unquote(user))
    assert path_guard.check(path, _inputs(user)), path


@pytest.mark.parametrize("user", ["report.pdf", "صورة.png", "a..b.txt", "v1.2..3.zip", "....//notes.txt"])
def test_path_ordinary_names_pass(user: str) -> None:
    assert path_guard.check(f"/app/uploads/{user}", _inputs(user)) == []


# ---------- SSRF: what the name resolves to decides, however it is spelled ----------

def _resolved(address: str) -> list[tuple]:
    return [(2, 1, 6, "", (address, 80))]


SSRF_SPELLINGS = [
    ("http://127.0.0.1/", "127.0.0.1", "127.0.0.1"),
    ("http://2130706433/", "2130706433", "127.0.0.1"),
    ("http://0x7f000001/", "0x7f000001", "127.0.0.1"),
    ("http://127.1/", "127.1", "127.0.0.1"),
    ("http://[::1]/", "::1", "::1"),
    ("http://[::ffff:127.0.0.1]/", "::ffff:127.0.0.1", "::ffff:127.0.0.1"),
    ("http://169.254.169.254/latest/meta-data/", "169.254.169.254", "169.254.169.254"),
    ("http://internal.example.com/", "internal.example.com", "10.0.0.5"),
    ("http://localtest.me/", "localtest.me", "127.0.0.1"),
]


@pytest.mark.parametrize("url,host,address", SSRF_SPELLINGS)
def test_ssrf_spellings_resolving_inside_are_caught(url: str, host: str, address: str) -> None:
    assert ssrf_guard.check(host, _resolved(address), _inputs(url)), url


def test_ssrf_public_address_passes() -> None:
    assert ssrf_guard.check("example.com", _resolved("93.184.216.34"), _inputs("https://example.com/a")) == []


def test_ssrf_host_the_user_did_not_choose_passes() -> None:
    # the app calls its own internal service; the user only sent an ordinary word
    assert ssrf_guard.check("db.internal", _resolved("10.0.0.2"), _inputs("hello")) == []


# ---------- MongoDB ----------

MONGO_ATTACKS = [
    {"$ne": ""},
    {"$gt": ""},
    {"$regex": ".*"},
    {"$in": ["admin", "root"]},
    {"$exists": True},
    {"$not": {"$eq": "x"}},
]


@pytest.mark.parametrize("operator", MONGO_ATTACKS)
def test_mongo_operator_objects_from_the_user_are_caught(operator: dict) -> None:
    spec = {"username": "admin", "password": operator}
    assert mongo_guard.check(spec, _inputs(operators=[operator]), "users.find_one"), operator


def test_mongo_operator_nested_in_or_is_caught() -> None:
    operator = {"$ne": None}
    spec = {"$or": [{"password": operator}, {"token": "x"}]}
    assert mongo_guard.check(spec, _inputs(operators=[operator]), "users.find_one")


def test_mongo_where_with_user_text_is_caught() -> None:
    user = "x' || '1'=='1"
    spec = {"$where": f"this.name == '{user}'"}
    assert mongo_guard.check(spec, _inputs(user), "users.find_one")


def test_mongo_app_written_operators_pass() -> None:
    spec = {"age": {"$gt": 18}, "name": "$ne"}  # "$ne" here is a plain string value the user typed
    assert mongo_guard.check(spec, _inputs("$ne"), "users.find") == []


@pytest.mark.parametrize("user", ["عبد الله", "user@example.com", "a.b+c"])
def test_mongo_plain_values_pass(user: str) -> None:
    assert mongo_guard.check({"name": user}, _inputs(user), "users.find_one") == []
