"""A long text inside a statement, a key or an address must not hold the server, and a privileged field must be
read wherever it stands in the statement."""
import time

import pytest

from wiqa import _engine, command_guard, context, mass, mongo_guard
from wiqa.allow import html_rule
from wiqa.detect import Finding
from wiqa.redirect import as_browser
from wiqa.response_guard import is_login_attempt
from wiqa.sql_write import column_values, written_columns

LONG = 200_000
LIMIT_SECONDS = 2.5


def _quick(work, inputs=None):
    """Fast on one of two tries: a shared machine can be busy with something else for a moment."""
    took = []
    while not took or (took[-1] >= LIMIT_SECONDS and len(took) < 2):
        if inputs is not None:
            inputs.cache.clear()  # the second try gets nothing ready from the first
        start = time.perf_counter()
        work()
        took.append(time.perf_counter() - start)
    assert min(took) < LIMIT_SECONDS


@pytest.mark.parametrize("piece", [" ", "''", "(", ")", ",", "=", "?", "%s", " wher", "a", "\\", "\\x", '"', "`", "/*", "-- ", "#"])
def test_a_long_text_in_a_statement_takes_no_time(piece):
    text = piece * LONG
    _quick(lambda: column_values(f"UPDATE users SET bio = '{text}x', role = 'user' WHERE id = 1", []))
    _quick(lambda: column_values(f"UPDATE users SET bio = '{text}", []))
    _quick(lambda: column_values(f"UPDATE users SET bio = '{text}', a = \"{text}", [], mysql=True))
    _quick(lambda: written_columns(f"UPDATE users SET {text}", []))
    _quick(lambda: column_values(f"INSERT INTO users (bio, role) VALUES ('{text}', 'user')", []))
    _quick(lambda: column_values(f"INSERT INTO users (bio) VALUES ({text}'", []))


def test_a_long_address_or_field_name_takes_no_time():
    allowed = html_rule({"/posts": ["blocks.html"]})
    _quick(lambda: as_browser("/a" + " " * LONG + "b"))
    _quick(lambda: allowed("/posts", Finding("xss", "body." + "[" * LONG, "")))
    _quick(lambda: allowed("/" + "/" * LONG + "x", Finding("xss", "body.a", "")))


def test_the_privileged_column_is_read_behind_a_function_a_cast_and_a_quoted_keyword():
    def role(sql, params):
        return dict(column_values(sql, params))["role"]

    assert role("INSERT INTO users (name, role) VALUES (lower(%s), %s)", ["Ali", "admin"]) == "admin"
    assert role("UPDATE users SET name = coalesce(?, name), role = ? WHERE id = ?", ["Ali", "admin", 1]) == "admin"
    assert role("UPDATE users SET role = $1::text WHERE id = $2", ["admin", 1]) == "admin"
    assert role("UPDATE users SET bio = 'the place where I live', role = 'admin' WHERE id = 1", []) == "admin"
    assert role("INSERT INTO users (name, role) VALUES (%(name)s, %(role)s)", {"name": "Ali", "role": "admin"}) == "admin"
    assert as_browser("\x01 \\\\evil.com\t \n") == "//evil.com"
    assert html_rule({"/posts/*": ["blocks.html"]})("/posts/7/", Finding("xss", "body.blocks[2][html]", ""))


@pytest.mark.parametrize("sql, params", [
    ("UPDATE users SET name='O\\'Brien', role='admin' WHERE id=1", []),
    ('UPDATE users SET bio=":(", role=\'admin\' WHERE id=1', []),
    ("UPDATE users SET bio='C:\\', role='admin' WHERE id=1", []),
    ('UPDATE users SET bio="a\\", b", role="admin" WHERE id=1', []),
    ('INSERT INTO users (bio, role) VALUES (":(", \'admin\')', []),
    ("INSERT INTO users (bio, role) VALUES (E'it\\'s (', N'admin')", []),
    ('UPDATE users SET name=?, /* access */ role=? WHERE id=?', ['a', 'admin', 1]),
    ('UPDATE users SET name=?, -- access\n role=? WHERE id=?', ['a', 'admin', 1]),
    ('UPDATE users SET -- profile\n role=? WHERE id=?', ['admin', 1]),
    ('UPDATE users SET name=? /* why? */, role=? WHERE id=?', ['a', 'admin', 1]),
    ("UPDATE users SET name=?, -- user's level\n role=? WHERE id=?", ['a', 'admin', 1]),
    ("UPDATE users SET name=?, # user's level\n role=? WHERE id=?", ['a', 'admin', 1]),
    ("UPDATE users SET data = data #> '{a}', role=? WHERE id=?", ['admin', 1]),
])
def test_the_privileged_column_is_read_past_comments_double_quotes_and_backslashes(sql, params):
    assert ("role", "admin") in written_columns(sql, params)


def _checked(body, written):
    inputs = context.collect([], body, [], "/", [])
    inputs.mass_assignment = "log"
    inputs.mass_fields = mass.sent_fields(body)
    return mass.check_document(inputs, written, "mongo")


def test_thousands_of_spellings_of_one_field_are_compared_at_once():
    names = ["r" + format(n, "014b").replace("0", "-").replace("1", "_") + "ole" for n in range(16_384)]
    body = {name: "u" if n % 2 else {"a": n} for n, name in enumerate(names)}
    assert _checked(body, body).detail == "role"
    _quick(lambda: _checked(body, dict.fromkeys(names, "other")))


@pytest.mark.parametrize("sent, written, same", [
    ("admin", "admin", True), ("1", 1, True), ("true", True, True), (1, True, True), (True, "TRUE", True),
    (False, 0, True), ({"a": 1, "b": [2]}, {"b": [2], "a": 1}, True), (["x"], ["x"], True),
    ("admin", "user", False), ("1", False, False), (True, "yes", False), ({"a": 1}, {"a": 2}, False),
    (["x"], "x", False), ("admin", ["admin"], False), ({"a": 1}, {"a": {1}}, False),
])
def test_a_written_value_is_the_sent_one_when_it_is_stored_as_the_same(sent, written, same):
    assert (_checked({"role": sent}, {"role": written}) is not None) is same


@pytest.mark.parametrize("sql", ["UPDATE users SET title = :where, role = :role",
                                 "UPDATE users SET title = @where, role = @role",
                                 "UPDATE users SET title = $where, role = $role",
                                 "UPDATE users SET title = x.where, role = :role FROM x"])
def test_a_parameter_named_like_a_keyword_does_not_end_the_statement(sql):
    assert ("role", "admin") in written_columns(sql, {"where": "x", "role": "admin"})


def test_many_rows_and_many_values_take_no_time():
    inputs = context.RequestInputs(mass_fields=[("role", f"r{n}") for n in range(5000)], mass_assignment="log")
    insert = "INSERT INTO t (n, role) VALUES (?, ?)"
    _quick(lambda: mass.check_sql(inputs, insert, [("u", "member")] * 2000), inputs)
    assert mass.check_sql(inputs, insert, [("u", "member"), ("u", "r9")]).detail == "role"
    inputs = context.RequestInputs(strings=[f"s{n}" for n in range(100_000)])
    _quick(lambda: mongo_guard.check({"$or": [{"a": {"$gt": n}} for n in range(5000)]}, inputs, "mongo"), inputs)
    inputs = context.RequestInputs(strings=[f"a{n}&" for n in range(8000)], mode="monitor")
    _quick(lambda: command_guard.check_cmd_list(["echo", *(f'"{value}"' for value in inputs.strings)], inputs), inputs)
    inputs = context.RequestInputs(strings=['a"&calc'], mode="monitor")
    assert command_guard.check_cmd_list(["echo", 'x a"&calc'], inputs)[0].detail == "quote-breakout"


def test_values_inside_values_take_no_time():
    lists = ["1," * n + "1" for n in range(1, 600)]
    _quick(lambda: _engine.check_sql("SELECT a FROM t WHERE id IN (" + "1," * 2400 + "1)", lists, "postgresql"))
    marks = [")" * n for n in range(1, 700)]
    _quick(lambda: _engine.check_template(")" * 500_000, marks, "jinja"))
    lines = [f"% v{n};" for n in range(20_000)]
    _quick(lambda: _engine.check_template("x " + " ".join(lines), lines, "mako"))
    assert _engine.check_template("x " + " ".join(lines) + "\n " + lines[9], lines, "mako")


def test_the_engine_answers_at_once_whatever_the_shape_and_the_number_of_the_values():
    values = [f"it's;{n}" for n in range(20_000)]
    rows = ",".join("('" + value.replace("'", "''") + "')" for value in values)
    _quick(lambda: _engine.check_sql(f"INSERT INTO t (a) VALUES {rows}", values, "postgresql"))
    assert _engine.check_sql(f"INSERT INTO t (a) VALUES {rows}", values, "postgresql") is None
    assert _engine.check_sql(f"INSERT INTO t (a) VALUES {rows}, ('x') -- ')", [*values, "x') -- "], "postgresql")
    _quick(lambda: _engine.check_shell("echo " + " ".join(values), values, False))
    _quick(lambda: _engine.check_argv(["git", *values, "--output=x"], [*values, "--output=x"]))
    _quick(lambda: _engine.check_path("/srv/app/x.txt", [f"/%41{value}" for value in values]))
    _quick(lambda: _engine.check_template("hi " + " ".join(values), values, "jinja"))
    _quick(lambda: _engine.regex_risk("\\(" * LONG))
    assert _engine.regex_risk("(\\(a+)+")
    nested = {"password": "x"}
    for _ in range(20_000):
        nested = {"variables": nested}
    _quick(lambda: is_login_attempt(nested, []))


def test_text_read_back_is_judged_again_when_there_is_more_of_it() -> None:
    from wiqa import sql_guard, stored
    inputs = context.collect([], None, [], "/a", [("q", "shoes")])
    sql = "SELECT * FROM notes WHERE author = 'x' OR 1=1 -- '"
    stored.absorb(inputs, [{"note": "Today's stock; the dog's item is 'new' and good. " * 4000}])
    _quick(lambda: [sql_guard.check("SELECT * FROM p WHERE id > ?", inputs, "sqlite") for _ in range(100)])
    assert sql_guard.check(sql, inputs, "sqlite") == []  # nothing that was read back stands in it
    stored.absorb(inputs, [{"name": "x' OR 1=1 -- "}])
    assert [f.kind for f in sql_guard.check(sql, inputs, "sqlite")] == ["second-order-injection"]
