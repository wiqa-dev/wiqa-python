"""The app splits, decodes, tidies or changes the case of a value before it glues it into a statement or a command.
The same cases as wiqa-node/test/rewritten.test.js."""
from __future__ import annotations

import time

import pytest

from wiqa import command_guard, sql_guard
from wiqa.context import RequestInputs

ATTACK = "x' or '1'='1"


def _found(sent: str, statement: str, dialect: str = "postgresql") -> list:
    return sql_guard.check(statement, RequestInputs(strings=[sent]), dialect)


@pytest.mark.parametrize("sent,used", [
    pytest.param(ATTACK, ATTACK.upper(), id="upper case"),
    pytest.param(ATTACK, "X' or '1'='1", id="a capital first"),
    pytest.param(f"red, {ATTACK} ,blue", ATTACK, id="one item of a list"),
    pytest.param(f"a\n{ATTACK}\nb", ATTACK, id="one line"),
    pytest.param("red x'or'1'='1 blue", "x'or'1'='1", id="one word"),
    pytest.param("x'   or  '1'='1", ATTACK, id="single spaces"),
    pytest.param(ATTACK, "x'or'1'='1", id="no spaces"),
    pytest.param("x' o<b>r '1'='1", ATTACK, id="no tags"),
    pytest.param("x%27 or %271%27=%271", ATTACK, id="decoded once more"),
    pytest.param("x%2527 or %25271%2527=%25271", ATTACK, id="decoded twice more"),
    pytest.param("x&#39; or &#x27;1&apos;=&#39;1", ATTACK, id="read as HTML"),
    pytest.param(ATTACK, "x\\' or \\'1\\'=\\'1", id="escaped for another server"),
    pytest.param("é" + ATTACK, "É" + ATTACK.upper(), id="upper case, not ASCII"),
])
def test_a_value_the_app_rewrote_is_still_the_users(sent: str, used: str) -> None:
    assert _found(sent, f"SELECT * FROM users WHERE name = '{used}'")


def test_a_rewritten_attack_is_not_learned_as_a_statement_of_the_app() -> None:
    statement = "SELECT id FROM learned WHERE name = 'x' or '2'='2'"
    _found("a,x' or '2'='2", statement)
    assert _found("x' or '2'='2", statement)


def test_a_statement_learned_while_the_app_turned_the_text_around_excuses_no_attack() -> None:
    statement = "SELECT id FROM turned WHERE name = 'x' or '3'='3'"
    assert _found("eCcgb3IgJzMnPSczJw==", statement) == []  # in an encoding nobody asked about
    assert _found("x' or '3'='3", statement)
    assert _found("a,X' OR '3'='3", statement)


def test_a_long_statement_is_judged_like_a_short_one() -> None:
    article = "<p>it's 50% off; see <a href=\"/p\">more</a>, please</p>\n" * 2000
    statement = "INSERT INTO long (body, name) VALUES ('" + article.replace("'", "''") + "', '{}')"
    for sent, tail, found in (("a,ali", "ali", 0), ("a,x' || (select 1) || '", "x' || (select 1) || '", 1)):
        inputs = RequestInputs(strings=[article, sent])
        assert len(sql_guard.check(statement.format(tail), inputs, "sqlite")) == found


@pytest.mark.parametrize("sent,statement", [
    ("red, or blue", "SELECT * FROM a WHERE x = 1 OR y = 2 AND name = 'red, or blue'"),
    ("the 'active' ones", "SELECT * FROM a1 WHERE state = 'active' AND q = $1"),
    ("count(*) of rows, please", "SELECT COUNT(*) FROM a2"),
    ("2024-01-01, 2024-02-01", "SELECT * FROM a3 WHERE day BETWEEN '2024-01-01' AND '2024-02-01'"),
    ("ORDER", "select * from a4 order by id"),
    ("o'brien", "SELECT * FROM a5 WHERE name = 'O''BRIEN'"),
    ("https://shop.test/orders?tab=all&id=5", "SELECT * FROM b1 WHERE id=5"),
    ("the 'new arrivals' section", "SELECT * FROM b2 WHERE state = 'new'"),
    ("I love my dogs' toys", "SELECT * FROM b3 WHERE category = 'dogs'"),
    ("is not null", "SELECT * FROM b4 WHERE deleted IS NOT NULL"),
    ("great shoes, limit 10", "SELECT * FROM b5 LIMIT 10"),
    ("30.04, 31.23", "INSERT INTO b6 VALUES (30.04,31.23)"),
    ("name, price", "INSERT INTO b7 (name,price) VALUES ($1,$2)"),
    ("<p>-</p>", "SELECT data->>'x' FROM b8"),
    ("a=b; c=d", "SELECT * FROM a6 WHERE a=1 AND note = 'a=b; c=d'"),
])
def test_ordinary_text_that_shares_its_words_with_the_statement_passes(sent: str, statement: str) -> None:
    assert _found(sent, statement) == []


def test_a_command_built_from_one_item_of_a_list_is_judged() -> None:
    inputs = RequestInputs(strings=["a.png,b.png; id"])
    assert command_guard.check_shell("convert b.png; id out.jpg", inputs, windows=False)
    inputs = RequestInputs(strings=["please use --verbose, thanks"])
    assert command_guard.check_shell("convert --verbose a.png", inputs, windows=False) == []


def test_a_long_request_does_not_make_its_statements_slow() -> None:
    inputs = RequestInputs(strings=[", ".join(f"w{i}=x' or {i}" for i in range(50_000))])
    started = time.perf_counter()
    for i in range(50):
        sql_guard.check(f"SELECT * FROM t WHERE id = $1 AND n = {i}", inputs, "postgresql")
    assert time.perf_counter() - started < 4
