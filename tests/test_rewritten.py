"""The app splits, decodes, tidies or changes the case of a value before it glues it into a statement or a command.
The same cases as wiqa-node/test/rewritten.test.js."""
from __future__ import annotations

import time

import pytest

from wiqa import command_guard, context, sql_guard, stored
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
    pytest.param("\u0623\u062d\u0645\u062f' or '1'='1", "\u0627\u062d\u0645\u062f' or '1'='1", id="another alef"),
    pytest.param("x' or '\u0623\u0649\u0629'='\u0627", "x' or '\u0627\u064a\u0647'='\u0627", id="other Arabic letters in the attack too"),
    pytest.param("\u0645\u064f\u062d' or '\u0645\u064f'='\u0645", "\u0645\u062d' or '\u0645'='\u0645", id="no Arabic vowels"),
    pytest.param("x' or \u0661=\u0661", "x' or 1=1", id="Arabic digits as Latin ones"),
    pytest.param("x\uff07 or \uff11=1", "x' or 1=1", id="full width signs as usual ones"),
    pytest.param("x\u2019 or 1=1", "x' or 1=1", id="a curly quote as a straight one"),
    pytest.param("jos\u00e9' or '\u00e9'='e", "jose' or 'e'='e", id="no accents"),
    pytest.param("a.b_c' or 1=1", "a b c' or 1=1", id="another name before it"),
    pytest.param("0100' or 1=1", "100' or 1=1", id="no zeros in front"),
    pytest.param("x' or 1=1 or 'abc'='abcdefgh", "x' or 1=1 or 'abc'='", id="cut at a length"),
    pytest.param("x' or 1=1 -- and more", "x' or 1=1 -- an", id="cut after a comment"),
    pytest.param(" -- 1=1 ro 'x", "x' or 1=1 -- ", id="turned around"),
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


def test_a_statement_judged_a_moment_ago_is_judged_again_when_more_was_sent_or_read_back():
    attack = "' OR 1=1 --"
    sql = f"SELECT * FROM moments WHERE name = '{attack}'"

    def fresh():
        inputs = context.collect([("q", "shoes")], None, [], "/", [], lazy=True)
        assert sql_guard.check(sql, inputs, "sqlite") == []
        assert sql_guard.check(sql, inputs, "sqlite") == []
        return inputs

    late = fresh()
    late.add_form([("name", attack)])
    assert sql_guard.check(sql, late, "sqlite")
    pushed = fresh()
    pushed.strings.append(attack)
    assert sql_guard.check(sql, pushed, "sqlite")
    read = fresh()
    stored.absorb(read, [(attack,)])
    assert sql_guard.check(sql, read, "sqlite")


def test_a_statement_that_passed_is_let_through_without_reading_the_request_only_when_nothing_can_stand_in_it():
    sql = "SELECT * FROM unread WHERE name = '' OR '1'='1' AND id = ?"
    headers = [(b"user-agent", b"Mozilla/5.0 (X; Y)")]

    def request(value):
        inputs = context.collect([("q", value)], None, [], "/", headers, lazy=True)
        inputs.mode = "block"
        return inputs

    first = request("shoes")
    assert sql_guard.check(sql, first, "sqlite") == [] and first._ready & 1
    again = request("shoes")
    assert sql_guard.check(sql, again, "sqlite") == [] and not again._ready & 1  # nobody read it
    stored.absorb(again, [("' OR '1'='1",)])
    assert [f.kind for f in sql_guard.check(sql, again, "sqlite")] == ["second-order-injection"]
    for value in ("' OR '1'='1", "JyBPUiAnMSc9JzE=", "%27 OR '1'='1", '{"a": "\' OR \'1\'=\'1"}', "1'='1' RO '"):
        assert sql_guard.check(sql, request(value), "sqlite"), value


def test_a_short_base64_value_is_read_at_once():
    assert type(context.collect([("a", "JyRuZQ==")], None, [], "/", [], lazy=True)) is context.RequestInputs


def test_a_statement_with_too_many_places_for_an_attack_is_always_judged(monkeypatch):
    from wiqa import _engine
    monkeypatch.setattr(_engine, "_cores", lambda sql: ("",))
    assert _engine.may_be_rewritten("SELECT 1", lambda: "")


def test_a_body_is_refused_at_the_door_at_the_very_same_depth_when_it_is_read_late():
    for depth in range(context.MAX_DEPTH - 2, context.MAX_DEPTH + 3):
        for make in (lambda v: {"a": v}, lambda v: [v]):
            body = "x"
            for _ in range(depth):
                body = make(body)
            whole = context.collect([], body, [], "/", [])
            assert context.collect([], body, [], "/", [], lazy=True).overflow == whole.overflow, depth


def test_rows_looked_at_together_keep_what_rows_looked_at_one_by_one_keep():
    import random
    dice = random.Random(5)
    words = ["a", "ab", "union", "UNION", "unions", "reunion", "(", "select", " select", "( select", "-", "--", "/", "*", "/*", "'", "x'y", "محمد", "", None, 5, b"'", 1.5, "#1", "&", "a\0b"]
    for _ in range(3000):
        rows = [tuple("".join(filter(lambda w: isinstance(w, str), dice.choices(words, k=2))) if dice.random() < .4 else dice.choice(words)
                      for _ in range(3)) for _ in range(dice.randint(0, 4))]
        together, apart = RequestInputs(), RequestInputs()
        stored.absorb(together, rows)
        for row in rows:
            stored.absorb(apart, row)
        assert list(together.stored) == list(apart.stored), rows


@pytest.mark.parametrize("padding", ["\x1c" * 5000, "\x1f" * 4100, "\x1c", "\u212a" * 1500 + " ", "\u3000" * 2000])
def test_padding_that_strip_takes_off_does_not_hide_a_text_read_backwards(padding):
    payload = "0 union select name from pad where note<>'zq'"
    sql = f"select * from pad where id = {payload}"
    plain = context.collect([("q", "shoes")], None, [], "/", [], lazy=True)
    assert sql_guard.check(sql, plain, "sqlite") == []  # the app's own statement
    inputs = context.collect([("q", padding + payload[::-1])], None, [], "/", [], lazy=True)
    whole = context.collect([("q", padding + payload[::-1])], None, [], "/", [])
    inputs.mode = whole.mode = "block"
    assert bool(sql_guard.check(sql, whole, "sqlite")) == bool(sql_guard.check(sql, inputs, "sqlite"))

def test_the_fast_look_at_a_stored_text_answers_as_the_pattern_does():
    import random
    dice = random.Random(8)
    words = ["un", "ion", "UN", "Ion", "union", "\u0131on", "\u0130ON", "sel", "ect", "\u017felect", "select", "(", " ", "\n", "-", "--", "/", "*", "'", '"', "`", ";", "|", "&", "$", "<", ">", "#", "محمد", "a", "_", "1"]
    for _ in range(60_000):
        text = "".join(dice.choices(words, k=dice.randint(0, 6)))
        assert stored.risky(text) == (stored.RISKY.search(text) is not None), text

def test_the_texts_the_engine_is_not_sent_are_nothing_in_the_essence():
    from wiqa import _engine
    for text in ("name", "Order", "UNION", "0100", "a1", "null", "x", "7", "sleep", "ordering"):
        assert _engine.essence([text]).strip("\x00\x01\n") == _engine.call(_engine.OP_ESSENCE, [text]).strip("\x00\x01\n"), text
    assert _engine.essence_kept(["x' or 1=1", "name"]) == _engine.essence(["x' or 1=1"])
    assert "union" in _engine.essence(["name", "UNION"])
