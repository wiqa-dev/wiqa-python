"""A user who types a sign or a word that the app's own statement holds too is not an attacker."""
from wiqa import context, sql_guard


def judged(sql, *sent):
    inputs = context.collect(query_pairs=[("q", value) for value in sent])
    return sql_guard.check(sql, inputs, "sqlite")


def test_text_of_the_apps_own_statement():
    fixed = "SELECT * FROM signs WHERE title = ? AND state = 'open'"
    assert not any(judged(fixed, sign) for sign in "*=,")
    assert judged(fixed, "select * from")  # nobody has seen the statement yet
    assert not judged(fixed, "hello")
    assert not any(judged(fixed, text) for text in ("'", "' ", "n'", "select * from", "= 'open'"))

    built = "SELECT * FROM signs WHERE title = '{}'".format
    assert not judged(built("hello"), "hello")
    for text in ("x' OR '1'='1", "' OR 1=1 --", "x' OR '1'='1"):  # a refused statement is never taken as known
        assert judged(built(text), text)
