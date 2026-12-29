"""A secret in a link is not written to the log. The same cases as in the Node and PHP packages."""
import logging

import pytest

from wiqa.core import Engine
from wiqa.detect import Finding
from wiqa.logged_path import hider

CASES = [
    ("/reset-password/aB3xY9kLm2", "/reset-password/***"),
    ("/password/reset/MQ/c5-abcdef/", "/password/reset/***/***/"),
    ("/email/verify/5/0a1b2c", "/email/verify/***/***"),
    ("/verifyEmail/xyz", "/verifyEmail/***"),
    ("/invite/accept", "/invite/***"),
    ("/api/v1/tokens/77", "/api/v1/tokens/***"),
    ("/magic-link/abc", "/magic-link/***"),
    ("/d/5f3a9c2e7b1d4f6a8c0e", "/d/***"),
    ("/d/7c9e6679-7425-40de-944b-e07fc1f90ae7", "/d/***"),
    ("/d/aB3-xY9k2Lm_q7Rs-1", "/d/***"),
    ("/d/aB3k9xYz-aB3k9xYz-1.pdf", "/d/***"),
    ("/s/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjEyfQ.x", "/s/***"),
    ("/", "/"),
    ("/orders/1234567890", "/orders/1234567890"),
    ("/users/42/edit", "/users/42/edit"),
    ("/products/iphone-15-pro-max-256gb", "/products/iphone-15-pro-max-256gb"),
    ("/blog/2026/12/29/best-coffee-machines-of-2026", "/blog/2026/12/29/best-coffee-machines-of-2026"),
    ("/posts/%D9%82%D9%87%D9%88%D8%A9-%D8%B9%D8%B1%D8%A8%D9%8A%D8%A9", "/posts/%D9%82%D9%87%D9%88%D8%A9-%D8%B9%D8%B1%D8%A8%D9%8A%D8%A9"),
    ("/منتجات/قهوة-عربية-محمصة-250", "/منتجات/قهوة-عربية-محمصة-250"),
    ("/preset/list", "/preset/list"),
    ("/tokenizer/docs", "/tokenizer/docs"),
    ("/d/a1b2c3d4xxxxxx😀", "/d/a1b2c3d4xxxxxx😀"),
    ("/files/../../etc/passwd", "/files/../../etc/passwd"),
]
SECRET = "aB3xY9kLm2"


@pytest.mark.parametrize(("sent", "logged"), CASES)
def test_secrets_are_hidden_and_ordinary_parts_stay(sent, logged):
    assert hider()(sent) == logged


def test_paths_that_are_named():
    assert hider(["/share/*"])("/share/summer") == "/share/***"
    assert hider(["/share/*"])("/share/summer/photos") == "/share/summer/photos"
    assert len(hider()("/" + "x" * 2000)) == 300
    for wrong in ("/share/*", ["share"], [1]):
        with pytest.raises(ValueError, match="hide_paths looks like"):
            hider(wrong)


def test_neither_the_log_nor_the_events_file_holds_the_secret(tmp_path, caplog):
    told = []
    events = tmp_path / "events.jsonl"
    engine = Engine("block", events_file=str(events), guard_queries=False, on_finding=lambda _, at: told.append(at))
    at = f"/reset/{SECRET}"
    with caplog.at_level(logging.WARNING, logger="wiqa"):
        engine.report(Finding("sql-injection", "body.q", "union"), at, "203.0.113.5", "r")
        engine.report(Finding("error-leak", at, "stack-trace"), at, "203.0.113.5", "r")
        engine._log_event(Finding("misconfig", at, "debug"), at, "203.0.113.5", "r")
    assert len(caplog.records) == 3
    assert SECRET not in caplog.text and SECRET not in events.read_text(encoding="utf-8")
    assert "/reset/*** " in caplog.text and "/reset/***" in events.read_text(encoding="utf-8")
    assert told == [at, at, at]  # the app's own function gets the real one
