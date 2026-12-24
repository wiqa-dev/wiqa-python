"""internal_hosts and html_fields: what the owner declared passes, and nothing beside it."""
from __future__ import annotations

import socket

import pytest

from wiqa import context, ssrf_guard
from wiqa.core import Engine
from wiqa.detect import Finding

HTML = '<iframe src="https://video.test"></iframe>'


def _ssrf(sent: str, host: str, port: int) -> list[Finding]:
    engine = Engine(internal_hosts=["127.0.0.1:9100", "LOCALHOST:9100"])
    inputs = context.collect([("q", sent)], None, [], "/", [])
    engine.prepare(inputs, lambda f: None, "/", None, "r")
    return ssrf_guard.check(host, ssrf_guard._original_getaddrinfo(host, port, type=socket.SOCK_STREAM), inputs)


@pytest.mark.parametrize("sent,host,port,passes", [
    ("127.0.0.1", "127.0.0.1", 9100, True),
    ("127.0.0.1:9100", "127.0.0.1", 9100, True),
    ("localhost:9100", "localhost", 9100, True),
    ("127.0.0.1", "127.0.0.1", 6379, False),
    ("http://127.0.0.1:9100/admin", "127.0.0.1", 9100, False),
    ("127.0.0.1:9100/admin", "127.0.0.1", 9100, False),
    ("x@127.0.0.1:9100", "127.0.0.1", 9100, False),
    ("127.0.0.2:9100", "127.0.0.2", 9100, False),
])
def test_internal_hosts(sent, host, port, passes):
    assert (_ssrf(sent, host, port) == []) is passes


def test_html_fields():
    engine = Engine(html_fields={"/admin/posts/*": ["content", "blocks.html"]})

    def ok(path, body=None, form=(), query=()):
        return engine.scan_request(list(query), body, list(form), path) == []

    assert ok("/admin/posts/7", {"content": HTML})
    assert ok("/admin/posts/7/", {"blocks": [{"html": HTML}, {"html": HTML}]})
    assert ok("/admin/posts/7", form=[("blocks[0][html]", HTML)])
    assert not ok("/admin/posts/7", {"title": HTML})
    assert not ok("/admin/posts", {"content": HTML})
    assert not ok("/admin/posts/7/comments", {"content": HTML})
    assert not ok("/admin/posts/7", query=[("content", HTML)])
    assert not ok("/admin/posts/7", {"content": {"$ne": HTML}})


@pytest.mark.parametrize("options", [{"internal_hosts": ["10.0.0.1"]}, {"internal_hosts": "10.0.0.1:1"},
                                     {"html_fields": {"content": ["x"]}}, {"html_fields": {"/a": "content"}}])
def test_wrong_options_are_refused(options):
    with pytest.raises(ValueError):
        Engine(**options)


@pytest.mark.parametrize("sent,host", [
    ("127.0.0.1/x", "127.0.0.1"), ("x@127.0.0.1", "127.0.0.1"), ("localhost/x", "localhost"),
    ("http://%31%32%37.0.0.1/", "127.0.0.1"), ("http://\u2460\u2461\u2466.0.0.1/", "127.0.0.1"),
    ("127\u30020\u30020\u30021", "127.0.0.1"), ("http://" + "a" * 3_000 + "@127.0.0.1/", "127.0.0.1"),
    ("http://[0:0:0:0:0:0:0:1]/", "::1"),
])
def test_every_spelling_of_an_internal_address_is_seen(sent, host):
    inputs = context.collect([("q", sent)], None, [], "/", [])
    results = [(None, None, None, "", ("::1" if ":" in host else "127.0.0.1", 80))]
    assert ssrf_guard.check(host, results, inputs)


def test_an_international_name_is_matched_however_the_client_writes_it():
    inputs = context.collect([("q", "http://\u0645\u0648\u0642\u0639.example/")], None, [], "/", [])
    ascii_name = "\u0645\u0648\u0642\u0639.example".encode("idna").decode()
    assert ssrf_guard.check(ascii_name, [(None, None, None, "", ("10.0.0.1", 80))], inputs)
