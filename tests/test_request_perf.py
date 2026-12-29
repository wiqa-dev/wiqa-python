"""Proofs for request fast paths. Payloads are inspected, never executed."""
import base64
import html
import io
import json
import random
import string
from urllib.parse import parse_qsl, quote

import pytest

from wiqa import _engine, context, detect
from wiqa.core import Engine, RequestState
from wiqa.middleware import WiqaMiddleware, _parse, parse_pairs
from wiqa.wsgi import WiqaWSGIMiddleware


def test_safe_alphabet_and_encodings_against_every_request_check():
    rng = random.Random(7903)
    alphabet = ''.join(c for c in string.printable if c not in '($<:&%')
    for _ in range(4000):
        value = ''.join(rng.choices(alphabet, k=rng.randrange(100)))
        assert detect.REQUEST_MARKERS.search(value) is None
        for encoded in (value, quote(value, safe=''), html.escape(value),
                        base64.b64encode(value.encode()).decode()):
            assert not _engine.regex_risk(encoded)
            assert not _engine.xss_risk(encoded)
            assert detect.scan_query([('q', encoded)]) == []
            assert detect.scan_form([('q', encoded)]) == []
            assert detect.scan_json({'q': encoded}) == []


def test_pair_parser_matches_standard_library():
    rng = random.Random(127)
    for _ in range(6000):
        raw = ''.join(rng.choices(string.ascii_letters + '=&+% \t\r\n', k=rng.randrange(120)))
        assert parse_pairs(raw) == parse_qsl(raw, keep_blank_values=True)


def test_all_request_values_share_one_native_call(monkeypatch):
    calls = []
    original = _engine.call

    def call(op, args):
        calls.append(op)
        return original(op, args)

    monkeypatch.setattr(_engine, 'call', call)
    result = detect.scan_request([('q', '(a+)+')], {'field': '<script>'}, [('f', '<iframe>')])
    assert [f.kind for f in result] == ['regex-dos', 'xss', 'xss']
    assert [f.location for f in result] == ['query.q', 'body.field', 'body.f']
    assert calls == [_engine.OP_SCAN]


def test_json_precheck_matches_unconditionally_scanned_json():
    rng = random.Random(278)
    engine = Engine(guard_queries=False)
    for _ in range(4000):
        value = ''.join(rng.choices(string.ascii_letters + string.digits + ' _.,/+-', k=rng.randrange(100)))
        raw = json.dumps({'text': value, 'nested': [123, {'name': value}]}).encode()
        state = RequestState(engine, '/', None)
        body, form = _parse(raw, True, False, state)
        assert state.safe_body
        assert detect.scan_request([], body, form, safe_body=True) == detect.scan_json(body)


@pytest.mark.parametrize('value', ['<script>', '(a+)+', 'javascript:x', '&#60;script>', '%3Cscript>', '$ne'])
def test_json_precheck_never_accepts_markers_or_escapes(value):
    state = RequestState(Engine(guard_queries=False), '/', None)
    _parse(json.dumps({'text': value}).encode(), True, False, state)
    assert not state.safe_body
    _parse(json.dumps({'text': value}, ensure_ascii=True).replace('a', '\\u0061').encode(), True, False, state)
    assert not state.safe_body


def test_lazy_groups_equal_eager_collection():
    args = ([('order_id', '02001'), ('q', 'ordinary')], {'text': 'a' * 189, 'password': 'secret'},
            [('city', 'Cairo')], '/orders/2001', [(b'host', b'example.test')])
    lazy = context.collect(*args, lazy=True)
    eager = context.collect(*args)
    assert lazy._ready == 0
    assert lazy.secrets == eager.secrets
    assert lazy._ready == 4
    assert lazy.id_values == eager.id_values
    assert lazy._ready == 6
    for name in ('strings', 'operator_values', 'cookies', 'header_values', 'own_hosts', 'own_host', 'mass_pairs'):
        assert getattr(lazy, name) == getattr(eager, name)


@pytest.mark.parametrize('kind', ['depth', 'operators', 'chars', 'base64', 'json'])
def test_collection_limits_are_decided_before_the_app(kind, monkeypatch):
    monkeypatch.setattr(context, 'MAX_TOTAL_CHARS', 300)
    monkeypatch.setattr(context, 'MAX_OPERATOR_VALUES', 3)
    monkeypatch.setattr(context, 'MAX_DEPTH', 4)
    body = None
    value = 'ordinary'
    if kind == 'depth':
        body = [[[[[['ordinary']]]]]]
    elif kind == 'operators':
        body = [{'$ne': ''} for _ in range(5)]
    elif kind == 'chars':
        value = 'a' * 301
    elif kind == 'base64':
        value = base64.b64encode(json.dumps([{'$ne': ''} for _ in range(5)]).encode()).decode()
    else:
        value = json.dumps([{'$ne': ''} for _ in range(5)])
    args = ([('q', value)], body, [], '/', [])
    assert context.collect(*args, lazy=True).overflow == context.collect(*args).overflow
    assert context.collect(*args, lazy=True).overflow


def test_extra_base64_padding_keeps_the_original_decoding():
    for value in ('YWJjZGVm=', 'YWJjZGVm==', 'eyIkbmUiOiIifQ=='):
        args = ([('q', value)], None, [], '/', [])
        assert context.collect(*args, lazy=True).strings == context.collect(*args).strings


def test_deferred_fault_is_harmless_in_monitor(monkeypatch):
    inputs = context.collect([('q', 'hello')], None, [], '/', [], lazy=True)

    def fail(*args, **kwargs):
        raise RuntimeError('test fault')

    monkeypatch.setattr(context, '_collect_all', fail)
    assert inputs.strings == []
    inputs = context.collect([('q', 'hello')], None, [], '/', [], lazy=True)
    inputs.mode = 'block'
    with pytest.raises(RuntimeError):
        _ = inputs.strings


def test_wsgi_snapshots_survive_app_mutations():
    def app(env, start):
        env['QUERY_STRING'] = 'q=replaced'
        env['HTTP_X_TENANT'] = 'replaced'
        env['wsgi.input'] = io.BytesIO(b'replaced')
        inputs = context.current()
        assert 'original' in inputs.strings
        assert 'before' in inputs.strings
        assert 'a' * 189 in inputs.strings
        start('200 OK', [('Content-Type', 'text/plain')])
        return [b'ok']

    body = json.dumps({'text': 'a' * 189}).encode()
    env = {'QUERY_STRING': 'q=original', 'PATH_INFO': '/', 'REQUEST_METHOD': 'POST',
           'HTTP_X_TENANT': 'before', 'CONTENT_TYPE': 'application/json',
           'CONTENT_LENGTH': str(len(body)), 'wsgi.input': io.BytesIO(body)}
    assert list(WiqaWSGIMiddleware(app)(env, lambda *args: None)) == [b'ok']


@pytest.mark.asyncio
async def test_asgi_header_snapshot_survives_app_mutation():
    async def app(scope, receive, send):
        scope['headers'].clear()
        assert 'before' in context.current().strings
        await send({'type': 'http.response.start', 'status': 200, 'headers': []})
        await send({'type': 'http.response.body', 'body': b'ok'})

    async def receive():
        return {'type': 'http.request', 'body': b''}

    async def send(message):
        pass

    await WiqaMiddleware(app)({'type': 'http', 'method': 'GET', 'path': '/',
                               'headers': [(b'x-tenant', b'before')]}, receive, send)


def test_threads_of_one_request_never_see_it_half_read():
    import threading
    from wiqa import context
    pairs = [("q", "x' OR 1=1 --"), ("user_id", "42"), ("password", "secret-1"), ("role", "admin")]
    pairs += [(f"k{i}", f"value {i}") for i in range(300)]
    names = ("strings", "id_values", "secrets", "own_hosts", "mass_pairs", "mass_fields", "cookies", "stored")
    whole = context.collect(pairs, None, [], "/a", [("host", "shop.example"), ("cookie", "a=b")])
    for name in names:
        for _ in range(20):
            inputs = context.collect(pairs, None, [], "/a", [("host", "shop.example"), ("cookie", "a=b")], lazy=True)
            assert type(inputs).__name__ == "_LazyInputs"
            start, seen = threading.Barrier(4), []

            def read():
                start.wait()
                value = getattr(inputs, name)
                seen.append((id(value), len(value)))
            threads = [threading.Thread(target=read) for _ in range(4)]
            [t.start() for t in threads]
            [t.join() for t in threads]
            assert set(seen) == {(seen[0][0], len(getattr(whole, name)))}, name


def test_a_part_that_failed_to_be_read_fails_again_in_block_mode(monkeypatch):
    import pytest
    from wiqa import context

    def broken(*args, **kwargs):
        raise RuntimeError("broken")
    for mode in ("block", "monitor"):
        inputs = context.collect([("q", "hello")], None, [], "/", [], lazy=True)
        inputs.mode = mode
        monkeypatch.setattr(context, "_collect_all", broken)
        for _ in range(2):
            if mode == "block":
                with pytest.raises(RuntimeError):
                    inputs.strings
            else:
                assert inputs.strings == []
        monkeypatch.undo()


def test_a_small_body_does_not_take_hundreds_of_megabytes():
    import tracemalloc
    from wiqa import detect, middleware
    body = {"k" * 50_000: ["\":\""] * 4_000}
    ones = b"[" + b"1," * 400_000 + b"1]"
    tracemalloc.start()
    try:
        detect.scan_json(body)
        detect.scan_request([], body, [])
        assert middleware._is_safe_json(ones)
        assert tracemalloc.get_traced_memory()[1] < 20_000_000
    finally:
        tracemalloc.stop()


def test_a_json_body_is_called_safe_as_one_pattern_would():
    import random
    import re
    from wiqa import middleware
    whole = re.compile(rb'(?:[^"\\($<&%]|"[^"\\($<:&%\x00]*")*\Z')
    rng = random.Random(5)
    parts = [b'"', b'"', b":", b"a", b"1", b",", b"{", b"}", b" ", b"<", b"\\", b"\xd9", b'"ab"', b'"a":']
    for _ in range(20_000):
        raw = b"".join(rng.choices(parts, k=rng.randint(0, 12)))
        assert middleware._is_safe_json(raw) == (whole.fullmatch(raw) is not None), raw
    assert middleware._is_safe_json(b'"a":1,' * 5_000) and not middleware._is_safe_json(b'"a":1,' * 5_000 + b'"a:b"')


def test_a_body_that_is_not_walked_holds_nothing_that_a_walk_finds():
    rng = random.Random(9)
    words = ["a", "محمد", "'", ";", "<b>", "$ne", "a[$gt]", "(a+)+", "javascript:x", "&#60;", "%3C", "\\", '"', "?", "[", "{", "\x01", " ", "\u3c3c", "\u2424", "\ufb1d"]

    def made(depth=0):
        kind = rng.random()
        if depth > 3 or kind < .5:
            return rng.choice(["".join(rng.choices(words, k=rng.randint(0, 3))), 5, None, True])
        if kind < .7:
            return [made(depth + 1) for _ in range(rng.randint(0, 3))]
        return {"".join(rng.choices(words, k=rng.randint(0, 2))): made(depth + 1) for _ in range(rng.randint(0, 3))}

    skipped = 0
    for _ in range(20_000):
        raw = json.dumps(made(), ensure_ascii=rng.random() < .2).encode(rng.choice(["utf-8", "utf-8", "utf-8", "utf-16", "utf-16-le", "utf-16-be", "utf-32"]))
        state = RequestState(Engine(guard_queries=False), '/', None) if not skipped else state
        state.safe_body = state.flat_body = False
        body, form = _parse(raw, True, False, state)
        if state.flat_body:
            skipped += 1
            assert detect.scan_json(body) == [], raw
    assert skipped > 4_000
    for depth in (detect.MAX_DEPTH - 1, detect.MAX_DEPTH + 1):
        body, form = _parse(b"[" * depth + b"]" * depth, True, False, state)
        assert detect.scan_request([], body, form, True, state.safe_body, state.flat_body) == detect.scan_json(body)
