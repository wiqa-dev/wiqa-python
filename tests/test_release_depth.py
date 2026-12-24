import io

import pytest
from werkzeug.test import Client

from wiqa import WiqaWSGIMiddleware
from wiqa.context import collect
from wiqa.middleware import _parse


@pytest.mark.parametrize('depth', [600, 100_000])
@pytest.mark.parametrize('source', ['body', 'query', 'form'])
def test_release_10_deep_json_is_oversized(depth, source):
    text = '[' * depth + '0' + ']' * depth
    body, pairs = _parse(text.encode(), True, False) if source == 'body' else (None, [('q', text)])
    inputs = collect(pairs if source == 'query' else [], body, pairs if source == 'form' else [], '/', [])
    assert inputs.overflow == 'too-deep'


@pytest.mark.parametrize('mode', ['monitor', 'block'])
@pytest.mark.parametrize('source', ['body', 'query'])
def test_release_10_wsgi_keeps_monitor_body_and_refuses_block(mode, source):
    raw = ('[' * 100_000 + '0' + ']' * 100_000).encode()
    seen = []

    def app(environ, start):
        seen.append(environ['wsgi.input'].read())
        start('200 OK', [('Content-Type', 'text/plain')])
        return [b'ok']

    client = Client(WiqaWSGIMiddleware(app, mode=mode))
    response = client.post('/', data=raw if source == 'body' else b'', content_type='application/json',
                           query_string={'q': raw.decode()} if source == 'query' else None)
    assert response.status_code == (200 if mode == 'monitor' else 403)
    assert seen == ([raw if source == 'body' else b''] if mode == 'monitor' else [])
