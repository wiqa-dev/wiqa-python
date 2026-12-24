"""In-process request benchmark. Run with python -m bench.request --help."""
import argparse
import asyncio
import io
import json
import sqlite3
import time

from flask import Flask
from fastapi import FastAPI
from wiqa import WiqaMiddleware, WiqaWSGIMiddleware
from wiqa import detect


def previous_value_findings(value, location):
    found = []
    if not any(c.isspace() for c in value) and detect.regex_risk(value):
        found.append(detect.Finding('regex-dos', location, 'nested-quantifier'))
    if detect.xss_risk(value):
        found.append(detect.Finding('xss', location, 'script-markup'))
    return found


def start_response(status, headers, exc_info=None):
    return lambda data: None


async def send(message):
    pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--iterations', type=int, default=1000)
    parser.add_argument('--rounds', type=int, default=7)
    parser.add_argument('--compare', action='store_true', help='alternate original and current value scanning')
    args = parser.parse_args()

    def work(database):
        if database:
            for _ in range(5):
                db.execute('select value from items').fetchall()

    def wsgi(environ, start):
        work(environ['bench.db'])
        start('200 OK', [('Content-Type', 'text/plain')])
        return [b'ok']

    flask = Flask(__name__)
    @flask.route('/', methods=['GET', 'POST'])
    def flask_endpoint():
        from flask import request
        work(request.environ['bench.db'])
        return 'ok'

    async def asgi(scope, receive, send):
        work(scope['bench.db'])
        await send({'type': 'http.response.start', 'status': 200, 'headers': [(b'content-type', b'text/plain')]})
        await send({'type': 'http.response.body', 'body': b'ok'})

    fastapi = FastAPI()
    @fastapi.api_route('/', methods=['GET', 'POST'])
    async def fastapi_endpoint(request: __import__('starlette.requests', fromlist=['Request']).Request):
        work(request.scope['bench.db'])
        return 'ok'

    apps = {'wsgi': wsgi, 'flask': flask.wsgi_app, 'asgi': asgi, 'fastapi': fastapi}
    wrapped = {name: {'off': app, **{mode: (WiqaWSGIMiddleware(app, mode=mode) if name in ('wsgi', 'flask')
               else WiqaMiddleware(app, mode=mode)) for mode in ('monitor', 'block')}} for name, app in apps.items()}
    db = sqlite3.connect(':memory:')
    db.execute('create table items (value text)')
    cases = {'query': ('GET', b'', '', False),
             'json200': ('POST', json.dumps({'text': 'a' * 189}, separators=(',', ':')).encode(), 'application/json', False),
             'json10k': ('POST', json.dumps({'text': 'a' * 10229}, separators=(',', ':')).encode(), 'application/json', False),
             'form': ('POST', b'name=ordinary&city=Cairo', 'application/x-www-form-urlencoded', False),
             'db5': ('GET', b'', '', True)}

    async def run_async(app, case):
        method, body, content_type, database = case
        scope = {'type': 'http', 'asgi': {'version': '3.0'}, 'http_version': '1.1', 'method': method,
                 'scheme': 'http', 'path': '/', 'raw_path': b'/', 'query_string': b'q=hello',
                 'headers': [(b'host', b'example.test'), (b'content-type', content_type.encode())],
                 'client': ('127.0.0.1', 1234), 'server': ('example.test', 80), 'bench.db': database}
        async def receive():
            return {'type': 'http.request', 'body': body, 'more_body': False}
        await app(scope, receive, send)

    def run_wsgi(app, case):
        method, body, content_type, database = case
        env = {'REQUEST_METHOD': method, 'SCRIPT_NAME': '', 'PATH_INFO': '/', 'QUERY_STRING': 'q=hello',
               'SERVER_NAME': 'example.test', 'SERVER_PORT': '80', 'SERVER_PROTOCOL': 'HTTP/1.1',
               'HTTP_HOST': 'example.test', 'REMOTE_ADDR': '127.0.0.1', 'CONTENT_TYPE': content_type,
               'CONTENT_LENGTH': str(len(body)), 'wsgi.version': (1, 0), 'wsgi.url_scheme': 'http',
               'wsgi.input': io.BytesIO(body), 'wsgi.errors': io.StringIO(), 'wsgi.multithread': False,
               'wsgi.multiprocess': False, 'wsgi.run_once': False, 'bench.db': database}
        result = app(env, start_response)
        try:
            for _ in result:
                pass
        finally:
            if hasattr(result, 'close'):
                result.close()

    async def measure():
        current_value_findings = detect._value_findings
        print('Times are minimum microseconds/request, including harness. Added = mode minimum - off minimum.')
        print('app case version off monitor block monitor_added block_added')
        for name, versions in wrapped.items():
            for label, case in cases.items():
                revisions = ('before', 'after') if args.compare else ('current',)
                samples = {(revision, mode): [] for revision in revisions for mode in versions}
                for round_no in range(args.rounds):
                    order = [(revision, mode) for revision in revisions for mode in versions]
                    if round_no % 2:
                        order.reverse()
                    for revision, mode in order:
                        detect._value_findings = previous_value_findings if revision == 'before' else current_value_findings
                        app = versions[mode]
                        start = time.perf_counter_ns()
                        for _ in range(args.iterations):
                            if name in ('wsgi', 'flask'):
                                run_wsgi(app, case)
                            else:
                                await run_async(app, case)
                        samples[revision, mode].append((time.perf_counter_ns() - start) / args.iterations / 1000)
                for revision in revisions:
                    off, monitor, block = (min(samples[revision, m]) for m in ('off', 'monitor', 'block'))
                    print(f'{name} {label} {revision} {off:.3f} {monitor:.3f} {block:.3f} {monitor-off:.3f} {block-off:.3f}', flush=True)
    asyncio.run(measure())


if __name__ == '__main__':
    main()

