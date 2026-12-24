"""In-process request benchmark. Run with python -m bench.request --help."""
import argparse
import cProfile
import pstats
import math
import gc
import shutil
import tempfile
import timeit
import pathlib
import subprocess
import sys

if "--root" in sys.argv:
    sys.path.insert(0, sys.argv[sys.argv.index("--root") + 1])
import asyncio
import io
import json
import sqlite3
import time

from flask import Flask
from fastapi import FastAPI
from wiqa import WiqaMiddleware, WiqaWSGIMiddleware
from wiqa import _engine, context
from wiqa import wsgi as wsgi_module
from wiqa.core import Engine



def discard(data):
    pass


def start_response(status, headers, exc_info=None):
    return discard


async def send(message):
    pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--iterations', type=int, default=1000)
    parser.add_argument('--rounds', type=int, default=7)
    parser.add_argument('--compare', metavar='DIRECTORY', help='alternate isolated workers using this package and the worktree')
    parser.add_argument('--root', default='.')
    parser.add_argument('--worker', action='store_true')
    parser.add_argument('--profile', metavar='FILE')
    parser.add_argument('--floors', action='store_true')
    parser.add_argument('--app', choices=('wsgi', 'flask', 'asgi', 'fastapi'))
    parser.add_argument('--case', choices=('query', 'json200', 'json10k', 'form', 'db5'))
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
    db.execute("insert into items values ('ordinary')")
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

    async def batch(reverse=False):
        samples = {}
        for name, versions in wrapped.items():
            if args.app and args.app != name:
                continue
            for label, case in cases.items():
                if args.case and args.case != label:
                    continue
                for mode, app in list(versions.items())[::(-1 if reverse else 1)]:
                    run = run_wsgi if name in ('wsgi', 'flask') else run_async
                    start = time.perf_counter_ns()
                    for _ in range(args.iterations):
                        if name in ('wsgi', 'flask'):
                            run(app, case)
                        else:
                            await run(app, case)
                    samples[name + '/' + label + '/' + mode] = (time.perf_counter_ns() - start) / args.iterations / 1000
        return samples

    def floors():
        env = {'REQUEST_METHOD': 'GET', 'SCRIPT_NAME': '', 'PATH_INFO': '/', 'QUERY_STRING': 'q=hello',
               'SERVER_NAME': 'example.test', 'SERVER_PORT': '80', 'SERVER_PROTOCOL': 'HTTP/1.1',
               'HTTP_HOST': 'example.test', 'REMOTE_ADDR': '127.0.0.1', 'CONTENT_TYPE': '',
               'CONTENT_LENGTH': '0', 'wsgi.version': (1, 0), 'wsgi.url_scheme': 'http',
               'wsgi.input': io.BytesIO(), 'wsgi.errors': io.StringIO(), 'wsgi.multithread': False,
               'wsgi.multiprocess': False, 'wsgi.run_once': False, 'bench.db': False}
        inputs = context.RequestInputs()
        engine = Engine(guard_queries=False)
        query = __import__('wiqa.middleware', fromlist=['QueryPairs']).QueryPairs('q=hello')
        def storage():
            token = context.activate(inputs)
            context.deactivate(token)
        operations = {
            'empty Python call': lambda: None,
            'ContextVar set/reset, existing record': storage,
            'snapshot WSGI environ (19 entries)': lambda: wsgi_module._headers(env),
            'snapshot and visit tracked WSGI headers': lambda: list(wsgi_module._headers(env).budget()),
            'parse all WSGI header names for a guarded call': lambda: list(wsgi_module._headers(env).items()),
            'read ASGI headers (two entries)': lambda: asgi_headers(asgi_scope),
            'native scan, one ordinary value (encode/call/decode)': lambda: _engine.call(_engine.OP_SCAN, ['hello']),
            'raw ctypes native call, pre-encoded value': None,
            'capture query context and validate budgets': lambda: context.collect(query, None, [], '/', {'host': 'example.test'}, lazy=True),
            'read/check ordinary response headers and DEBUG': lambda: (
                engine.response_facts([('Content-Type', 'text/plain')], 'http', {}),
                engine.check_settings([], False, None, '/')),
            'JSON decode 200 bytes': lambda: json.loads(cases['json200'][1]),
            'JSON decode 10240 bytes': lambda: json.loads(cases['json10k'][1]),
        }
        from wiqa.middleware import _headers as asgi_headers
        asgi_scope = {"headers": [(b"host", b"example.test"), (b"content-type", b"")]}
        import ctypes
        payload = _engine._encode(['hello'])
        length = ctypes.c_uint32()
        pointer = ctypes.byref(length)
        operations['raw ctypes native call, pre-encoded value'] = lambda: _engine._native(
            _engine.OP_SCAN, payload, len(payload), pointer)
        for name, operation in operations.items():
            samples = timeit.repeat(operation, number=args.iterations, repeat=args.rounds)
            value = min(samples) * 1_000_000 / args.iterations
            print(f'{name}: {math.ceil(value * 1000) / 1000:.3f} us', flush=True)

    async def measure():
        if args.floors:
            floors()
            return
        if args.worker:
            print(json.dumps({"import": sys.modules["wiqa"].__file__}), flush=True)
            for line in sys.stdin:
                if line.startswith('run'):
                    print(json.dumps(await batch('reverse' in line)), flush=True)
            return
        if args.profile:
            await batch()
            profile = cProfile.Profile()
            profile.enable()
            await batch()
            profile.disable()
            profile.dump_stats(args.profile)
            pstats.Stats(profile).strip_dirs().sort_stats('cumtime').print_stats(45)
            return
        processes = {}
        if args.compare:
            for version, root in (('before', args.compare), ('after', '.')):
                command = [sys.executable, str(pathlib.Path(__file__).resolve()), '--worker', '--root',
                           str(pathlib.Path(root).resolve()), '--iterations', str(args.iterations)]
                for option in ('app', 'case'):
                    if getattr(args, option):
                        command += ['--' + option, getattr(args, option)]
                processes[version] = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                imported = json.loads(processes[version].stdout.readline())['import']
                expected = pathlib.Path(root).resolve() / 'wiqa' / '__init__.py'
                if pathlib.Path(imported).resolve() != expected:
                    raise RuntimeError(f'wrong import: {imported}, expected {expected}')
        samples = {}
        try:
            for round_no in range(args.rounds + 1):
                order = list(processes) if processes else ['current']
                if round_no % 2:
                    order.reverse()
                for version in order:
                    if processes:
                        process = processes[version]
                        process.stdin.write('run reverse\n' if round_no % 2 else 'run\n')
                        process.stdin.flush()
                        result = json.loads(process.stdout.readline())
                    else:
                        result = await batch(bool(round_no % 2))
                    if round_no:
                        for key, value in result.items():
                            samples.setdefault(version + '/' + key, []).append(value)
        finally:
            for process in processes.values():
                process.stdin.close()
                process.wait()
        print('Minimum us/request; off is the app with installed hooks but no middleware.')
        print('version app case off monitor block monitor_added block_added')
        for version in processes or ['current']:
            for name in apps:
                for label in cases:
                    keys = [version + '/' + name + '/' + label + '/' + mode for mode in ('off', 'monitor', 'block')]
                    if keys[0] not in samples:
                        continue
                    off, monitor, block = (min(samples[k]) for k in keys)
                    print(f'{version} {name} {label} {off:.3f} {monitor:.3f} {block:.3f} '
                          f'{math.ceil((monitor-off)*1000)/1000:.3f} {math.ceil((block-off)*1000)/1000:.3f}')
        pathlib.Path('bench/samples.json').write_text(json.dumps(samples, indent=2))
    asyncio.run(measure())


if __name__ == '__main__':
    main()
