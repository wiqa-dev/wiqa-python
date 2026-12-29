# one order through the ASGI app in memory: py pyphase.py <library|none> [profile]; the difference to none is wiqa's
import asyncio, json, os, sys, time, sqlite3, importlib.util
lib = sys.argv[1]
os.environ['DB'] = db = sys.argv[2]
if not os.path.exists(db):
    c = sqlite3.connect(db); c.executescript('CREATE TABLE p (id INTEGER PRIMARY KEY,name TEXT,note TEXT); CREATE INDEX n ON p(name);')
    c.executemany('INSERT INTO p VALUES (?,?,?)', [(i, f'منتج رقم {i}', 'x') for i in range(1, 2001)]); c.commit()
os.environ['MODE'] = 'none' if lib == 'none' else 'new'
if lib != 'none': os.environ['WIQA_PATH'] = lib
spec = importlib.util.spec_from_file_location('app', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'py.py')); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
BODY = json.dumps({"name": "منتج رقم 7", "phone": "0100", "address": "شارع التحرير، الدور 3", "note": "من فضلك 'بسرعة'", "items": [{"id": 3, "qty": 2}, {"id": 9, "qty": 1}]}, ensure_ascii=False).encode()
def scope(path, method, q=b''):
    return {'type': 'http', 'asgi': {'version': '3.0'}, 'http_version': '1.1', 'method': method, 'path': path, 'raw_path': path.encode(), 'query_string': q, 'root_path': '', 'scheme': 'http',
            'headers': [(b'host', b'127.0.0.1:1'), (b'content-type', b'application/json'), (b'content-length', str(len(BODY)).encode()), (b'user-agent', b'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36')], 'client': ('127.0.0.1', 5), 'server': ('127.0.0.1', 1), 'state': {}}
async def one(path, method, q=b''):
    sent = [{'type': 'http.request', 'body': BODY if method == 'POST' else b'', 'more_body': False}]
    async def receive(): return sent.pop() if sent else {'type': 'http.disconnect'}
    got = []
    async def send(x): got.append(x)
    await m.app(scope(path, method, q), receive, send)
    assert got[0]['status'] == 200, got
async def main(n):
    for name, args in (('order', ('/order', 'POST', b'n=5')), ('page', ('/page', 'GET'))):
        t = []
        for i in range(n):
            a = time.perf_counter_ns(); await one(*args); t.append(time.perf_counter_ns() - a)
        t = sorted(t[n // 5:]); print(f'{name} {t[len(t) // 2] / 1000:.1f} us', end='  ')
    print()
if len(sys.argv) > 3:
    import cProfile, pstats
    asyncio.run(main(200)); p = cProfile.Profile(); p.enable(); asyncio.run(main(2000)); p.disable(); s = pstats.Stats(p); s.sort_stats('tottime').print_stats(45)
else: asyncio.run(main(2500))
