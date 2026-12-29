import logging
import os
import sqlite3
import sys

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

mode = os.environ.get('MODE', 'none')
if mode != 'none':
    wiqa_path = os.environ.get('WIQA_PATH')
    if wiqa_path:
        sys.path.insert(0, wiqa_path)
    import wiqa
    from wiqa import WiqaMiddleware
    home = os.path.realpath(wiqa.__file__)
    assert home.startswith(os.path.realpath(wiqa_path)) if wiqa_path else 'site-packages' in home, home

    logging.getLogger('wiqa').setLevel(100)

app = FastAPI()
db = None


def connection():
    global db
    if db is None:
        db = sqlite3.connect(os.environ['DB'], check_same_thread=False)
    return db


if mode != 'none':
    app.add_middleware(WiqaMiddleware, mode='block')


@app.get('/page')
async def page():
    return HTMLResponse('<html><body><h1>shop</h1></body></html>')


@app.post('/order')
async def order(request: Request, n: int = 5):
    body = await request.json()
    out = [
        len(connection().execute(
            'SELECT * FROM p WHERE name = ? OR id = ?',
            (body['name'], body['items'][i % len(body['items'])]['id']),
        ).fetchall())
        for i in range(n)
    ]
    return {'out': out}


@app.post('/attack')
async def attack(request: Request):
    body = await request.json()
    rows = connection().execute(f"SELECT * FROM p WHERE name = '{body['name']}'").fetchall()
    return {'rows': len(rows)}
