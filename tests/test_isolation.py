"""Hundreds of requests at once: none may be judged by what another one sent, and calls outside a request are never judged.

The attackers all send the same text. Every handler also runs one statement of the app's own that contains that text
and breaks out of its string, as only an attacker's request may be refused for: a clean request answered 403 has been
given an attacker's context, an attacker answered 200 has lost its own.
"""
from __future__ import annotations

import asyncio
import queue
import random
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route

from wiqa import WiqaMiddleware, WiqaWSGIMiddleware, context, install_guards

install_guards()
ATTACK = "x' OR '1'='1"
OWN_SQL = f"select 1 where 'x' = '{ATTACK}'"  # the app's own: only a request that sent ATTACK may be refused for it
REQUESTS = 400
CLIENTS = 32


def is_attacker(n: int) -> bool:
    return n % 3 == 0


def run_sql(text: str) -> list:
    connection = sqlite3.connect(":memory:")
    try:
        return [list(row) for row in connection.execute(text)]
    finally:
        connection.close()


def both(q: str) -> list:
    """The request's own value put into SQL by hand (judged), then the app's constant statement."""
    return [run_sql(f"select 1 where '{q}' = '{q}'"), run_sql(OWN_SQL)]


async def pause() -> None:
    await asyncio.sleep(random.random() / 200)


# ---------- ASGI: tasks, thread pools, executors, a pool of connections ----------

class Pool:
    """Connections made once at start-up (no request), lent to whichever request asks."""

    def __init__(self, size: int = 4) -> None:
        self.free: queue.Queue = queue.Queue()
        for _ in range(size):
            self.free.put(sqlite3.connect(":memory:", check_same_thread=False))

    def run(self, text: str) -> list:
        connection = self.free.get()
        try:
            return [list(row) for row in connection.execute(text)]
        finally:
            self.free.put(connection)


POOL = Pool()
EXECUTOR = ThreadPoolExecutor(8)


def q_of(request) -> str:
    return request.query_params["q"]


async def in_task(request):
    q = q_of(request)
    await pause()
    first = both(q)
    await pause()
    return JSONResponse({"id": request.path_params["n"], "rows": first})


def in_thread(request):  # a plain def: Starlette runs it in its thread pool, with the request's context
    q = q_of(request)
    time.sleep(random.random() / 200)
    return JSONResponse({"id": request.path_params["n"], "rows": both(q)})


async def to_thread(request):
    q = q_of(request)
    await pause()
    rows = await asyncio.to_thread(both, q)  # copies the context into the thread
    return JSONResponse({"id": request.path_params["n"], "rows": rows})


async def gathered(request):
    q = q_of(request)
    parts = await asyncio.gather(*[asyncio.to_thread(run_sql, OWN_SQL) for _ in range(3)], asyncio.sleep(0.001))
    return JSONResponse({"id": request.path_params["n"], "rows": [*parts[:-1], run_sql(f"select 1 where '{q}' = '{q}'")]})


async def pooled(request):
    q = q_of(request)
    await pause()
    return JSONResponse({"id": request.path_params["n"],
                         "rows": [POOL.run(f"select 1 where '{q}' = '{q}'"), await asyncio.to_thread(POOL.run, OWN_SQL)]})


async def streamed(request):
    q = q_of(request)

    async def body():
        yield b"["
        await pause()
        both(q)  # judged while the answer is sent
        yield b"1]"
    return StreamingResponse(body(), media_type="application/json")


async def in_executor(request):
    """run_in_executor does not copy the context: what it runs is outside the request, so it is not judged."""
    await pause()
    rows = await asyncio.get_running_loop().run_in_executor(EXECUTOR, run_sql, OWN_SQL)
    return JSONResponse({"id": request.path_params["n"], "rows": rows, "own": q_of(request)})


class Passing(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        return await call_next(request)


ROUTES = [Route(f"/{name}/{{n:int}}", fn) for name, fn in (
    ("task", in_task), ("thread", in_thread), ("to_thread", to_thread), ("gather", gathered), ("pool", pooled),
    ("stream", streamed), ("executor", in_executor))]


def asgi_app(mode: str, found: list, around: bool = False):
    app = Starlette(routes=ROUTES)
    layers = [Middleware(WiqaMiddleware, mode=mode, on_finding=lambda finding, path: found.append(path))]
    if around:  # the app's own BaseHTTPMiddleware on both sides of wiqa
        layers = [Middleware(Passing), *layers, Middleware(Passing)]
    return Starlette(routes=ROUTES, middleware=layers) if layers else app


async def storm(app, kind: str, clean_value=lambda n: f"clean-{n}"):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        gate = asyncio.Semaphore(CLIENTS * 2)

        async def one(n: int):
            async with gate:
                try:
                    response = await client.get(f"/{kind}/{n}", params={"q": ATTACK if is_attacker(n) else clean_value(n)})
                except context.WiqaBlocked as blocked:  # refused after the answer began: nothing else can be said then
                    response = blocked
                return n, response
        return await asyncio.gather(*[one(n) for n in range(REQUESTS)])


@pytest.mark.parametrize("around", [False, True], ids=["plain", "inside-basehttpmiddleware"])
@pytest.mark.parametrize("kind", ["task", "thread", "to_thread", "gather", "pool"])
def test_a_request_is_judged_by_what_it_sent_and_nothing_else(kind, around):
    found: list[str] = []
    results = asyncio.run(storm(asgi_app("block", found, around), kind))
    for n, response in results:
        if is_attacker(n):
            assert response.status_code == 403 and response.json()["error"] == "blocked_by_wiqa", (kind, n)
        else:
            assert response.status_code == 200, (kind, n, response.text)
            assert response.json()["id"] == n
    attackers = {n for n, _ in results if is_attacker(n)}
    assert {int(path.rsplit("/", 1)[1]) for path in found} == attackers  # no finding was filed under a clean request
    assert context.current() is None


def test_an_answer_made_while_it_is_sent_is_judged_by_its_own_request():
    found: list[str] = []
    results = asyncio.run(storm(asgi_app("block", found), "stream"))
    for n, response in results:
        if is_attacker(n):
            assert isinstance(response, context.WiqaBlocked), n  # the status was on its way: the call is refused instead
        else:
            assert response.status_code == 200 and response.json() == [1], n
    assert {int(path.rsplit("/", 1)[1]) for path in found} == {n for n, _ in results if is_attacker(n)}


def test_what_runs_outside_the_request_is_not_judged_even_when_the_request_sent_the_same_text():
    found: list[str] = []
    results = asyncio.run(storm(asgi_app("block", found), "executor"))
    assert all(response.status_code == 200 for _, response in results)  # the executor's thread has no request
    assert found == []


def test_monitor_mode_answers_every_request_and_reports_only_the_attackers():
    found: list[str] = []
    for kind in ("task", "to_thread"):
        results = asyncio.run(storm(asgi_app("monitor", found), kind))
        assert all(response.status_code == 200 for _, response in results)
    assert len(found) == 2 * len([n for n in range(REQUESTS) if is_attacker(n)])


def test_a_background_thread_that_never_had_a_request_is_never_judged_while_attackers_are_being_refused():
    stop, errors, runs = threading.Event(), [], [0]

    def background():
        while not stop.is_set():
            try:
                run_sql(OWN_SQL)
                runs[0] += 1
            except Exception as error:  # WiqaBlocked or anything else
                errors.append(error)
                return

    worker = threading.Thread(target=background)
    worker.start()
    try:
        results = asyncio.run(storm(asgi_app("block", []), "to_thread"))
    finally:
        stop.set()
        worker.join()
    assert errors == [] and runs[0] > 10
    assert [r.status_code for n, r in results if is_attacker(n)] == [403] * len([n for n in range(REQUESTS) if is_attacker(n)])


def test_one_request_inside_another_task_group_does_not_end_the_context_of_its_neighbours():
    """Many requests start and end at once; each ends only its own context (a reset of another's would raise)."""
    async def many():
        app = asgi_app("block", [])
        return await asyncio.gather(*[storm(app, "task") for _ in range(3)])
    for results in asyncio.run(many()):
        assert {r.status_code for n, r in results if not is_attacker(n)} == {200}
    assert context.current() is None


# ---------- WSGI: threads ----------

def wsgi_app(mode: str, found: list):
    import flask
    app = flask.Flask(__name__)

    @app.get("/work/<int:n>")
    def work(n):
        q = flask.request.args["q"]
        time.sleep(random.random() / 200)
        rows = both(q)
        time.sleep(random.random() / 200)
        rows += [POOL.run(OWN_SQL)]  # a connection made at start-up, used by whichever thread asks
        return flask.jsonify({"id": n, "rows": rows})

    app.wsgi_app = WiqaWSGIMiddleware(app.wsgi_app, mode=mode, on_finding=lambda finding, path: found.append(path))
    return app


def test_threads_each_judged_by_their_own_request():
    from werkzeug.test import Client
    found: list[str] = []
    client = Client(wsgi_app("block", found))

    def one(n):
        response = client.get(f"/work/{n}", query_string={"q": ATTACK if is_attacker(n) else f"clean-{n}"},
                              environ_base={"REMOTE_ADDR": "203.0.113.7"})
        return n, response.status_code, response.get_json(silent=True)

    with ThreadPoolExecutor(CLIENTS) as pool:
        results = list(pool.map(one, range(REQUESTS)))
    for n, status, body in results:
        assert status == (403 if is_attacker(n) else 200), (n, status)
        if not is_attacker(n):
            assert body["id"] == n
    assert {int(path.rsplit("/", 1)[1]) for path in found} == {n for n in range(REQUESTS) if is_attacker(n)}
    assert context.current() is None
    assert run_sql(OWN_SQL) == [[1]]  # this thread: no request, no judgement
