"""A connection a client kept open is judged when a request takes it: nothing connects, so nothing else would see it."""
import asyncio
import http.client
import http.server
import socket
import threading

import pytest

from wiqa import context, ssrf_guard


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


@pytest.fixture
def port():
    ssrf_guard.install()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def _internal(host, port, *args, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]


def _inputs(text, internal=()):
    inputs = context.collect([("url", text)], None, [], "/", [])
    inputs.mode = "block"
    inputs.internal_hosts = frozenset(internal)
    return inputs


def _during(text, call, internal=()):
    token = context.activate(_inputs(text, internal))
    try:
        return call()
    finally:
        context.deactivate(token)


def _judged(get, port, host="127.0.0.1"):
    """get() uses one client. Open its connection, then ask again from requests."""
    get()
    with pytest.raises(context.WiqaBlocked):
        _during(host, get)
    get()
    _during("shop.example", get)  # a host the user did not name
    _during(f"{host}:{port}", get, {(host, port)})  # one the owner declared


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
def test_requests(port, host):
    session = pytest.importorskip("requests").Session()
    session.trust_env = False
    _judged(lambda: session.get(f"http://{host}:{port}/").raise_for_status(), port, host)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
def test_urllib3(port, host):
    pool = pytest.importorskip("urllib3").PoolManager()
    _judged(lambda: pool.request("GET", f"http://{host}:{port}/", retries=False), port, host)


def test_http_client(port):
    connection = http.client.HTTPConnection("127.0.0.1", port)

    def get():
        connection.request("GET", "/")
        assert connection.getresponse().read() == b"ok"
    _judged(get, port)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
def test_httpx(port, host):
    client = pytest.importorskip("httpx").Client(trust_env=False)
    _judged(lambda: client.get(f"http://{host}:{port}/").raise_for_status(), port, host)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
@pytest.mark.parametrize("library", ["httpx", "aiohttp"])
def test_async_clients(port, host, library):
    module = pytest.importorskip(library)
    address = f"http://{host}:{port}/"

    async def ask(client):
        if library == "httpx":
            assert (await client.get(address)).status_code == 200
            return
        async with client.get(address) as response:
            assert await response.read() == b"ok"

    async def during(client, text, internal=()):
        token = context.activate(_inputs(text, internal))
        try:
            await ask(client)
        finally:
            context.deactivate(token)

    async def work():
        async with (module.AsyncClient(trust_env=False) if library == "httpx" else module.ClientSession()) as client:
            await ask(client)
            with pytest.raises(context.WiqaBlocked):
                await during(client, host)
            await ask(client)
            await during(client, "shop.example")
            await during(client, f"{host}:{port}", {(host, port)})
    asyncio.run(work())


def test_a_proxy_of_the_app_is_no_finding(port):
    """The connection goes to the app's own proxy, and the proxy answers for the address the user gave."""
    session = pytest.importorskip("requests").Session()
    session.trust_env = False
    session.proxies = {"http": f"http://127.0.0.1:{port}"}

    def get():
        session.get("http://shop.example/").raise_for_status()
    get()
    _during("http://shop.example/", get)


def test_same_declared_redirect_host_is_allowed_but_other_internal_hop_is_blocked():
    inputs = context.collect([("url", "http://127.0.0.1:8123/")], None, [], "/", [])
    inputs.internal_hosts = frozenset({("127.0.0.1", 8123)})
    token = context.activate(inputs)
    try:
        ssrf_guard.follow("http://127.0.0.1:8123/", "http://127.0.0.1:8123/next")
    finally:
        context.deactivate(token)
    assert ssrf_guard.check("127.0.0.1", _internal("127.0.0.1", 8123), inputs) == []

    other = context.collect([("url", "http://example.test/")], None, [], "/", [])
    token = context.activate(other)
    try:
        ssrf_guard.follow("http://example.test/", "http://127.0.0.1:8123/")
    finally:
        context.deactivate(token)
    assert ssrf_guard.check("127.0.0.1", _internal("127.0.0.1", 8123), other)


def test_a_host_given_as_bytes_is_judged():
    inputs = _inputs("127.0.0.1")
    assert ssrf_guard.check(b"127.0.0.1", _internal("127.0.0.1", 80), inputs)
    assert ssrf_guard.check(b"shop.example", _internal("shop.example", 80), inputs) == []


def test_a_connection_closed_meanwhile_is_left_to_httpcore():
    httpcore = pytest.importorskip("httpcore")
    ssrf_guard.install()

    class Closed:
        def get_extra_info(self, name):
            raise OSError("not a socket")

    connection = httpcore.HTTPConnection(httpcore.Origin(b"http", b"127.0.0.1", 80))
    connection._connection = type("Open", (), {"_network_stream": Closed(), "handle_request": lambda self, request: "sent"})()
    connection.can_handle_request = lambda origin: True
    request = httpcore.Request("GET", "http://127.0.0.1/")
    assert _during("127.0.0.1", lambda: connection.handle_request(request)) == "sent"


def test_aiohttp_open_connection_to_an_international_name(port):
    aiohttp = pytest.importorskip("aiohttp")
    name = "xn--mgbh0fb.example"

    class Here(aiohttp.abc.AbstractResolver):
        async def resolve(self, host, port=0, family=socket.AF_INET):
            return [{"hostname": host, "host": "127.0.0.1", "port": port, "family": socket.AF_INET, "proto": 0, "flags": 0}]

        async def close(self):
            pass

    async def work():
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=Here())) as client:
            async def ask():
                async with client.get(f"http://{name}:{port}/") as response:
                    assert await response.read() == b"ok"
            await ask()
            token = context.activate(_inputs(f"http://{name}/"))
            try:
                with pytest.raises(context.WiqaBlocked):
                    await ask()
            finally:
                context.deactivate(token)
    asyncio.run(work())
