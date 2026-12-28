"""0.5.0: command injection, path traversal and SSRF, each only when user input reaches the dangerous call."""
from __future__ import annotations

import asyncio
import os
import shlex
import socket
import subprocess
import sys
import urllib.request
from urllib.parse import urlsplit

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from wiqa import WiqaMiddleware, context, path_guard
from wiqa.command_guard import check_argv, check_shell
from wiqa.context import RequestInputs
from wiqa.path_guard import check as check_path
from wiqa.ssrf_guard import check as check_ssrf
from wiqa.ssrf_guard import classify, user_hosts


def _inputs(*strings: str) -> RequestInputs:
    return RequestInputs(strings=list(strings), mode="monitor")


def _client(app: FastAPI) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, client=("203.0.113.7", 5000)), base_url="http://test")


# ---------- command injection ----------

@pytest.mark.parametrize("user", ["8.8.8.8; cat /etc/passwd", "x && rm -rf /", "a | nc evil 1", "$(id)", "`id`",
                                  "x > /etc/cron.d/job", "a\nwhoami"])
def test_shell_metacharacters_from_the_user_are_caught(user):
    assert check_shell(f"ping -c1 {user}", _inputs(user), windows=False)[0].kind == "command-injection"


@pytest.mark.parametrize("user", ["8.8.8.8; cat /etc/passwd", "$(id)", "it's", "a | b", "مطبخ; خشب"])
def test_shlex_quote_makes_any_value_safe(user):
    assert check_shell(f"ping -c1 {shlex.quote(user)}", _inputs(user), windows=False) == []


def test_quote_breakout_and_double_quote_expansion():
    assert check_shell("echo 'x' ; id ''", _inputs("x' ; id '"), windows=False)  # closes the app's quote
    assert check_shell('echo "$(id)"', _inputs("$(id)"), windows=False)  # still expands inside "..."
    assert check_shell('echo "it\'s fine"', _inputs("it's fine"), windows=False) == []


def test_plain_text_and_arabic_never_fire():
    for user in ["محمد علي", "report.pdf", "hello world", "50%"]:
        assert check_shell(f"convert {user} out.png", _inputs(user), windows=False) == []


def test_windows_cmd_rules():
    assert check_shell("ping 8.8.8.8 & whoami", _inputs("8.8.8.8 & whoami"), windows=True)
    assert check_shell('type "%USERPROFILE%"', _inputs("%USERPROFILE%"), windows=True)
    assert check_shell('echo "a & b"', _inputs("a & b"), windows=True) == []


def test_argument_lists_are_safe_except_injected_options():
    assert check_argv(["git", "log", "--output=/tmp/x"], _inputs("--output=/tmp/x"))[0].detail == "option-injection"
    assert check_argv(["git", "log", "-n", "5"], _inputs("5")) == []
    assert check_argv(["sort", "-k", "-5"], _inputs("-5")) == []
    assert check_argv(["git", "status"], _inputs("git")) == []  # searching for "git" while the app runs git


@pytest.mark.asyncio
async def test_shell_injection_is_blocked_before_the_command_runs(tmp_path):
    marker = tmp_path / "pwned"
    app = FastAPI()
    app.add_middleware(WiqaMiddleware, mode="block")

    @app.get("/ping")
    def ping(host: str) -> dict:
        subprocess.run(f"echo {host}", shell=True, capture_output=True)  # vulnerable on purpose
        return {"ok": True}

    @app.get("/safe")
    def safe(host: str) -> dict:
        out = subprocess.run([sys.executable, "-c", "import sys; print(sys.argv[1])", host],
                             capture_output=True, text=True, encoding="utf-8")
        return {"echo": out.stdout.strip()}

    payload = f"x & echo hacked > {marker}" if os.name == "nt" else f"x; touch {marker}"
    async with _client(app) as client:
        blocked = await client.get("/ping", params={"host": payload})
        fine = await client.get("/safe", params={"host": "x; touch nothing"})
    assert blocked.status_code == 403 and blocked.json()["kind"] == "command-injection"
    assert not marker.exists()
    assert fine.status_code == 200 and fine.json() == {"echo": "x; touch nothing"}


# ---------- path traversal ----------

def test_dot_dot_out_of_the_folder_is_caught():
    found = check_path("uploads/../../etc/passwd", _inputs("../../etc/passwd"))
    assert found[0].kind == "path-traversal" and found[0].detail == "dot-dot"


def test_paths_that_stay_inside_never_fire():
    assert check_path("uploads/a/../b.txt", _inputs("a/../b.txt")) == []
    assert check_path("uploads/تقرير-الشهر.pdf", _inputs("تقرير-الشهر.pdf")) == []
    assert check_path("notes/...", _inputs("...")) == []


def test_user_supplied_absolute_path():
    assert check_path("/etc/passwd", _inputs("/etc/passwd"))[0].detail == "absolute-path"
    # a user value that merely matches the start of an app path is not the user choosing the path
    assert check_path("/home/app/config.json", _inputs("/home")) == []
    assert check_path("/var/app/data.txt", _inputs("/")) == []


def test_encoded_and_null_byte_tricks():
    assert check_path("files/../../etc/passwd", _inputs("..%2f..%2fetc%2fpasswd"))
    assert check_path("uploads/a.txt\x00.png", _inputs("a.txt\x00.png"))[0].detail == "null-byte"


@pytest.mark.skipif(os.name != "nt", reason="Windows path rules")
def test_windows_backslash_traversal():
    assert check_path("C:\\app\\files\\..\\..\\win.ini", _inputs("..\\..\\win.ini"))


@pytest.mark.asyncio
async def test_file_read_outside_the_folder_is_blocked(tmp_path):
    base = tmp_path / "files"
    base.mkdir()
    (base / "hello.txt").write_text("hello", encoding="utf-8")
    (tmp_path / "secret.env").write_text("KEY=1", encoding="utf-8")
    app = FastAPI()
    app.add_middleware(WiqaMiddleware, mode="block")

    @app.get("/file")
    def read(name: str) -> dict:
        with open(os.path.join(base, name), encoding="utf-8") as fh:  # vulnerable on purpose
            return {"text": fh.read()}

    async with _client(app) as client:
        blocked = await client.get("/file", params={"name": "../secret.env"})
        fine = await client.get("/file", params={"name": "hello.txt"})
    assert blocked.status_code == 403 and blocked.json()["kind"] == "path-traversal"
    assert fine.json() == {"text": "hello"}


# ---------- SSRF ----------

def test_user_hosts_only_takes_urls_ips_and_dotted_names():
    hosts = user_hosts(["http://127.0.0.1:8080/x", "https://Example.com/a.png", "169.254.169.254",
                        "db", "redis", "ali@gmail.com", "مطبخ خشب", "internal.corp:9000"])
    assert hosts == {"127.0.0.1", "example.com", "169.254.169.254", "internal.corp"}


def test_classify_addresses():
    assert classify("127.0.0.1") == "loopback"
    assert classify("10.0.0.5") == "private-network"
    assert classify("169.254.169.254") == "cloud-metadata"
    assert classify("::ffff:127.0.0.1") == "loopback"
    assert classify("8.8.8.8") is None


def _result(address: str) -> list:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 80))]


def test_ssrf_needs_a_user_host_and_an_internal_address():
    assert check_ssrf("127.0.0.1", _result("127.0.0.1"), _inputs("http://127.0.0.1/admin"))[0].kind == "ssrf"
    assert check_ssrf("evil.example", _result("10.1.2.3"), _inputs("https://evil.example/x"))  # DNS points inside
    assert check_ssrf("example.com", _result("93.184.215.14"), _inputs("https://example.com/a.png")) == []
    assert check_ssrf("db", _result("172.18.0.2"), _inputs("db")) == []  # the app's own database
    assert check_ssrf("127.0.0.1", _result("127.0.0.1"), _inputs("hello")) == []  # host not from the user


@pytest.mark.asyncio
async def test_ssrf_is_blocked_in_sync_and_async_code():
    app = FastAPI()
    app.add_middleware(WiqaMiddleware, mode="block")

    @app.get("/fetch")
    def fetch(url: str) -> dict:
        socket.getaddrinfo(urlsplit(url).hostname, 80)  # what requests/urllib do before connecting
        return {"ok": True}

    @app.get("/afetch")
    async def afetch(url: str) -> dict:
        await asyncio.get_running_loop().getaddrinfo(urlsplit(url).hostname, 80)  # httpx async / aiohttp
        return {"ok": True}

    async with _client(app) as client:
        sync_blocked = await client.get("/fetch", params={"url": "http://127.0.0.1:6379/"})
        async_blocked = await client.get("/afetch", params={"url": "http://169.254.169.254/latest/meta-data/"})
        public = await client.get("/fetch", params={"url": "http://93.184.215.14/avatar.png"})
    assert sync_blocked.status_code == 403 and sync_blocked.json()["kind"] == "ssrf"
    assert async_blocked.status_code == 403
    assert public.status_code == 200


def test_options_after_double_dash_are_data():
    assert check_argv(["convert", "--", "--ملاحظة--", "out.png"], _inputs("--ملاحظة--")) == []
    # Arabic text that starts with dashes is never an option; a real ASCII option before "--" is
    assert check_argv(["convert", "--ملاحظة--", "out.png"], _inputs("--ملاحظة--")) == []
    assert check_argv(["convert", "--output=/etc/x", "out.png"], _inputs("--output=/etc/x"))


def _address(path):
    return "file:///" + str(path).replace("\\", "/").lstrip("/")


@pytest.mark.parametrize("spelled", [
    lambda url: url, lambda url: "FILE" + url[4:], lambda url: f"  {url} ", lambda url: f"<URL:{url}>", lambda url: f"< URL: {url} >",
    lambda url: url.replace("file:///", "file://localhost/"), lambda url: url.replace("file:///", "file:/"),
    lambda url: url.replace("secret", "%73ecret"), lambda url: url + "#part",
    lambda url: url.replace("/secret.txt", "/a/../secret.txt"),
])
def test_a_file_named_as_an_address_is_judged(tmp_path, spelled):
    """urlopen() opens files too when the user sends file:///etc/passwd."""
    path_guard.install()
    (tmp_path / "secret.txt").write_text("TOP")
    (tmp_path / "a").mkdir()
    sent = spelled(_address(tmp_path / "secret.txt"))
    assert urllib.request.urlopen(sent).read() == b"TOP"
    inputs = context.collect([("url", sent)], None, [], "/", [])
    inputs.mode = "block"
    token = context.activate(inputs)
    try:
        with pytest.raises(context.WiqaBlocked):
            urllib.request.urlopen(sent)
    finally:
        context.deactivate(token)


def test_a_file_the_app_names_as_an_address_opens(tmp_path):
    path_guard.install()
    (tmp_path / "prices.txt").write_text("fine")
    for sent in ("file:///etc/hosts", "file:", "file://", "file:///", "file: the report", "prices.txt", _address(tmp_path)):
        inputs = context.collect([("url", sent)], None, [], "/", [])
        inputs.mode = "block"
        token = context.activate(inputs)
        try:
            assert urllib.request.urlopen(_address(tmp_path / "prices.txt")).read() == b"fine"
        finally:
            context.deactivate(token)
