"""Uploads judged while they arrive: any size, and the app never gets the harmful piece."""
from __future__ import annotations

import asyncio
import io

import pytest

from wiqa.middleware import WiqaMiddleware
from wiqa.wsgi import WiqaWSGIMiddleware

PNG = b"\x89PNG\r\n\x1a\n"
PAD = b"\x07" * 65_536
TYPE = "multipart/form-data; boundary=xx7391"
SMALL = 200_000  # max_upload in these tests: what comes after it is judged as the app reads


def form(*pieces: bytes, fields: dict[str, str] | None = None) -> list[bytes]:
    parts = [f'--xx7391\r\nContent-Disposition: form-data; name="file"; filename="a.png"\r\n'
             f'Content-Type: image/png\r\n\r\n'.encode(), PNG, *pieces, b"\r\n"]
    for name, value in (fields or {}).items():
        parts.append(f'--xx7391\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    return [*parts, b"--xx7391--\r\n"]


async def ask_asgi(pieces: list[bytes], **options) -> tuple[int, bytes, list]:
    got: list[bytes] = []
    found: list = []

    async def app(scope, receive, send):
        while True:
            message = await receive()
            got.append(message.get("body", b""))
            if not message.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    sent: list = []
    left = list(pieces)

    async def receive():
        return {"type": "http.request", "body": left.pop(0), "more_body": bool(left)}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": "/", "query_string": b"", "client": ("1.2.3.4", 1),
             "headers": [(b"content-type", TYPE.encode())]}
    wrapped = WiqaMiddleware(app, max_upload=SMALL, on_finding=lambda f, p: found.append(f), **options)
    await wrapped(scope, receive, send)
    return sent[0]["status"], b"".join(got), found


def ask_wsgi(pieces: list[bytes], chunked: bool = False, step: int = 50_000, **options) -> tuple[int, bytes, list]:
    got: list[bytes] = []
    found: list = []
    status: list[str] = []

    def app(environ, start_response):
        while piece := environ["wsgi.input"].read(step):
            got.append(piece)
        start_response("200 OK", [])
        return [b"ok"]

    body = b"".join(pieces)
    environ = {"REQUEST_METHOD": "POST", "PATH_INFO": "/", "CONTENT_TYPE": TYPE, "REMOTE_ADDR": "1.2.3.4",
               "wsgi.input": io.BytesIO(body), "wsgi.url_scheme": "http"}
    environ.update({"wsgi.input_terminated": True} if chunked else {"CONTENT_LENGTH": str(len(body))})
    wrapped = WiqaWSGIMiddleware(app, max_upload=SMALL, on_finding=lambda f, p: found.append(f), **options)
    b"".join(wrapped(environ, lambda s, h, e=None: status.append(s)))
    return int(status[-1].split()[0]), b"".join(got), found


def ask(kind: str, pieces: list[bytes], **options) -> tuple[int, bytes, list]:
    if kind == "asgi":
        return asyncio.run(ask_asgi(pieces, **options))
    return ask_wsgi(pieces, chunked=kind == "wsgi chunked", **options)


KINDS = ["asgi", "wsgi", "wsgi chunked"]


@pytest.mark.parametrize("kind", KINDS)
def test_code_at_the_end_of_a_huge_file_is_refused_before_the_app_gets_it(kind):
    status, got, _ = ask(kind, form(*[PAD] * 300, b"<?php x"), mode="block")
    assert status == 403
    assert b"<?php" not in got
    pieces = form(*[PAD] * 300, fields={"title": "صورة"})
    status, got, found = ask(kind, pieces, mode="block")
    assert (status, found) == (200, [])
    assert got == b"".join(pieces)


@pytest.mark.parametrize("kind", KINDS)
def test_monitor_mode_logs_and_changes_nothing(kind):
    for pads in (1, 20):
        pieces = form(*[PAD] * pads, b"<?php x")
        status, got, found = ask(kind, pieces)
        assert (status, [f.detail for f in found]) == (200, ["disguised"])
        assert got == b"".join(pieces)


@pytest.mark.parametrize("kind", KINDS)
def test_text_fields_after_a_big_file_are_checked(kind):
    status, _, found = ask(kind, form(*[PAD] * 20, fields={"bio": "<script>x</script>"}), mode="block")
    assert (status, [f.kind for f in found]) == (403, ["xss"])


def test_wsgi_reads_by_line_and_never_past_the_length():
    got: list[bytes] = []

    class Socket(io.BytesIO):
        def read(self, size=-1):
            assert size >= 0, "would wait for the client forever"
            return super().read(size)

    body = b"".join(form(*[PAD] * 20))

    def app(environ, start_response):
        stream = environ["wsgi.input"]
        got.append(stream.readline())
        got.append(stream.read())
        assert stream.read(10) == b""
        start_response("200 OK", [])
        return [b""]

    environ = {"REQUEST_METHOD": "POST", "PATH_INFO": "/", "CONTENT_TYPE": TYPE, "CONTENT_LENGTH": str(len(body)),
               "wsgi.input": Socket(body + b"next request"), "wsgi.url_scheme": "http"}
    list(WiqaWSGIMiddleware(app, mode="block", max_upload=SMALL)(environ, lambda *a: None))
    assert b"".join(got) == body


def test_a_boundary_hidden_in_another_parameter_is_refused():
    from wiqa.upload_guard import FormScan
    scan = FormScan.start('multipart/form-data; x="boundary=AAA"; boundary=BB')
    scan.feed(b'--BB\r\nContent-Disposition: form-data; name="f"; filename="a.png"\r\n\r\n<html><script>x</script>\r\n--BB--\r\n')
    assert [f.detail for f in scan.findings] == ["malformed"]
