"""0.8.0: unsafe deserialization (blocked), weak password hashing and JWT misuse (logged once)."""
from __future__ import annotations

import base64
import hashlib
import os
import pickle
import secrets

import pytest
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient

from wiqa import WiqaMiddleware
from wiqa.unsafe_guard import check_jwt_decode, check_jwt_key

PEER = ("203.0.113.7", 5000)
STRONG = secrets.token_urlsafe(48)


class _Exploit:
    def __init__(self, marker: str) -> None:
        self.marker = marker

    def __reduce__(self):
        return (os.makedirs, (self.marker,))  # what a real payload does: run something on load


def _client(app) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, client=PEER), base_url="http://test")


def _app(findings: list, **options) -> FastAPI:
    app = FastAPI()
    app.add_middleware(WiqaMiddleware, on_finding=lambda f, p: findings.append(f), **options)
    own_cache = pickle.dumps({"menu": ["كشري", "فول"]})

    @app.get("/prefs")
    async def prefs(request: Request) -> dict:
        blob = request.cookies.get("prefs", "")
        return {"prefs": str(pickle.loads(base64.b64decode(blob)))}  # vulnerable on purpose

    @app.get("/cache")
    async def cache(q: str = "") -> dict:
        return {"menu": pickle.loads(own_cache)["menu"]}  # the app's own data: fine

    @app.post("/import")
    async def import_yaml(request: Request) -> dict:
        import yaml

        body = await request.json()
        safe = yaml.safe_load(body["config"])
        if body.get("unsafe"):
            yaml.load(body["config"], Loader=yaml.UnsafeLoader)  # vulnerable on purpose
        yaml.full_load(body["config"])  # FullLoader cannot run code: fine
        return {"keys": sorted(safe) if isinstance(safe, dict) else []}

    @app.post("/signup")
    async def signup(request: Request) -> dict:
        body = await request.json()
        weak = hashlib.md5(body["password"].encode()).hexdigest()  # weak on purpose
        prehash = hashlib.sha256(body["password"].encode()).hexdigest()  # Django's bcrypt pre-hash: fine
        avatar = hashlib.md5(body["email"].encode()).hexdigest()  # gravatar: fine
        return {"ok": bool(weak and prehash and avatar)}

    @app.post("/token")
    async def token(request: Request) -> dict:
        import jwt

        body = await request.json()
        key = "secret" if body.get("weak") else STRONG
        encoded = jwt.encode({"sub": "1"}, key, algorithm="HS256")
        jwt.decode(encoded, key, algorithms=["HS256"], options={"verify_signature": not body.get("skip")})
        return {"ok": True}

    return app


# ---------- deserialization ----------

@pytest.mark.asyncio
async def test_pickle_from_a_cookie_is_blocked_before_it_runs(tmp_path):
    marker = tmp_path / "pwned"
    payload = base64.b64encode(pickle.dumps(_Exploit(str(marker)))).decode()
    findings: list = []
    async with _client(_app(findings, mode="block")) as client:
        client.cookies.set("prefs", payload)
        response = await client.get("/prefs")
    assert response.status_code == 403 and response.json()["kind"] == "unsafe-deserialization"
    assert not marker.exists()


@pytest.mark.asyncio
async def test_the_apps_own_pickles_never_fire():
    findings: list = []
    async with _client(_app(findings, mode="block")) as client:
        assert (await client.get("/cache", params={"q": "كشري"})).json() == {"menu": ["كشري", "فول"]}
    assert findings == []


@pytest.mark.asyncio
async def test_unsafe_yaml_load_of_user_text_is_blocked_and_safe_load_is_fine():
    findings: list = []
    config = "name: wiqa\nlevel: 3\n"
    async with _client(_app(findings, mode="block")) as client:
        fine = await client.post("/import", json={"config": config})
        blocked = await client.post("/import", json={"config": config, "unsafe": True})
    assert fine.json() == {"keys": ["level", "name"]}
    assert blocked.status_code == 403 and blocked.json()["kind"] == "unsafe-deserialization"


# ---------- password hashing ----------

@pytest.mark.asyncio
async def test_md5_of_the_password_is_noticed_once_and_never_blocks():
    findings: list = []
    async with _client(_app(findings, mode="block")) as client:
        for n in range(3):
            body = {"email": f"user{n}@example.com", "password": f"Passw0rd-{n}"}
            assert (await client.post("/signup", json=body)).status_code == 200
    assert [(f.kind, f.detail) for f in findings] == [("weak-password-hash", "md5")]


# ---------- JWT ----------

def test_jwt_key_rules():
    assert check_jwt_key("secret", "HS256")[0].detail == "well-known-secret"
    assert check_jwt_key("x" * 20, "HS256")[0].detail == "short-secret"
    assert check_jwt_key(STRONG, "HS256") == []
    assert check_jwt_key("-----BEGIN PRIVATE KEY-----", "RS256") == []  # asymmetric keys are not judged
    assert check_jwt_decode(STRONG, ["HS256"], {"verify_signature": False})[0].detail == "signature-not-verified"
    assert check_jwt_decode(STRONG, ["HS256", "none"], None)[0].detail == "alg-none-allowed"
    assert check_jwt_decode(STRONG, ["HS256"], None) == []


@pytest.mark.asyncio
async def test_jwt_misuse_is_noticed_in_requests():
    findings: list = []
    async with _client(_app(findings, mode="block")) as client:
        assert (await client.post("/token", json={})).status_code == 200
        assert findings == []
        assert (await client.post("/token", json={"weak": True})).status_code == 200
        assert (await client.post("/token", json={"skip": True})).status_code == 200
    details = sorted(f.detail for f in findings if f.kind == "jwt-misuse")
    assert details == ["signature-not-verified", "well-known-secret"]
