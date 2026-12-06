"""0.3.0: the blocked response (detail, reference), temporary bans, and blocks the app tried to swallow."""
from __future__ import annotations

import logging

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import create_engine, text
from sqlalchemy.pool import StaticPool

from wiqa import WiqaMiddleware
from wiqa.ban import BanList, bannable
from wiqa.core import DEFAULT_BLOCK_MESSAGE

ATTACK = {"q": "<script>alert(1)</script>"}
PUBLIC_IP = ("203.0.113.7", 5000)


def _app(**options) -> FastAPI:
    app = FastAPI()
    app.add_middleware(WiqaMiddleware, **options)

    @app.get("/search")
    async def search(q: str = "") -> dict:
        return {"q": q}

    return app


def _client(app: FastAPI, peer: tuple[str, int] = PUBLIC_IP) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, client=peer), base_url="http://test")


# ---------- the blocked response ----------

@pytest.mark.asyncio
async def test_blocked_response_has_detail_and_reference_but_no_explanations():
    async with _client(_app(mode="block")) as client:
        response = await client.get("/search", params=ATTACK)
    body = response.json()
    assert response.status_code == 403
    assert body["detail"] == DEFAULT_BLOCK_MESSAGE
    assert body["error"] == "blocked_by_wiqa" and body["kind"] == "xss"
    assert len(body["reference"]) == 8
    assert set(body) == {"detail", "error", "kind", "reference"}  # the fix advice stays in the logs


@pytest.mark.asyncio
async def test_custom_block_message_and_reference_in_the_log(caplog):
    caplog.set_level(logging.WARNING, logger="wiqa")
    async with _client(_app(mode="block", block_message="ممنوع")) as client:
        body = (await client.get("/search", params=ATTACK)).json()
    assert body["detail"] == "ممنوع"
    assert any(f"ref={body['reference']}" in r.getMessage() for r in caplog.records)


# ---------- bans ----------

@pytest.mark.asyncio
async def test_repeated_attacks_ban_the_client_with_retry_after():
    async with _client(_app(mode="block", ban_after=3, ban_minutes=10)) as client:
        for _ in range(3):
            assert (await client.get("/search", params=ATTACK)).json()["error"] == "blocked_by_wiqa"
        clean = await client.get("/search", params={"q": "مطبخ"})
    assert clean.status_code == 403
    assert clean.json()["error"] == "banned_by_wiqa"
    assert "10" in clean.json()["detail"]
    assert 590 <= int(clean.headers["retry-after"]) <= 601


@pytest.mark.asyncio
async def test_a_ban_is_per_client():
    app = _app(mode="block", ban_after=1)
    async with _client(app) as attacker:
        await attacker.get("/search", params=ATTACK)
        assert (await attacker.get("/search")).status_code == 403
    async with _client(app, ("198.51.100.9", 5000)) as other:
        assert (await other.get("/search")).status_code == 200


@pytest.mark.asyncio
async def test_monitor_mode_never_bans_but_logs_would_ban(caplog):
    caplog.set_level(logging.WARNING, logger="wiqa")
    async with _client(_app(mode="monitor", ban_after=2)) as client:
        for _ in range(4):
            assert (await client.get("/search", params=ATTACK)).status_code == 200
    assert any("would-ban" in r.getMessage() for r in caplog.records)


@pytest.mark.asyncio
async def test_bans_are_off_by_default():
    async with _client(_app(mode="block")) as client:
        for _ in range(20):
            await client.get("/search", params=ATTACK)
        assert (await client.get("/search")).status_code == 200


@pytest.mark.asyncio
async def test_loopback_is_never_banned_and_a_proxy_warning_is_logged(caplog):
    caplog.set_level(logging.WARNING, logger="wiqa")
    async with _client(_app(mode="block", ban_after=1), ("127.0.0.1", 5000)) as client:
        await client.get("/search", params=ATTACK)
        assert (await client.get("/search")).status_code == 200
    assert any("client_ip_header" in r.getMessage() for r in caplog.records)


@pytest.mark.asyncio
async def test_client_ip_header_bans_the_real_user_not_the_proxy():
    app = _app(mode="block", ban_after=1, client_ip_header="CF-Connecting-IP")
    async with _client(app, ("127.0.0.1", 5000)) as proxy:
        await proxy.get("/search", params=ATTACK, headers={"cf-connecting-ip": "203.0.113.50"})
        banned = await proxy.get("/search", headers={"cf-connecting-ip": "203.0.113.50"})
        other = await proxy.get("/search", headers={"cf-connecting-ip": "203.0.113.51"})
    assert banned.json()["error"] == "banned_by_wiqa"
    assert other.status_code == 200


def test_ban_window_and_expiry():
    now = [0.0]
    bans = BanList(ban_after=2, ban_minutes=1, clock=lambda: now[0])
    assert bans.strike("203.0.113.1") is False
    now[0] = 61  # window over: the count starts again
    assert bans.strike("203.0.113.1") is False
    assert bans.strike("203.0.113.1") is True
    assert bans.remaining("203.0.113.1") == pytest.approx(60)
    now[0] = 122
    assert bans.remaining("203.0.113.1") == 0


def test_bannable_addresses():
    assert bannable("203.0.113.1") and bannable("2001:db8::1")
    assert not bannable("127.0.0.1") and not bannable("::1") and not bannable("not-an-ip") and not bannable(None)


# ---------- blocks the app swallowed ----------

@pytest.mark.asyncio
async def test_block_is_kept_even_when_the_app_catches_every_exception():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE users (name TEXT)"))

    app = FastAPI()
    app.add_middleware(WiqaMiddleware, mode="block")

    @app.get("/find")
    def find(name: str = "") -> dict:
        try:
            with engine.connect() as conn:
                conn.execute(text(f"SELECT * FROM users WHERE name = '{name}'"))
        except Exception:  # the kind of catch-all that used to hide the block behind a 200/500
            return {"error": "something went wrong"}
        return {"ok": True}

    async with _client(app) as client:
        response = await client.get("/find", params={"name": "x' OR '1'='1"})
        fine = await client.get("/find", params={"name": "محمد"})
    assert response.status_code == 403
    assert response.json()["kind"] == "sql-injection"
    assert fine.status_code == 200
