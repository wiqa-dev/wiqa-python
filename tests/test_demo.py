"""End-to-end: the same requests against the vulnerable demo, without and with Wiqa."""
import logging

import httpx
import pytest

from demo.vulnerable_app import create_app

BYPASS = {"username": "admin", "password": {"$ne": ""}}


async def _post(app, path, **kwargs):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
        return await client.post(path, **kwargs)


async def _get(app, path, **kwargs):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
        return await client.get(path, **kwargs)


@pytest.mark.asyncio
async def test_without_wiqa_login_bypass_works():
    response = await _post(create_app(protected=False), "/login", json=BYPASS)
    assert response.status_code == 200
    assert response.json()["role"] == "admin"


@pytest.mark.asyncio
async def test_with_wiqa_login_bypass_is_blocked():
    response = await _post(create_app(protected=True), "/login", json=BYPASS)
    assert response.status_code == 403
    assert response.json()["kind"] == "nosql-operator"


@pytest.mark.asyncio
@pytest.mark.parametrize("username,password", [("ahmed", "ahmed-pass"), ("O'Brien", "irish-pass")])
async def test_with_wiqa_normal_login_still_works(username, password):
    response = await _post(create_app(protected=True), "/login", json={"username": username, "password": password})
    assert response.status_code == 200
    assert response.json()["logged_in_as"] == username


@pytest.mark.asyncio
async def test_with_wiqa_redos_search_is_blocked():
    response = await _get(create_app(protected=True), "/search", params={"q": "^(a+)+$"})
    assert response.status_code == 403
    assert response.json()["kind"] == "regex-dos"


@pytest.mark.asyncio
async def test_with_wiqa_arabic_search_still_works():
    response = await _get(create_app(protected=True), "/search", params={"q": "مطبخ"})
    assert response.status_code == 200
    assert response.json()["results"] == ["مطبخ خشب أرو"]


@pytest.mark.asyncio
async def test_monitor_mode_logs_but_does_not_block(caplog):
    with caplog.at_level(logging.WARNING, logger="wiqa"):
        response = await _post(create_app(protected=True, mode="monitor"), "/login", json=BYPASS)
    assert response.status_code == 200  # monitor never changes the app's behaviour
    assert "nosql-operator" in caplog.text and "body.password" in caplog.text


@pytest.mark.asyncio
async def test_logs_never_contain_the_password():
    secret = "do-not-log-me"
    records = []
    handler = logging.Handler()
    handler.emit = records.append
    logger = logging.getLogger("wiqa")
    logger.addHandler(handler)
    try:
        await _post(create_app(protected=True, mode="monitor"), "/login",
                    json={"username": "admin", "password": {"$ne": secret}})
    finally:
        logger.removeHandler(handler)
    assert records and all(secret not in r.getMessage() for r in records)


@pytest.mark.asyncio
async def test_non_json_upload_passes_through_untouched():
    app = create_app(protected=True)
    response = await _post(app, "/login", content=b"username=admin", headers={"content-type": "text/plain"})
    assert response.status_code == 422  # FastAPI's own validation, Wiqa did not interfere
