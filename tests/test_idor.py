"""0.6.0: IDOR. Ownership decides, never the order of the ids."""
from __future__ import annotations

import pytest
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from httpx import ASGITransport, AsyncClient
from mongomock_motor import AsyncMongoMockClient
from sqlalchemy import Integer, String, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.pool import StaticPool

from wiqa import WiqaMiddleware, owned_by, set_user
from wiqa.idor import clear_rules

ALI, SARA, COMPANY = "u-ali", "u-sara", "c-kitchen"
PEER = ("203.0.113.7", 5000)


@pytest.fixture(autouse=True)
def _rules():
    clear_rules()
    owned_by("orders", "owner_id")
    owned_by("projects", "owner_id", shared_if=lambda doc: doc.get("public") is True)
    yield
    clear_rules()


def _mongo_app(findings: list, **options) -> FastAPI:
    app = FastAPI()
    app.add_middleware(WiqaMiddleware, on_finding=lambda f, p: findings.append(f), **options)
    db = AsyncMongoMockClient()["shop"]
    seeded = {"done": False}

    async def seed() -> None:
        if not seeded["done"]:
            seeded["done"] = True
            await db.orders.insert_many(
                [{"_id": n, "owner_id": ALI, "total": n} for n in range(1050, 1057)]
                + [{"_id": n, "owner_id": SARA, "total": n} for n in range(2000, 2010)]
                + [{"_id": 3000, "owner_id": COMPANY, "total": 1}]
            )
            await db.projects.insert_many([{"_id": 1, "owner_id": SARA, "public": True},
                                           {"_id": 2, "owner_id": SARA, "public": False}])

    async def user(x_user: str | None = Header(None), x_admin: str | None = Header(None)) -> str | None:
        await seed()
        if x_user:
            also = [COMPANY] if x_user == ALI else []
            set_user(x_user, also=also, admin=x_admin == "1")  # what the app's auth dependency does
        return x_user

    @app.get("/orders/{order_id}")
    async def get_order(order_id: int, me: str | None = Depends(user)) -> dict:
        order = await db.orders.find_one({"_id": order_id})  # vulnerable: no owner in the filter
        if order is None:
            raise HTTPException(404)
        return {"id": order["_id"]}

    @app.get("/safe/orders/{order_id}")
    async def get_order_scoped(order_id: int, me: str | None = Depends(user)) -> dict:
        order = await db.orders.find_one({"_id": order_id, "owner_id": me})  # correct code
        if order is None:
            raise HTTPException(404)
        return {"id": order["_id"]}

    @app.delete("/orders/{order_id}")
    async def delete_order(order_id: int, me: str | None = Depends(user)) -> dict:
        result = await db.orders.delete_one({"_id": order_id})
        return {"deleted": result.deleted_count}

    @app.get("/orders")
    async def list_orders(owner_id: str, me: str | None = Depends(user)) -> dict:
        return {"n": await db.orders.count_documents({"owner_id": owner_id})}  # vulnerable: owner from user

    @app.post("/reorder")
    async def reorder(request: Request, me: str | None = Depends(user)) -> dict:
        body = await request.json()
        order = await db.orders.find_one({"_id": body["order_id"]})
        return {"found": order is not None}

    @app.get("/report")
    async def report(page: int, me: str | None = Depends(user)) -> dict:
        # the app itself picks record 2000 (say, a featured order); "page" is not an id field
        await db.orders.find_one({"_id": 2000})
        return {"page": page}

    @app.get("/projects/{project_id}")
    async def get_project(project_id: int, me: str | None = Depends(user)) -> dict:
        project = await db.projects.find_one({"_id": project_id})
        return {"found": project is not None}

    return app


def _client(app: FastAPI) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, client=PEER), base_url="http://test")


# ---------- never a false positive ----------

@pytest.mark.asyncio
async def test_walking_your_own_sequential_ids_is_never_flagged():
    findings: list = []
    async with _client(_mongo_app(findings, mode="block", ban_after=3)) as client:
        for order_id in range(1050, 1057):
            assert (await client.get(f"/orders/{order_id}", headers={"x-user": ALI})).status_code == 200
        assert (await client.get("/orders/1050", headers={"x-user": ALI})).status_code == 200  # not banned
    assert findings == []


@pytest.mark.asyncio
async def test_records_that_are_shared_with_you_pass():
    findings: list = []
    async with _client(_mongo_app(findings, mode="block")) as client:
        assert (await client.get("/orders/3000", headers={"x-user": ALI})).status_code == 200  # company order
        assert (await client.get("/orders/2000", headers={"x-user": SARA, "x-admin": "1"})).status_code == 200
        assert (await client.get("/orders/1050", headers={"x-user": SARA, "x-admin": "1"})).status_code == 200
        assert (await client.get("/projects/1", headers={"x-user": ALI})).status_code == 200  # public project
    assert findings == []


@pytest.mark.asyncio
async def test_correct_scoped_queries_and_missing_ids_never_fire():
    findings: list = []
    async with _client(_mongo_app(findings, mode="block")) as client:
        assert (await client.get("/safe/orders/2000", headers={"x-user": ALI})).status_code == 404
        assert (await client.get("/orders/999999", headers={"x-user": ALI})).status_code == 404
        assert (await client.get("/orders", params={"owner_id": ALI}, headers={"x-user": ALI})).status_code == 200
    assert findings == []


@pytest.mark.asyncio
async def test_records_the_user_did_not_name_are_not_judged():
    findings: list = []
    async with _client(_mongo_app(findings, mode="block")) as client:
        # page=2000 equals an order id, but page is not an id field and the app chose the record
        assert (await client.get("/report", params={"page": 2000}, headers={"x-user": ALI})).status_code == 200
    assert findings == []


@pytest.mark.asyncio
async def test_anonymous_requests_are_not_checked():
    findings: list = []
    async with _client(_mongo_app(findings, mode="block")) as client:
        assert (await client.get("/orders/2000")).status_code == 200
    assert findings == []


# ---------- real IDOR ----------

@pytest.mark.asyncio
async def test_opening_another_users_record_is_blocked():
    findings: list = []
    async with _client(_mongo_app(findings, mode="block")) as client:
        response = await client.get("/orders/2000", headers={"x-user": ALI})
        private = await client.get("/projects/2", headers={"x-user": ALI})
    assert response.status_code == 403 and response.json()["kind"] == "idor"
    assert private.status_code == 403
    assert findings[0].location == "mongo.orders.find_one" and findings[0].detail == "other-owner"


@pytest.mark.asyncio
async def test_id_in_a_json_body_is_caught_too():
    async with _client(_mongo_app([], mode="block")) as client:
        theirs = await client.post("/reorder", json={"order_id": 2001}, headers={"x-user": ALI})
        mine = await client.post("/reorder", json={"order_id": 1051}, headers={"x-user": ALI})
    assert theirs.status_code == 403 and mine.status_code == 200


@pytest.mark.asyncio
async def test_deleting_another_users_record_is_stopped_before_it_runs():
    app = _mongo_app([], mode="block")
    async with _client(app) as client:
        blocked = await client.delete("/orders/2002", headers={"x-user": ALI})
        still_there = await client.get("/orders/2002", headers={"x-user": SARA})
        own = await client.delete("/orders/1052", headers={"x-user": ALI})
    assert blocked.status_code == 403
    assert still_there.status_code == 200
    assert own.json() == {"deleted": 1}


@pytest.mark.asyncio
async def test_filtering_by_another_users_owner_value():
    async with _client(_mongo_app([], mode="block")) as client:
        response = await client.get("/orders", params={"owner_id": SARA}, headers={"x-user": ALI})
    assert response.status_code == 403 and response.json()["kind"] == "idor"


@pytest.mark.asyncio
async def test_walking_other_users_ids_gets_banned():
    async with _client(_mongo_app([], mode="block", ban_after=3)) as client:
        for order_id in (2000, 2001, 2002):
            assert (await client.get(f"/orders/{order_id}", headers={"x-user": ALI})).status_code == 403
        banned = await client.get("/orders/1050", headers={"x-user": ALI})
    assert banned.json()["error"] == "banned_by_wiqa"


@pytest.mark.asyncio
async def test_monitor_mode_only_reports():
    findings: list = []
    async with _client(_mongo_app(findings, mode="monitor")) as client:
        assert (await client.get("/orders/2000", headers={"x-user": ALI})).status_code == 200
    assert [f.kind for f in findings] == ["idor"]


# ---------- SQLAlchemy ORM ----------

class _Base(DeclarativeBase):
    pass


class Invoice(_Base):
    __tablename__ = "invoices"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_id: Mapped[str] = mapped_column(String)


@pytest.mark.asyncio
async def test_sqlalchemy_orm_objects():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    _Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add_all([Invoice(id=n, owner_id=ALI) for n in (1, 2, 3)] + [Invoice(id=9, owner_id=SARA)])
        session.commit()
    owned_by(Invoice, "owner_id")

    app = FastAPI()
    app.add_middleware(WiqaMiddleware, mode="block")

    @app.get("/invoices/{invoice_id}")
    def get_invoice(invoice_id: int, x_user: str = Header()) -> dict:
        set_user(x_user)
        with Session(engine) as session:
            invoice = session.get(Invoice, invoice_id)
            return {"id": invoice.id}

    async with _client(app) as client:
        for n in (1, 2, 3):
            assert (await client.get(f"/invoices/{n}", headers={"x-user": ALI})).status_code == 200
        theirs = await client.get("/invoices/9", headers={"x-user": ALI})
    assert theirs.status_code == 403 and theirs.json()["kind"] == "idor"


@pytest.mark.asyncio
async def test_a_rule_in_monitor_only_logs_even_when_the_app_blocks():
    owned_by("orders", "owner_id", monitor=True)
    findings: list = []
    async with _client(_mongo_app(findings, mode="block", ban_after=1)) as client:
        assert (await client.get("/orders/2000", headers={"x-user": ALI})).status_code == 200
        assert (await client.get("/orders/1050", headers={"x-user": ALI})).status_code == 200  # no strike, no ban
    assert [(f.kind, f.detail) for f in findings] == [("idor", "other-owner")]
