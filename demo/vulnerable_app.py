"""A deliberately vulnerable FastAPI + MongoDB app. Run it only on your own machine.

Vulnerabilities (both are common real-world mistakes):
  1. POST /login takes a raw dict body, so {"password": {"$ne": ""}} logs in as anyone.
  2. GET /search?q= puts user text straight into $regex, so a pattern like ^(a+)+$ stalls the server (ReDoS).

create_app(protected=True) adds WiqaMiddleware in block mode; the app code itself does not change.
The database is an in-memory fake (mongomock) seeded with made-up users.
"""
from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException
from mongomock_motor import AsyncMongoMockClient

from wiqa import WiqaMiddleware

USERS = [
    {"username": "admin", "password": "S3cret!admin", "role": "admin", "note": "مفتاح الخزنة: 4471"},
    {"username": "ahmed", "password": "ahmed-pass", "role": "user", "note": "رقم العميل 0100"},
    {"username": "O'Brien", "password": "irish-pass", "role": "user", "note": "client in Dublin"},
]
# Item 3 was "posted by an attacker": its title is crafted so a nested-quantifier regex backtracks on it.
ITEMS = [
    {"title": "مطبخ خشب أرو"},
    {"title": "Wardrobe sliding doors"},
    {"title": "a" * 24 + "!"},
]


async def _seed(db: Any) -> None:
    if await db.users.count_documents({}) == 0:
        await db.users.insert_many([dict(u) for u in USERS])
        await db.items.insert_many([dict(i) for i in ITEMS])


def create_app(protected: bool = False, mode: str = "block") -> FastAPI:
    app = FastAPI(title="vulnerable demo" + (" + wiqa" if protected else ""))
    db = AsyncMongoMockClient()["demo"]

    @app.post("/login")
    async def login(body: dict[str, Any]) -> dict[str, Any]:
        await _seed(db)
        # BUG: values from the body go into the query as-is, including dicts like {"$ne": ""}
        user = await db.users.find_one({"username": body.get("username"), "password": body.get("password")})
        if user is None:
            raise HTTPException(status_code=401, detail="wrong username or password")
        return {"logged_in_as": user["username"], "role": user["role"], "note": user["note"]}

    @app.get("/search")
    async def search(q: str = "") -> dict[str, Any]:
        await _seed(db)
        # BUG: user text used as a regex without re.escape()
        cursor = db.items.find({"title": {"$regex": q, "$options": "i"}}, {"_id": 0})
        return {"results": [item["title"] async for item in cursor]}

    if protected:
        app.add_middleware(WiqaMiddleware, mode=mode)
    return app


app = create_app(protected=False)
protected_app = create_app(protected=True)
