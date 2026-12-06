"""Run the same attacks against the app without Wiqa, then with Wiqa.

    python -m demo.attack
"""
from __future__ import annotations

import asyncio
import sys
import time
from typing import Any

import httpx

from demo.vulnerable_app import create_app

ATTACKS: list[tuple[str, str, dict[str, Any]]] = [
    ("دخول طبيعي بباسورد صح", "POST /login", {"json": {"username": "ahmed", "password": "ahmed-pass"}}),
    ("اسم فيه علامة ' (O'Brien)", "POST /login", {"json": {"username": "O'Brien", "password": "irish-pass"}}),
    ("هجوم: دخول كأدمن من غير باسورد", "POST /login", {"json": {"username": "admin", "password": {"$ne": ""}}}),
    ("بحث عادي بالعربي", "GET /search", {"params": {"q": "مطبخ"}}),
    ("هجوم: regex بيعلّق السيرفر (ReDoS)", "GET /search", {"params": {"q": "^(a+)+$"}}),
]


async def run(protected: bool) -> None:
    title = "بعد تركيب وِقاء (block)" if protected else "من غير وِقاء"
    print(f"\n========== {title} ==========")
    transport = httpx.ASGITransport(app=create_app(protected=protected))
    async with httpx.AsyncClient(transport=transport, base_url="http://demo") as client:
        for label, route, kwargs in ATTACKS:
            method, path = route.split(" ")
            started = time.perf_counter()
            response = await client.request(method, path, **kwargs)
            elapsed = time.perf_counter() - started
            print(f"- {label}: {response.status_code} في {elapsed:.2f} ثانية -> {response.text[:110]}")


async def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles default to cp1252 and can't print Arabic
    await run(protected=False)
    await run(protected=True)


if __name__ == "__main__":
    asyncio.run(main())
