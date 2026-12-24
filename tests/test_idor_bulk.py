"""Ownership in bulk_write and aggregate."""
from __future__ import annotations

import mongomock
import pytest
from pymongo import DeleteMany, DeleteOne

from wiqa import context, mongo_guard, owned_by, set_user
from wiqa.idor import clear_rules


@pytest.fixture
def orders():
    mongo_guard.install()
    clear_rules()
    owned_by("orders", "owner_id")
    collection = mongomock.MongoClient()["shop"]["orders"]
    collection.insert_many([{"_id": n, "owner_id": "ali" if n < 2000 else "sara", "total": n}
                            for n in (1001, 1002, 2001, 2002)])
    yield collection
    clear_rules()


def as_ali(body, work):
    inputs = context.collect([], body, [], "/orders", [])
    inputs.mode = "block"
    token = context.activate(inputs)
    try:
        set_user("ali")
        return work()
    except context.WiqaBlocked as blocked:
        return blocked.finding.kind
    finally:
        context.deactivate(token)


OWN = DeleteOne({"_id": 1002})


@pytest.mark.parametrize("his", [DeleteOne({"_id": 2001}),
                                 DeleteMany({"_id": {"$in": [1001, 2001]}})])
def test_bulk_write_is_judged_before_anything_runs(orders, his):
    before = list(orders.find())
    assert as_ali({"ids": [1001, 1002, 2001]}, lambda: orders.bulk_write([OWN, his])) == "idor"
    assert list(orders.find()) == before
    assert as_ali({"ids": [1002]}, lambda: orders.bulk_write([OWN])).deleted_count == 1


def test_an_operator_from_the_request_inside_a_bulk_write(orders):
    sent = {"$ne": None}
    assert as_ali({"token": sent}, lambda: orders.bulk_write([DeleteOne({"token": sent})])) == "nosql-injection"


def test_aggregate_is_judged_by_the_records_it_starts_from(orders):
    def total(ids, *more):
        return as_ali({"ids": ids}, lambda: list(orders.aggregate(
            [{"$match": {"_id": {"$in": ids}}}, *more, {"$group": {"_id": None, "sum": {"$sum": "$total"}}}])))

    assert total([1001, 2001]) == "idor"
    assert total([1001, 1002]) == [{"_id": None, "sum": 2003}]
    assert total([1001, 2001], {"$match": {"owner_id": "ali"}}) == [{"_id": None, "sum": 1001}]
