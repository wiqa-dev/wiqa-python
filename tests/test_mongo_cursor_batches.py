import pytest

from wiqa import context, mongo_guard
from wiqa.detect import Finding


class Cursor:
    def __init__(self):
        self._data = []

    def _refresh(self):
        self._data = [{"n": 1}, {"n": 2}, {"n": 3}]
        return len(self._data)

    def __next__(self):
        self._refresh()
        return self._data.pop(0)


def test_cursor_judges_one_batch_before_returning_its_first_document(monkeypatch):
    checked = []
    monkeypatch.setattr(mongo_guard, "_judge", lambda *args: checked.append(args[-1]))
    mongo_guard._judge_batches(Cursor)
    cursor = Cursor()
    cursor._wiqa_plan = (object(), object(), {})

    assert next(cursor) == {"n": 1}
    assert len(checked) == 1
    assert checked[0] == [{"n": 1}, {"n": 2}, {"n": 3}]


def test_cursor_does_not_yield_a_batch_that_was_refused(monkeypatch):
    def refuse(*args):
        raise context.WiqaBlocked(Finding("idor", "mongo.items.find", "not-owner"))

    monkeypatch.setattr(mongo_guard, "_judge", refuse)
    cls = type("BlockedCursor", (Cursor,), {})
    mongo_guard._judge_batches(cls)
    cursor = cls()
    cursor._wiqa_plan = (object(), object(), {})

    with pytest.raises(context.WiqaBlocked):
        next(cursor)
