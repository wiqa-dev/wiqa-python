import pytest

from wiqa import regex_risk, scan_json, scan_query

SAFE_TEXT = [
    "أحمد محمد", "مطبخ خشب أرو 2.5 متر", "O'Brien", "rock 'n' roll", "SELECT the best (cheap) one",
    "price (EGP) 1500+", "a+b=c", "email@test.com", "01012345678", "(010) 1234-5678", "إِنَّ الوِقايةَ خيرٌ",
]
REDOS = ["^(a+)+$", "(\\w+\\s?)*$", "(.*a){12}", "(a|aa)+$", "((ab)*)+"]


@pytest.mark.parametrize("text", SAFE_TEXT)
def test_normal_text_is_not_flagged(text):
    assert not regex_risk(text)
    assert scan_json({"name": text, "items": [text]}) == []
    assert scan_query([("q", text)]) == []


@pytest.mark.parametrize("pattern", REDOS)
def test_nested_quantifiers_are_flagged(pattern):
    assert regex_risk(pattern)
    [finding] = scan_query([("q", pattern)])
    assert (finding.kind, finding.location) == ("regex-dos", "query.q")


def test_operator_in_json_body_is_flagged_with_location():
    [finding] = scan_json({"username": "admin", "password": {"$ne": ""}})
    assert (finding.kind, finding.location, finding.detail) == ("nosql-operator", "body.password", "$ne")


def test_operator_nested_in_list_is_flagged():
    [finding] = scan_json({"filters": [{"age": {"$gt": 0}}]})
    assert finding.location == "body.filters[0].age"


def test_operator_in_query_bracket_syntax_is_flagged():
    [finding] = scan_query([("password[$ne]", "x")])
    assert (finding.location, finding.detail) == ("query.password", "$ne")


def test_dollar_inside_a_value_is_not_an_operator():
    assert scan_json({"price": "$15", "note": "costs $ne"}) == []


def test_finding_never_contains_the_raw_value():
    [finding] = scan_json({"password": {"$ne": "my-secret-guess"}})
    assert "my-secret-guess" not in repr(finding)


def test_deep_nesting_does_not_crash():
    node: dict = {}
    root = node
    for _ in range(500):
        node["x"] = {}
        node = node["x"]
    assert [(f.kind, f.detail) for f in scan_json(root)] == [("oversized-input", "too-deep")]
