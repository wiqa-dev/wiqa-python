from wiqa import mass
from wiqa.context import collect


def test_privileged_request_fields_are_collected_once_and_not_changed_by_app_mutation():
    body = {"role": "admin"}
    inputs = collect([], body, [], "/", [])
    snapshot = inputs.mass_fields
    body["role"] = "user"
    body["balance"] = 100

    assert mass._fields_of(inputs) is snapshot
    assert mass._fields_of(inputs) == [("role", "admin")]
    assert mass.check_fields(inputs, {"role": "admin"}, "user") is not None
    assert mass.check_fields(inputs, {"role": "user"}, "user") is None
