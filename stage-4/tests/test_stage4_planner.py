"""Planner prioritization under accepted risk and unconfirmed upgrades."""
from starlette.testclient import TestClient

from app.main import create_app
from test_stage3_as_of import _base_reset
from test_stage4_upgrade import post, publish, scan


def _reset(client, config):
    assert client.post("/_test/reset", json=config).status_code == 204
    for index, version in enumerate(("1.0.0", "2.0.0")):
        post(client, "/releases", f"r{index}", 201, day=0, package="lib", version=version)
    publish(client)
    for dep in config["deployments"]:
        did = dep["deployment_id"]
        scan(client, did, "1.0.0", 0, did)


def _planned(client, day, slots=1):
    plan = post(client, "/plans", f"plan{day}", 201, "ops", day=day, slots=slots)["plan"]
    return [row["deployment_id"] for row in plan["upgrades"]]


def _dep(did, tid, criticality):
    return {"deployment_id": did, "team_id": tid, "criticality": criticality, "windows": [0, 1, 2, 3, 4, 5, 6]}


def test_accepted_pair_leaves_the_fixing_slot_for_unaccepted_pair(tmp_path):
    config = {**_base_reset(), "deployments": [_dep("d1", "t1", 5), _dep("d2", "t2", 3)]}
    with TestClient(create_app(str(tmp_path))) as client:
        _reset(client, config)
        post(client, "/acceptances", "a", 201, "t1", deployment_id="d1", advisory_id="A", day=1, until=3)
        assert _planned(client, 1) == ["d2"]


def test_team_with_no_confirmations_loses_scarce_slot(tmp_path):
    config = {**_base_reset(), "deployments": [_dep("d1", "t1", 5), _dep("d2", "t2", 3)]}
    with TestClient(create_app(str(tmp_path))) as client:
        _reset(client, config)
        assert _planned(client, 1) == ["d1"]
        assert _planned(client, 2) == ["d2"]


def test_unreported_attempt_discount_is_distinct_from_team_outage(tmp_path):
    config = {**_base_reset(), "deployments": [
        _dep("d1", "t1", 5), _dep("d2", "t1", 4), _dep("d3", "t1", 5),
    ]}
    with TestClient(create_app(str(tmp_path))) as client:
        _reset(client, config)
        assert sorted(_planned(client, 1, slots=2)) == ["d1", "d3"]
        scan(client, "d3", "2.0.0", 2, "confirmed")
        assert _planned(client, 2) == ["d2"]
        scan(client, "d1", "1.0.0", 3, "attempt-observed")
        assert _planned(client, 3) == ["d1"]
