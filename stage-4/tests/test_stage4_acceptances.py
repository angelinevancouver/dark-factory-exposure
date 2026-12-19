"""Accepted risk suppresses overdue weight and expires by effective day."""
from test_stage3_as_of import _hdr
from test_stage4_advisories import fleet, rows  # noqa: F401


def test_acceptance_contract(fleet):
    def accept(key, *, role="t1", did="d1", aid="A", day=10, until=12, **extra):
        return fleet.post("/acceptances", headers=_hdr(f"tok-{role}", key), json={
            "deployment_id": did, "advisory_id": aid, "day": day, "until": until, **extra,
        })

    assert fleet.post("/advisories/A/exploited", headers=_hdr("tok-feed", "x"),
                      json={"day": 2}).status_code == 200
    assert fleet.post("/advisories/A/amendments", headers=_hdr("tok-feed", "sev"),
                      json={"day": 2, "severity": 95}).status_code == 200
    assert accept("bad", **{"from": 10}).status_code == 422
    assert accept("invalid-until", until=9).status_code == 422
    assert accept("bad-role", role="feed").status_code == 403
    first = accept("a1")
    assert first.status_code == 201
    assert first.json() == {"acceptance": {"deployment_id": "d1", "advisory_id": "A", "from": 10, "until": 12}}
    assert accept("a1").json() == first.json()
    assert accept("stale", did="missing", day=9).json()["error"]["code"] == "stale_time"
    assert accept("missing", did="missing").json()["error"]["code"] == "not_found"
    assert accept("other-team", did="d2").json()["error"]["code"] == "not_found"
    assert accept("not-exposed", aid="missing").json()["error"]["code"] == "not_exposed"
    assert accept("a2", role="ops", until=15).status_code == 201
    assert rows(fleet)[0]["accepted_until"] == 15
    assert rows(fleet)[0]["overdue"] is False
    assert rows(fleet, as_of=9, known=9)[0]["accepted_until"] is None
    assert fleet.get("/summary", headers=_hdr("tok-ops")).json() == {
        "day": 10, "open_exposures": 1, "exploited_open": 1, "overdue": 0, "risk": 0,
    }
    assert fleet.post("/plans", headers=_hdr("tok-ops", "advance"),
                      json={"day": 16, "slots": 0}).status_code == 201
    assert rows(fleet)[0]["accepted_until"] is None
    assert rows(fleet)[0]["overdue"] is True
    assert fleet.get("/summary", headers=_hdr("tok-ops")).json()["risk"] == 9500
