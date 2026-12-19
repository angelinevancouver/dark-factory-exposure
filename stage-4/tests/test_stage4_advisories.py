"""Advisory lifecycle, temporal severity, and late exploitation."""
import pytest
from starlette.testclient import TestClient

from app.main import create_app
from test_stage3_as_of import _base_reset, _hdr


@pytest.fixture
def fleet(tmp_path):
    with TestClient(create_app(str(tmp_path))) as client:
        assert client.post("/_test/reset", json=_base_reset()).status_code == 204
        for index, version in enumerate(("1.0.0", "2.0.0")):
            assert client.post("/releases", headers=_hdr("tok-feed", f"r{index}"),
                               json={"package": "lib", "version": version, "day": 0}).status_code == 201
        pub = client.post("/advisories", headers=_hdr("tok-feed", "a"), json={
            "advisory_id": "A", "package": "lib", "day": 1,
            "ranges": [{"introduced": None, "fixed": "2.0.0"}],
            "severity": 60, "likelihood": 0,
        })
        assert pub.status_code == 201
        assert pub.json()["advisory"]["amended_day"] is None
        assert pub.json()["advisory"]["withdrawn_day"] is None
        for did, version in (("d1", "1.0.0"), ("d2", "2.0.0")):
            assert client.post(f"/deployments/{did}/scans", headers=_hdr("tok-scanner", did),
                               json={"day": 1, "packages": [{"package": "lib", "version": version}]}).status_code == 200
        yield client


def rows(client, **query):
    response = client.get("/exposures", headers=_hdr("tok-ops"), params=query)
    assert response.status_code == 200, response.text
    return response.json()["exposures"]


def test_amendment_and_withdrawal(fleet):
    amend = "/advisories/A/amendments"
    post = lambda path, key, **body: fleet.post(path, headers=_hdr("tok-feed", key), json=body)
    assert post("/advisories/missing/amendments", "bad").status_code == 404
    assert post("/advisories/missing/withdrawal", "bad").status_code == 404
    for index, fields in enumerate(({}, {"ranges": None}, {"severity": None}, {"severity": True},
                                    {"ranges": [{"introduced": None, "fixed": "bad"}]})):
        assert post(amend, f"bad{index}", day=2, **fields).status_code == 422
    assert post(amend, "severity", day=2, severity=95).status_code == 200
    assert rows(fleet, as_of=1)[0]["fix_by"] == 91
    assert rows(fleet)[0]["fix_by"] == 8

    widened = post(amend, "widen", day=2, ranges=[{"introduced": None, "fixed": None}])
    assert widened.status_code == 200
    assert widened.json()["advisory"]["amended_day"] == 2
    assert [(row["deployment_id"], row["opened_day"]) for row in rows(fleet)] == [("d1", 1), ("d2", 2)]
    narrowed = post(amend, "narrow", day=3, severity=85, ranges=[{"introduced": "2.0.0", "fixed": None}])
    assert narrowed.status_code == 200
    assert [(row["deployment_id"], row["fix_by"]) for row in rows(fleet)] == [("d2", 32)]
    assert post(amend, "stale", day=2, severity=1).json()["error"]["code"] == "stale_time"

    withdraw = "/advisories/A/withdrawal"
    assert post(withdraw, "extra", day=3, severity=0).status_code == 422
    assert post(withdraw, "stale-w", day=2).json()["error"]["code"] == "stale_time"
    result = post(withdraw, "withdraw", day=4)
    assert result.status_code == 200
    assert result.json()["advisory"]["amended_day"] == 3
    assert result.json()["advisory"]["withdrawn_day"] == 4
    assert post(withdraw, "withdraw", day=4).json() == result.json()
    assert post(withdraw, "second", day=4).json()["error"]["code"] == "withdrawn"
    assert post(amend, "withdrawn-amend", day=4, severity=7).json()["error"]["code"] == "withdrawn"
    assert rows(fleet) == []
    assert [row["deployment_id"] for row in rows(fleet, as_of=3)] == ["d2"]


def test_late_exploited_flag_and_raw_idempotency(fleet):
    path = "/advisories/A/exploited"
    post = lambda key, **body: fleet.post(path, headers=_hdr("tok-feed", key), json=body)
    for i, since in enumerate((None, -1, 6, True)):
        assert post(f"bad{i}", day=5, since=since).status_code == 422
    before = post("pre", day=5, since=0)
    assert before.status_code == 409
    assert before.json()["error"]["code"] == "before_publication"
    assert post("pre", day=5, since=0).json() == before.json()
    got = post("retro", day=5, since=3)
    assert got.status_code == 200
    assert got.json()["advisory"]["exploited_day"] == 3
    assert rows(fleet, as_of=2)[0]["exploited"] is False
    assert rows(fleet, as_of=3)[0]["exploited"] is True
    assert rows(fleet, as_of=3, known=4)[0]["exploited"] is False
    assert fleet.post("/advisories/A/withdrawal", headers=_hdr("tok-feed", "w"),
                      json={"day": 5}).status_code == 200
    assert post("already", day=5, since=0).json()["error"]["code"] == "withdrawn"


def test_default_since_does_not_normalize_request_key(fleet):
    path = "/advisories/A/exploited"
    headers = _hdr("tok-feed", "f")
    assert fleet.post(path, headers=headers, json={"day": 5}).status_code == 200
    result = fleet.post(path, headers=headers, json={"day": 5, "since": 5})
    assert result.status_code == 409
    assert result.json()["error"]["code"] == "idempotency_key_reuse"
