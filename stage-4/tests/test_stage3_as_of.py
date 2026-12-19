"""Stage 3 tests: Reading the past (`as_of`), exact §4 check ordering & lifecycle corners."""
from __future__ import annotations

from pathlib import Path

from starlette.testclient import TestClient

from app.main import create_app


def _hdr(token: str, key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {token}"}
    if key is not None:
        h["Idempotency-Key"] = key
    return h


def _base_reset() -> dict:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 4, "windows": [1, 4]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


def test_as_of_validation_and_exact_section4_check_order(tmp_path: Path) -> None:
    app = create_app(str(tmp_path / "data"))
    with TestClient(app) as client:
        assert client.post("/_test/reset", json=_base_reset()).status_code == 204
        # Advance highest_accepted_day to 5
        assert client.post(
            "/releases",
            headers=_hdr("tok-feed", "r1"),
            json={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 5},
        ).status_code == 201

        # Invalid as_of syntax / bounds -> 422 on all 3 endpoints
        bad_vals = ["", "-1", "+0", "00", "01", "1.0", " 1", "1 ", "1_0", "6", "999", "١", "1" * 33]
        for val in bad_vals:
            for url in (f"/exposures?as_of={val}", f"/summary?as_of={val}", f"/deployments/d1?as_of={val}"):
                r = client.get(url, headers=_hdr("tok-ops"))
                assert r.status_code == 422, f"{url} returned {r.status_code}: {r.text}"
                assert r.json()["error"]["code"] == "validation_failed"

        # Duplicate as_of -> 422
        assert client.get("/exposures?as_of=1&as_of=2", headers=_hdr("tok-ops")).status_code == 422
        assert client.get("/summary?as_of=1&as_of=2", headers=_hdr("tok-ops")).status_code == 422
        assert client.get("/deployments/d1?as_of=1&as_of=2", headers=_hdr("tok-ops")).status_code == 422

        # §4 Precedence:
        # 1. GET /exposures: query 422 (as_of) BEFORE deployment_id 404 (unknown or other team)
        r = client.get("/exposures?deployment_id=unknown&as_of=999", headers=_hdr("tok-ops"))
        assert r.status_code == 422
        r = client.get("/exposures?deployment_id=d2&as_of=999", headers=_hdr("tok-t1"))
        assert r.status_code == 422

        # 2. GET /deployments/{id}: path 404 BEFORE as_of 422
        r = client.get("/deployments/unknown?as_of=999", headers=_hdr("tok-ops"))
        assert r.status_code == 404
        r = client.get("/deployments/d2?as_of=999", headers=_hdr("tok-t1"))
        assert r.status_code == 404

        # 3. GET /summary: 403 BEFORE as_of 422
        r = client.get("/summary?as_of=999", headers=_hdr("tok-t1"))
        assert r.status_code == 403
        r = client.get("/summary?as_of=999", headers=_hdr("tok-feed"))
        assert r.status_code == 403


def test_as_of_full_lifecycle_and_end_of_day_exactness(tmp_path: Path) -> None:
    app = create_app(str(tmp_path / "data"))
    with TestClient(app) as client:
        assert client.post("/_test/reset", json=_base_reset()).status_code == 204

        # Day 0: release libz 1.0.0, 1.0.1, 2.0.0 and api 1.0.0 (requires libz)
        for k, body in [
            ("r1", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}),
            ("r2", {"ecosystem": "wren", "package": "libz", "version": "1.0.1", "day": 0}),
            ("r3", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0}),
            ("r4", {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
                    "requires": [{"package": "libz", "range": {"introduced": None, "fixed": None}}]}),
        ]:
            assert client.post("/releases", headers=_hdr("tok-feed", k), json=body).status_code == 201

        # Advisory A1 on libz < 2.0.0, severity 95 (fix_by = opened_day + 7)
        assert client.post(
            "/advisories",
            headers=_hdr("tok-feed", "a1"),
            json={
                "advisory_id": "A1",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                "severity": 95,
                "likelihood": 500,
                "day": 0,
            },
        ).status_code == 201

        # Day 1: d1 scans libz 1.0.0 alone (opens A1: opened_day=1, fix_by=8, via=["libz"])
        assert client.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "s1"),
            json={"day": 1, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
        ).status_code == 200

        # Day 2: d1 same-day multiple changes -> end-of-day criticality=5, windows=[2, 5]
        assert client.post(
            "/deployments/d1/changes",
            headers=_hdr("tok-ops", "c1"),
            json={"day": 2, "criticality": 3},
        ).status_code == 200
        assert client.post(
            "/deployments/d1/changes",
            headers=_hdr("tok-ops", "c2"),
            json={"day": 2, "windows": [2, 5]},
        ).status_code == 200
        assert client.post(
            "/deployments/d1/changes",
            headers=_hdr("tok-ops", "c3"),
            json={"day": 2, "criticality": 5},
        ).status_code == 200

        # Day 3: d1 scans libz 1.0.1 + api 1.0.0 (stays open, same opened_day=1, version->1.0.1, via->["api"])
        assert client.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "s2"),
            json={"day": 3, "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.1"},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            ]},
        ).status_code == 200

        # Day 4: d2 same-day open+close (scan libz 1.0.0 then libz 2.0.0) -> must NOT appear at day 4!
        assert client.post(
            "/deployments/d2/scans",
            headers=_hdr("tok-scanner", "s-d2-open"),
            json={"day": 4, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
        ).status_code == 200
        assert client.post(
            "/deployments/d2/scans",
            headers=_hdr("tok-scanner", "s-d2-close"),
            json={"day": 4, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}]},
        ).status_code == 200

        # Day 6: A1 flagged exploited
        assert client.post(
            "/advisories/A1/exploited",
            headers=_hdr("tok-feed", "exp1"),
            json={"day": 6},
        ).status_code == 200

        # Day 10: d1 closes A1 then reopens A1 on SAME day 10 (opened_day=10, fix_by=17)
        assert client.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "s3-close"),
            json={"day": 10, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}]},
        ).status_code == 200
        assert client.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "s3-reopen"),
            json={"day": 10, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
        ).status_code == 200

        # Day 12: d1 closes A1 completely -> d1 now has 0 LIVE open exposures!
        assert client.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "s4-final-close"),
            json={"day": 12, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}]},
        ).status_code == 200

        # Verify Day 0: unscanned deployment -> last_scan_day null, packages [], 0 exposures
        d1_0 = client.get("/deployments/d1?as_of=0", headers=_hdr("tok-ops")).json()["deployment"]
        assert d1_0["last_scan_day"] is None
        assert d1_0["packages"] == []
        assert d1_0["criticality"] == 2
        assert d1_0["windows"] == [0, 3]
        assert client.get("/exposures?as_of=0", headers=_hdr("tok-ops")).json()["exposures"] == []
        assert client.get("/summary?as_of=0", headers=_hdr("tok-ops")).json() == {
            "day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0,
        }

        # Verify Day 1: d1 open (crit=2, ver=1.0.0, via=["libz"], not exploited, not overdue)
        e1 = client.get("/exposures?as_of=1", headers=_hdr("tok-ops")).json()["exposures"]
        assert len(e1) == 1
        assert e1[0]["version"] == "1.0.0"
        assert e1[0]["via"] == ["libz"]
        assert e1[0]["opened_day"] == 1 and e1[0]["fix_by"] == 8
        assert e1[0]["exploited"] is False and e1[0]["overdue"] is False
        assert client.get("/summary?as_of=1", headers=_hdr("tok-ops")).json() == {
            "day": 1, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 2 * 95,
        }

        # Verify Day 2: criticality=5, windows=[2, 5] reflected in deployment & summary risk
        d1_2 = client.get("/deployments/d1?as_of=2", headers=_hdr("tok-ops")).json()["deployment"]
        assert d1_2["criticality"] == 5 and d1_2["windows"] == [2, 5] and d1_2["last_scan_day"] == 1
        assert client.get("/summary?as_of=2", headers=_hdr("tok-ops")).json()["risk"] == 5 * 95

        # Verify Day 3: version=1.0.1, via=["api"], same opened_day=1
        e3 = client.get("/exposures?as_of=3", headers=_hdr("tok-ops")).json()["exposures"]
        assert len(e3) == 1 and e3[0]["version"] == "1.0.1" and e3[0]["via"] == ["api"] and e3[0]["opened_day"] == 1

        # Verify Day 4: d2's same-day open+close excluded
        e4 = client.get("/exposures?as_of=4", headers=_hdr("tok-ops")).json()["exposures"]
        assert [x["deployment_id"] for x in e4] == ["d1"]

        # Verify Day 5 (before exploited_day=6) vs Day 6 (exploited_day=6)
        assert client.get("/exposures?as_of=5", headers=_hdr("tok-ops")).json()["exposures"][0]["exploited"] is False
        assert client.get("/summary?as_of=5", headers=_hdr("tok-ops")).json()["risk"] == 5 * 95
        assert client.get("/exposures?as_of=6", headers=_hdr("tok-ops")).json()["exposures"][0]["exploited"] is True
        assert client.get("/summary?as_of=6", headers=_hdr("tok-ops")).json() == {
            "day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 5 * 95 * 10,
        }

        # Verify intermediate zero-request days: Day 8 (not overdue) vs Day 9 (overdue: 9 > 8!)
        assert client.get("/exposures?as_of=8", headers=_hdr("tok-ops")).json()["exposures"][0]["overdue"] is False
        assert client.get("/summary?as_of=8", headers=_hdr("tok-ops")).json()["risk"] == 5 * 95 * 10
        assert client.get("/exposures?as_of=9", headers=_hdr("tok-ops")).json()["exposures"][0]["overdue"] is True
        assert client.get("/summary?as_of=9", headers=_hdr("tok-ops")).json() == {
            "day": 9, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 5 * 95 * 10 * 5,
        }

        # Verify Day 10: reopened episode has opened_day=10, fix_by=17, overdue=False, version=1.0.0, via=["libz"]
        e10 = client.get("/exposures?as_of=10", headers=_hdr("tok-ops")).json()["exposures"]
        assert len(e10) == 1
        assert e10[0]["opened_day"] == 10 and e10[0]["fix_by"] == 17
        assert e10[0]["overdue"] is False and e10[0]["exploited"] is True
        assert e10[0]["version"] == "1.0.0" and e10[0]["via"] == ["libz"]

        # Verify Day 12 (live): 0 open exposures
        assert client.get("/exposures", headers=_hdr("tok-ops")).json()["exposures"] == []
        assert client.get("/summary", headers=_hdr("tok-ops")).json()["open_exposures"] == 0

        # Verify team isolation with as_of
        assert len(client.get("/exposures?as_of=9", headers=_hdr("tok-t1")).json()["exposures"]) == 1
        assert client.get("/exposures?as_of=9", headers=_hdr("tok-t2")).json()["exposures"] == []
