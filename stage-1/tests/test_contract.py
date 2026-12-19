"""Comprehensive Stage 1 contract, check-order, validation, lifecycle & export/import tests."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from app.main import create_app


def make_client(tmp_path: Path) -> TestClient:
    app = create_app(str(tmp_path / "data"))
    return TestClient(app)


def default_reset_body() -> dict:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [3, 0],  # intentionally unsorted to verify order preservation
            },
            {
                "deployment_id": "d1-a",
                "team_id": "t1",
                "criticality": 4,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            },
            {
                "deployment_id": "d2",
                "team_id": "t2",
                "criticality": 2,
                "windows": [1, 4],
            },
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


def auth(tok: str, key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {tok}"}
    if key is not None:
        h["Idempotency-Key"] = key
    return h


def test_pre_reset_lifecycle_and_export_import(tmp_path: Path) -> None:
    with make_client(tmp_path) as c:
        assert c.get("/health").status_code == 200
        # Before first reset, authenticated endpoints return 401
        r = c.get("/summary", headers=auth("tok-ops"))
        assert r.status_code == 401
        assert r.json()["error"]["code"] == "unauthenticated"

        # Pre-reset export works cleanly and round-trips through import
        exp = c.get("/_test/export")
        assert exp.status_code == 200
        doc = exp.json()
        assert doc["state"]["initialized"] is False
        assert doc["state"]["tokens"] is None

        imp = c.post("/_test/import", json=doc)
        assert imp.status_code == 204

        # Inconsistent uninitialized state is rejected with 422
        bad_doc = copy.deepcopy(doc)
        bad_doc["state"]["tokens"] = {"feed": "a", "scanner": "b", "ops": "c", "teams": {}}
        assert c.post("/_test/import", json=bad_doc).status_code == 422


def test_check_order_precedence_matrix(tmp_path: Path) -> None:
    with make_client(tmp_path) as c:
        assert c.post("/_test/reset", json=default_reset_body()).status_code == 204

        # 1. Bad token + bad body -> 401 (not 422)
        r = c.post("/releases", headers=auth("wrong", "k1"), content=b"{bad")
        assert r.status_code == 401 and r.json()["error"]["code"] == "unauthenticated"

        # 2. Wrong role + unknown path ID + bad body -> 403 (not 404 or 422)
        r = c.post(
            "/deployments/no-such-dep/scans",
            headers=auth("tok-feed", "k2"),
            content=b"{bad",
        )
        assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"

        r = c.post(
            "/deployments/d1/changes",
            headers=auth("tok-t2", "k3"),
            json={"day": 0, "criticality": 5},
        )
        assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"

        # 3. Unknown path ID + missing Idempotency-Key + bad body -> 404 (not 422)
        r = c.post(
            "/deployments/no-such-dep/scans",
            headers=auth("tok-scanner"),
            content=b"{bad",
        )
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"

        r = c.post(
            "/advisories/no-such-adv/exploited",
            headers=auth("tok-feed"),
            content=b"{bad",
        )
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"

        # 4. Team isolation: other team's deployment -> 404, not 403
        r = c.get("/deployments/d1", headers=auth("tok-t2"))
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"

        # Other team's deployment_id on /exposures with invalid limit -> 404 before 422
        r = c.get("/exposures?deployment_id=d1&limit=999", headers=auth("tok-t2"))
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"

        # 5. Valid request establishes key, then invalid body with same key -> 422 (Step 4 before Step 5)
        r = c.post(
            "/releases",
            headers=auth("tok-feed", "rel-1"),
            json={"package": "libz", "version": "1.0.0", "day": 5},
        )
        assert r.status_code == 201

        r = c.post(
            "/releases",
            headers=auth("tok-feed", "rel-1"),
            json={"package": "BAD_PKG", "version": "1.0.0", "day": 5},
        )
        assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed"

        # Advance highest_accepted_day to 10
        r = c.post(
            "/releases",
            headers=auth("tok-feed", "rel-2"),
            json={"package": "libz", "version": "1.1.0", "day": 10},
        )
        assert r.status_code == 201

        # 6. Replay with matching canonical body (different key order) + stale day=5 -> original 201 (Step 5 before Step 6)
        r = c.post(
            "/releases",
            headers=auth("tok-feed", "rel-1"),
            content=b'{"day":5,"version":"1.0.0","package":"libz"}',
        )
        assert r.status_code == 201
        assert r.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 5}}

        # 7. Reused key with different body + stale day=1 -> 409 idempotency_key_reuse (Step 5 before Step 6)
        r = c.post(
            "/releases",
            headers=auth("tok-feed", "rel-1"),
            json={"package": "libz", "version": "1.2.0", "day": 1},
        )
        assert r.status_code == 409 and r.json()["error"]["code"] == "idempotency_key_reuse"

        # 8. Fresh key with stale day=1 + already released version -> 409 stale_time (Step 6 before Step 7), AND cached!
        r = c.post(
            "/releases",
            headers=auth("tok-feed", "stale-k"),
            json={"package": "libz", "version": "1.0.0", "day": 1},
        )
        assert r.status_code == 409 and r.json()["error"]["code"] == "stale_time"

        # Replay stale-k with same body -> same 409 stale_time; different body -> 409 idempotency_key_reuse
        r2 = c.post(
            "/releases",
            headers=auth("tok-feed", "stale-k"),
            json={"package": "libz", "version": "1.0.0", "day": 1},
        )
        assert r2.status_code == 409 and r2.json()["error"]["code"] == "stale_time"
        r3 = c.post(
            "/releases",
            headers=auth("tok-feed", "stale-k"),
            json={"package": "libz", "version": "1.2.0", "day": 10},
        )
        assert r3.status_code == 409 and r3.json()["error"]["code"] == "idempotency_key_reuse"


def test_strict_json_regex_types_and_bounds(tmp_path: Path) -> None:
    with make_client(tmp_path) as c:
        assert c.post("/_test/reset", json=default_reset_body()).status_code == 204

        # Malformed / non-strict JSON
        for bad_raw in (
            b"",
            b"[]",
            b'{"package":"libz","package":"libz","version":"1.0.0","day":0}',  # dup key
            b'{"package":"libz","version":"1.0.0","day":NaN}',
            b'{"package":"libz","version":"1.0.0","day":Infinity}',
            b'{"package":"libz","version":"1.0.0","day":true}',  # bool as int
            b'{"package":"libz","version":"1.0.0","day":1.0}',  # float as int
            b'{"package":"libz","version":"1.0.0","day":0,"extra":1}',  # extra key
        ):
            r = c.post("/releases", headers=auth("tok-feed", "k"), content=bad_raw)
            assert r.status_code == 422, f"Expected 422 for {bad_raw!r}, got {r.status_code}"

        # Regex & version traps (trailing newline, leading zero, 10 digits, unicode digits)
        for bad_ver in (
            "1.0.0\n",
            "01.0.0",
            "1.00.0",
            "1000000000.0.0",
            "v1.0.0",
            "1.0",
            "1.0.0-rc1",
            "١.0.0",
        ):
            r = c.post(
                "/releases",
                headers=auth("tok-feed", "k"),
                json={"package": "libz", "version": bad_ver, "day": 0},
            )
            assert r.status_code == 422, f"Expected 422 for version {bad_ver!r}"

        # Max valid version (9 digits each) & 0.0.0
        for ok_ver, k in (("0.0.0", "v0"), ("999999999.999999999.999999999", "vmax")):
            r = c.post(
                "/releases",
                headers=auth("tok-feed", k),
                json={"package": "libz", "version": ok_ver, "day": 0},
            )
            assert r.status_code == 201

        # Advisory range validations
        for bad_ranges in (
            [],
            [{"introduced": "1.0.0", "fixed": "1.0.0"}],  # introduced == fixed
            [{"introduced": "2.0.0", "fixed": "1.0.0"}],  # introduced > fixed
            [{"introduced": "1.0.0"}],  # missing fixed
            [{"introduced": "1.0.0", "fixed": "2.0.0", "extra": 1}],
            [{"introduced": None, "fixed": None}] * 11,  # > 10 ranges
        ):
            r = c.post(
                "/advisories",
                headers=auth("tok-feed", "ak"),
                json={
                    "advisory_id": "A-bad",
                    "package": "libz",
                    "ranges": bad_ranges,
                    "severity": 50,
                    "likelihood": 100,
                    "day": 0,
                },
            )
            assert r.status_code == 422

        # Both null range is valid AND ranges order is preserved verbatim!
        raw_ranges = [
            {"introduced": "5.0.0", "fixed": None},
            {"introduced": None, "fixed": "1.0.0"},
            {"introduced": "2.0.0", "fixed": "3.0.0"},
        ]
        r = c.post(
            "/advisories",
            headers=auth("tok-feed", "a-order"),
            json={
                "advisory_id": "A-order",
                "package": "libz",
                "ranges": raw_ranges,
                "severity": 0,
                "likelihood": 1000,
                "day": 0,
            },
        )
        assert r.status_code == 201
        assert r.json()["advisory"]["ranges"] == raw_ranges
        g = c.get("/advisories/A-order", headers=auth("tok-ops"))
        assert g.status_code == 200
        assert g.json()["advisory"]["ranges"] == raw_ranges

        # Duplicate package in scan -> 422
        r = c.post(
            "/deployments/d1/scans",
            headers=auth("tok-scanner", "s-dup"),
            json={
                "day": 0,
                "packages": [
                    {"package": "libz", "version": "0.0.0"},
                    {"package": "libz", "version": "0.0.0"},
                ],
            },
        )
        assert r.status_code == 422

        # POST /deployments/{id}/changes validation
        for bad_chg in (
            {"day": 0},
            {"day": 0, "criticality": None},
            {"day": 0, "windows": []},
            {"day": 0, "windows": [1, 1]},
            {"day": 0, "windows": [7]},
            {"day": 0, "criticality": 6},
            {"day": 0, "criticality": True},
        ):
            r = c.post(
                "/deployments/d1/changes",
                headers=auth("tok-ops", "c-bad"),
                json=bad_chg,
            )
            assert r.status_code == 422

        # GET /exposures duplicate query params and strict limit/after
        for qs in (
            "limit=10&limit=20",
            "deployment_id=d1&deployment_id=d2",
            "after=d1/A1&after=d2/A2",
            "limit=0",
            "limit=501",
            "limit=+10",
            "limit=010",
            "limit=1_0",
            "limit= 10",
            "after=d1",
            "after=d1/A1/extra",
            "after=/A1",
            "after=d1/",
        ):
            r = c.get(f"/exposures?{qs}", headers=auth("tok-ops"))
            assert r.status_code == 422, f"Expected 422 for query ?{qs}"

        # Unknown route -> 404 JSON, wrong method -> 405 JSON
        r404 = c.get("/does-not-exist", headers=auth("tok-ops"))
        assert r404.status_code == 404 and r404.json()["error"]["code"] == "not_found"
        r405 = c.delete("/health")
        assert r405.status_code == 405 and r405.json()["error"]["code"] == "method_not_allowed"


def test_token_rotation_idempotency_and_used_tokens(tmp_path: Path) -> None:
    with make_client(tmp_path) as c:
        assert c.post("/_test/reset", json=default_reset_body()).status_code == 204

        # Cannot rotate ops role, or provide both role and team_id
        assert (
            c.post(
                "/tokens",
                headers=auth("tok-ops", "tk-bad1"),
                json={"role": "ops", "token": "new-ops", "day": 1},
            ).status_code
            == 422
        )
        assert (
            c.post(
                "/tokens",
                headers=auth("tok-ops", "tk-bad2"),
                json={"role": "feed", "team_id": "t1", "token": "new-f", "day": 1},
            ).status_code
            == 422
        )

        # Unknown team_id -> 404 not_found (cached in idempotency!)
        r_unk = c.post(
            "/tokens",
            headers=auth("tok-ops", "tk-unk"),
            json={"team_id": "no-team", "token": "fresh-tok", "day": 1},
        )
        assert r_unk.status_code == 404 and r_unk.json()["error"]["code"] == "not_found"
        # Retry cached refusal
        r_unk2 = c.post(
            "/tokens",
            headers=auth("tok-ops", "tk-unk"),
            json={"team_id": "no-team", "token": "fresh-tok", "day": 1},
        )
        assert r_unk2.status_code == 404

        # Feed publishes a release under tok-feed
        r = c.post(
            "/releases",
            headers=auth("tok-feed", "feed-k1"),
            json={"package": "libz", "version": "1.0.0", "day": 2},
        )
        assert r.status_code == 201

        # Ops rotates feed token to tok-feed-2
        rot = c.post(
            "/tokens",
            headers=auth("tok-ops", "rot-1"),
            json={"role": "feed", "token": "tok-feed-2", "day": 3},
        )
        assert rot.status_code == 200
        assert rot.json() == {"token": {"role": "feed", "day": 3}}
        assert "tok-feed-2" not in rot.text  # response never echoes token

        # Retry of POST /tokens itself returns cached 200 (not 409 token_taken!)
        rot_retry = c.post(
            "/tokens",
            headers=auth("tok-ops", "rot-1"),
            json={"role": "feed", "token": "tok-feed-2", "day": 3},
        )
        assert rot_retry.status_code == 200 and rot_retry.json() == rot.json()

        # Old token immediately returns 401
        assert (
            c.post(
                "/releases",
                headers=auth("tok-feed", "feed-k1"),
                json={"package": "libz", "version": "1.0.0", "day": 2},
            ).status_code
            == 401
        )

        # New token replays feed's old idempotency key (caller-scoped, not token-scoped!)
        replay = c.post(
            "/releases",
            headers=auth("tok-feed-2", "feed-k1"),
            json={"package": "libz", "version": "1.0.0", "day": 2},
        )
        assert replay.status_code == 201
        assert replay.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 2}}

        # Rotating back to previously-held tok-feed -> 409 token_taken
        back = c.post(
            "/tokens",
            headers=auth("tok-ops", "rot-2"),
            json={"role": "feed", "token": "tok-feed", "day": 4},
        )
        assert back.status_code == 409 and back.json()["error"]["code"] == "token_taken"


def test_exposure_lifecycle_pagination_summary_and_export_roundtrip(tmp_path: Path) -> None:
    with make_client(tmp_path) as c:
        assert c.post("/_test/reset", json=default_reset_body()).status_code == 204

        for ver, k in (("1.0.0", "r1"), ("1.1.0", "r2"), ("1.2.0", "r3"), ("1.10.0", "r4")):
            assert (
                c.post(
                    "/releases",
                    headers=auth("tok-feed", k),
                    json={"package": "libz", "version": ver, "day": 0},
                ).status_code
                == 201
            )

        # Verify numerical semver: 1.9.0 < 1.10.0 (backport release allowed)
        assert (
            c.post(
                "/releases",
                headers=auth("tok-feed", "r5"),
                json={"package": "libz", "version": "1.9.0", "day": 0},
            ).status_code
            == 201
        )

        # Four advisories testing all four fix_by severity bands (90->+7, 70->+30, 40->+90, 39->+180)
        for aid, sev, fixed in (
            ("A-crit", 90, "1.2.0"),
            ("A-high", 70, "1.10.0"),
            ("A-med", 40, "1.2.0"),
            ("A-low", 39, "1.2.0"),
        ):
            assert (
                c.post(
                    "/advisories",
                    headers=auth("tok-feed", f"adv-{aid}"),
                    json={
                        "advisory_id": aid,
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": fixed}],
                        "severity": sev,
                        "likelihood": 100,
                        "day": 2,
                    },
                ).status_code
                == 201
            )

        # Scan d1 and d1-a on day 4 with 1.0.0
        for did in ("d1", "d1-a", "d2"):
            r = c.post(
                f"/deployments/{did}/scans",
                headers=auth("tok-scanner", f"sc-{did}-1"),
                json={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
            )
            assert r.status_code == 200
            if did == "d1":
                assert r.json()["deployment"]["windows"] == [3, 0]

        # Moving d1 from 1.0.0 -> 1.1.0 (still vulnerable) preserves opened_day=4 and fix_by!
        assert (
            c.post(
                "/deployments/d1/scans",
                headers=auth("tok-scanner", "sc-d1-2"),
                json={"day": 6, "packages": [{"package": "libz", "version": "1.1.0"}]},
            ).status_code
            == 200
        )

        # Changes on d1 update criticality/windows without altering fix_by
        chg = c.post(
            "/deployments/d1/changes",
            headers=auth("tok-ops", "chg-d1"),
            json={"day": 7, "criticality": 5, "windows": [5, 2]},
        )
        assert chg.status_code == 200
        assert chg.json()["deployment"]["windows"] == [5, 2]

        # Verify tuple pagination trap: "d1" < "d1-a" even though "d1/" > "d1-" in ASCII!
        page1 = c.get("/exposures?limit=4", headers=auth("tok-t1")).json()
        assert len(page1["exposures"]) == 4
        assert page1["has_more"] is True
        assert all(e["deployment_id"] == "d1" for e in page1["exposures"])
        by_aid = {e["advisory_id"]: e for e in page1["exposures"]}
        assert by_aid["A-crit"]["opened_day"] == 4 and by_aid["A-crit"]["fix_by"] == 11
        assert by_aid["A-crit"]["version"] == "1.1.0"
        assert by_aid["A-high"]["fix_by"] == 34
        assert by_aid["A-med"]["fix_by"] == 94
        assert by_aid["A-low"]["fix_by"] == 184

        last = page1["exposures"][-1]
        cursor = f"{last['deployment_id']}/{last['advisory_id']}"
        page2 = c.get(f"/exposures?limit=10&after={cursor}", headers=auth("tok-t1")).json()
        # Must include all 4 exposures of "d1-a" (and NONE of team t2's "d2")!
        assert len(page2["exposures"]) == 4
        assert page2["has_more"] is False
        assert all(e["deployment_id"] == "d1-a" for e in page2["exposures"])

        # Close and reopen on the same day (day 12): resets opened_day=12, fix_by=12+7=19
        assert (
            c.post(
                "/deployments/d2/scans",
                headers=auth("tok-scanner", "sc-d2-close"),
                json={"day": 12, "packages": []},
            ).status_code
            == 200
        )
        assert (
            c.post(
                "/deployments/d2/scans",
                headers=auth("tok-scanner", "sc-d2-reopen"),
                json={"day": 12, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ).status_code
            == 200
        )
        d2_exps = {
            e["advisory_id"]: e
            for e in c.get("/exposures?deployment_id=d2", headers=auth("tok-t2")).json()["exposures"]
        }
        assert d2_exps["A-crit"]["opened_day"] == 12 and d2_exps["A-crit"]["fix_by"] == 19
        assert d2_exps["A-crit"]["overdue"] is False

        # Flag A-crit exploited on day 12; d1 & d1-a A-crit (fix_by=11) are overdue on day 12!
        assert (
            c.post(
                "/advisories/A-crit/exploited",
                headers=auth("tok-feed", "exp-1"),
                json={"day": 12},
            ).status_code
            == 200
        )
        summary = c.get("/summary", headers=auth("tok-ops")).json()
        # Exact expected risk on day 12:
        # d1 (crit=5): A-crit(90*10*5=4500)*5=22500, A-high(70)*5=350, A-med(40)*5=200, A-low(39)*5=195 -> 23245
        # d1-a (crit=4): A-crit(90*10*5=4500)*4=18000, A-high(70)*4=280, A-med(40)*4=160, A-low(39)*4=156 -> 18596
        # d2 (crit=2): A-crit(90*10*1=900)*2=1800, A-high(70)*2=140, A-med(40)*2=80, A-low(39)*2=78 -> 2098
        assert summary == {
            "day": 12,
            "open_exposures": 12,
            "overdue": 2,
            "exploited_open": 3,
            "risk": 23245 + 18596 + 2098,
        }

        # Export, reset to empty, then import and verify exact restoration + invalid import rejection
        exported = c.get("/_test/export").json()
        assert (
            c.post(
                "/_test/reset",
                json={
                    "teams": [],
                    "deployments": [],
                    "feed_token": "f",
                    "scanner_token": "s",
                    "ops_token": "o",
                },
            ).status_code
            == 204
        )
        assert c.get("/summary", headers=auth("o")).json()["open_exposures"] == 0

        # Tampered export rejected atomically with 422
        tampered = copy.deepcopy(exported)
        tampered["state"]["highest_accepted_day"] = 999
        assert c.post("/_test/import", json=tampered).status_code == 422
        assert c.post("/_test/import", json={"foreign": True}).status_code == 422
        # Still empty after failed imports
        assert c.get("/summary", headers=auth("o")).json()["open_exposures"] == 0

        # Valid import restores everything including idempotency & summary
        assert c.post("/_test/import", json=exported).status_code == 204
        assert c.get("/summary", headers=auth("tok-ops")).json() == summary
        # Replay old idempotency key from before export
        assert (
            c.post(
                "/deployments/d1/changes",
                headers=auth("tok-ops", "chg-d1"),
                json={"day": 7, "criticality": 5, "windows": [5, 2]},
            ).status_code
            == 200
        )
