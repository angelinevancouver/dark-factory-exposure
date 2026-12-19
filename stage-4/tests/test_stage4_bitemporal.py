"""Late scans replay by event day and are filtered by acceptance order."""
import pytest
from starlette.testclient import TestClient

from app.main import create_app
from test_stage3_as_of import _base_reset, _hdr


@pytest.mark.parametrize("cross_before_scan", [False, True])
def test_same_day_scan_visibility(tmp_path, cross_before_scan):
    with TestClient(create_app(str(tmp_path))) as client:
        assert client.post("/_test/reset", json=_base_reset()).status_code == 204

        def post(path, role, key, status, **data):
            response = client.post(path, headers=_hdr(f"tok-{role}", key), json=data)
            assert response.status_code == status, response.text
            return response

        post("/releases", "feed", "r", 201,
             ecosystem="plain", package="lib", version="1.0.0", day=0)
        post("/advisories", "feed", "a", 201, advisory_id="A",
             ecosystem="plain", package="lib", severity=95, likelihood=0,
             ranges=[{"introduced": None, "fixed": None}], day=0)
        scan = "/deployments/d1/scans"
        post(scan, "scanner", "s1", 200, day=5,
             packages=[{"ecosystem": "plain", "package": "lib", "version": "1.0.0"}])
        if cross_before_scan:
            post("/plans", "ops", "p", 201, day=6, slots=0)
        result = post(scan, "scanner", "s2", 200, day=5, packages=[])
        if not cross_before_scan:
            post("/plans", "ops", "p", 201, day=6, slots=0)
        assert post(scan, "scanner", "s2", 200, day=5, packages=[]).json() == result.json()

        def verify():
            for query, count in [("as_of=5", 0), ("as_of=5&known=5", int(cross_before_scan))]:
                rows = client.get(f"/exposures?{query}", headers=_hdr("tok-ops"))
                summary = client.get(f"/summary?{query}", headers=_hdr("tok-ops"))
                assert len(rows.json()["exposures"]) == count
                assert summary.json()["open_exposures"] == count

        verify()
        export = client.get("/_test/export").json()
        assert client.post("/_test/import", json=export).status_code == 204
        verify()



def test_late_scan_limited_to_gap_and_current_scan_response(tmp_path):
    with TestClient(create_app(str(tmp_path))) as client:
        assert client.post("/_test/reset", json=_base_reset()).status_code == 204
        for version in ("1.0.0", "2.0.0"):
            assert client.post("/releases", headers=_hdr("tok-feed", f"release-{version}"),
                               json={"package": "lib", "day": 0, "version": version}).status_code == 201
        assert client.post("/advisories", headers=_hdr("tok-feed", "adv"), json={
            "advisory_id": "A", "package": "lib", "severity": 90, "likelihood": 0, "day": 0,
            "ranges": [{"introduced": None, "fixed": "2.0.0"}],
        }).status_code == 201

        def scan(day, version, key):
            return client.post("/deployments/d1/scans", headers=_hdr("tok-scanner", key), json={
                "day": day, "packages": [{"package": "lib", "version": version}],
            })

        head = scan(20, "2.0.0", "newest")
        assert head.status_code == 200
        late = scan(6, "1.0.0", "late")
        assert late.status_code == 200
        assert late.json() == head.json()
        assert scan(6, "1.0.0", "late").json() == head.json()
        stale = scan(5, "1.0.0", "stale")
        assert stale.status_code == 409
        assert stale.json()["error"]["code"] == "stale_time"
        assert scan(5, "1.0.0", "stale").json() == stale.json()

        ops = _hdr("tok-ops")
        for day, opened in ((5, False), (6, True), (19, True), (20, False)):
            response = client.get(f"/exposures?as_of={day}", headers=ops)
            got = response.json()["exposures"]
            if opened:
                assert [(r["opened_day"], r["fix_by"], r["version"], r["via"]) for r in got] == [
                    (6, 13, "1.0.0", ["lib"]),
                ]
            else:
                assert got == []
        assert client.get("/summary?as_of=6&known=19", headers=ops).json()["open_exposures"] == 0
        assert client.get("/summary", headers=ops).json()["day"] == 20
        assert client.get("/deployments/d1?as_of=6", headers=ops).json()["deployment"]["last_scan_day"] == 6

        for query in ("known=6", "as_of=6&known=5", "as_of=6&known=21",
                      "as_of=6&known=6&known=6", "as_of=6&known=+6", "as_of=6&known=06"):
            for path in ("/exposures", "/summary"):
                assert client.get(f"{path}?{query}", headers=ops).status_code == 422
        assert client.get("/exposures?deployment_id=nope&as_of=6&known=5", headers=ops).status_code == 422
        assert client.get("/summary?as_of=6&known=5", headers=_hdr("tok-t1")).status_code == 403
