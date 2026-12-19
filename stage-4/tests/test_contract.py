"""Comprehensive Stage 1 + Stage 2 HTTP API contract, auth, ecosystems, yanks & freezes tests."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from starlette.testclient import TestClient

from app.main import create_app


def _base_reset() -> dict[str, Any]:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


def _hdr(tok: str, key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {tok}"}
    if key is not None:
        h["Idempotency-Key"] = key
    return h


def test_ecosystems_isolation_spelling_and_raw_body_idempotency(tmp_path: Path) -> None:
    app = create_app(str(tmp_path / "data"))
    with TestClient(app) as client:
        assert client.post("/_test/reset", json=_base_reset()).status_code == 204

        # Release libz in plain (omitting ecosystem), heron, wren, crane
        r = client.post(
            "/releases",
            headers=_hdr("tok-feed", "rel-plain-1"),
            json={"package": "libz", "version": "1.0.0", "day": 0},
        )
        assert r.status_code == 201
        assert r.json() == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}}

        # Same Idempotency-Key with explicit ecosystem="plain" must be 409 idempotency_key_reuse!
        r_reuse = client.post(
            "/releases",
            headers=_hdr("tok-feed", "rel-plain-1"),
            json={"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0},
        )
        assert r_reuse.status_code == 409
        assert r_reuse.json()["error"]["code"] == "idempotency_key_reuse"

        # Exact replay without ecosystem returns identical 201
        r_replay = client.post(
            "/releases",
            headers=_hdr("tok-feed", "rel-plain-1"),
            json={"package": "libz", "version": "1.0.0", "day": 0},
        )
        assert r_replay.status_code == 201
        assert r_replay.json() == r.json()

        # Release libz in heron, wren, crane
        for eco, ver, k in (
            ("heron", "2.0", "rel-h1"),
            ("heron", "2.1", "rel-h2"),
            ("wren", "1.0.0-alpha+b1", "rel-w1"),
            ("wren", "1.0.0-1", "rel-w2"),
            ("crane", "1.2", "rel-c1"),
            ("crane", "1.2-1", "rel-c2"),
        ):
            resp = client.post(
                "/releases",
                headers=_hdr("tok-feed", k),
                json={"ecosystem": eco, "package": "libz", "version": ver, "day": 0},
            )
            assert resp.status_code == 201, resp.text
            assert resp.json()["release"]["ecosystem"] == eco
            assert resp.json()["release"]["version"] == ver

        # Equivalent release spellings -> 409 already_released
        for eco, dup_ver, k in (
            ("heron", "0!2.0.0", "dup-h"),
            ("wren", "1.0.0-alpha+other", "dup-w"),
            ("crane", "0:01.02-00", "dup-c"),
        ):
            resp = client.post(
                "/releases",
                headers=_hdr("tok-feed", k),
                json={"ecosystem": eco, "package": "libz", "version": dup_ver, "day": 0},
            )
            assert resp.status_code == 409
            assert resp.json()["error"]["code"] == "already_released"

        # Invalid ecosystem (null / unknown) -> 422
        for bad_eco in (None, "", "pip", "PLAIN", 123):
            resp = client.post(
                "/releases",
                headers=_hdr("tok-feed", f"bad-eco-{bad_eco}"),
                json={"ecosystem": bad_eco, "package": "libz", "version": "1.0.0", "day": 0},
            )
            assert resp.status_code == 422

        # Advisory with equivalent range bounds -> 422
        for eco, intro, fix, k in (
            ("heron", "2.0", "2.0.0", "eq-h"),
            ("wren", "1.0.0+a", "1.0.0+b", "eq-w"),
            ("crane", "1.2", "1.2-0", "eq-c"),
            ("wren", "1.0.0-1", "1.0.0-alpha", "rev-w"),
            ("crane", "1.0", "1.0~rc1", "rev-c"),
        ):
            resp = client.post(
                "/advisories",
                headers=_hdr("tok-feed", k),
                json={
                    "advisory_id": f"BAD-{k}",
                    "ecosystem": eco,
                    "package": "libz",
                    "ranges": [{"introduced": intro, "fixed": fix}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 1,
                },
            )
            assert resp.status_code == 422, (eco, intro, fix, resp.text)

        # Valid advisories across ecosystems
        for aid, eco, intro, fix in (
            ("A-heron", "heron", "2.0.0", "2.1.0"),
            ("A-wren", "wren", "1.0.0-alpha", "1.0.0-1"),
            ("A-crane", "crane", "1.2-0", "1.2-1"),
            ("A-plain", None, "1.0.0", None),
        ):
            body: dict[str, Any] = {
                "advisory_id": aid,
                "package": "libz",
                "ranges": [{"introduced": intro, "fixed": fix}],
                "severity": 80,
                "likelihood": 200,
                "day": 1,
            }
            if eco is not None:
                body["ecosystem"] = eco
            resp = client.post("/advisories", headers=_hdr("tok-feed", f"adv-{aid}"), json=body)
            assert resp.status_code == 201
            assert resp.json()["advisory"]["ecosystem"] == (eco or "plain")

        # Duplicate (plain, libz) in scan (one omitted, one explicit) -> 422
        r_dup_scan = client.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "dup-scan"),
            json={
                "day": 2,
                "packages": [
                    {"package": "libz", "version": "1.0.0"},
                    {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                ],
            },
        )
        assert r_dup_scan.status_code == 422

        # Scan with alternate spellings across all 4 ecosystems (sorted crane < heron < plain < wren)
        r_scan = client.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "scan-1"),
            json={
                "day": 2,
                "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0-alpha+scan9"},
                    {"package": "libz", "version": "1.0.0"},
                    {"ecosystem": "crane", "package": "libz", "version": "0:1.2-0"},
                    {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
                ],
            },
        )
        assert r_scan.status_code == 200
        pkgs = r_scan.json()["deployment"]["packages"]
        assert pkgs == [
            {"ecosystem": "crane", "package": "libz", "version": "0:1.2-0"},
            {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0-alpha+scan9"},
        ]

        # Re-scan heron with a different equivalent spelling updates exposure.version while preserving opened_day & fix_by
        r_scan2 = client.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "scan-2"),
            json={
                "day": 5,
                "packages": [
                    {"ecosystem": "heron", "package": "libz", "version": "0!2.0"},
                    {"ecosystem": "crane", "package": "libz", "version": "0:1.2-0"},
                    {"package": "libz", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0-alpha+scan9"},
                ],
            },
        )
        assert r_scan2.status_code == 200
        r_exps = client.get("/exposures?ecosystem=heron", headers=_hdr("tok-ops"))
        assert r_exps.status_code == 200
        assert r_exps.json()["has_more"] is False
        assert len(r_exps.json()["exposures"]) == 1
        he = r_exps.json()["exposures"][0]
        assert he["ecosystem"] == "heron"
        assert he["version"] == "0!2.0"
        assert he["opened_day"] == 2
        assert he["fix_by"] == 32

        # GET /exposures query validation BEFORE deployment_id 404!
        assert client.get("/exposures?deployment_id=unknown&ecosystem=pip", headers=_hdr("tok-ops")).status_code == 422
        assert client.get("/exposures?ecosystem=", headers=_hdr("tok-ops")).status_code == 422
        assert client.get("/exposures?ecosystem=heron&ecosystem=wren", headers=_hdr("tok-ops")).status_code == 422
        assert client.get("/exposures?deployment_id=unknown&limit=0", headers=_hdr("tok-ops")).status_code == 422
        assert client.get("/exposures?deployment_id=unknown", headers=_hdr("tok-ops")).status_code == 404
        assert client.get("/exposures?deployment_id=d2", headers=_hdr("tok-t1")).status_code == 404

        # Accurate has_more with ecosystem filter
        r_lim = client.get("/exposures?ecosystem=heron&limit=1", headers=_hdr("tok-ops"))
        assert r_lim.status_code == 200
        assert len(r_lim.json()["exposures"]) == 1
        assert r_lim.json()["has_more"] is False


def test_yanks_and_freezes_contract_and_check_order(tmp_path: Path) -> None:
    app = create_app(str(tmp_path / "data"))
    with TestClient(app) as client:
        assert client.post("/_test/reset", json=_base_reset()).status_code == 204

        # Publish heron libz 2.0 and 2.1 on day 5
        assert client.post(
            "/releases",
            headers=_hdr("tok-feed", "r1"),
            json={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 5},
        ).status_code == 201
        assert client.post(
            "/releases",
            headers=_hdr("tok-feed", "r2"),
            json={"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 5},
        ).status_code == 201

        # POST /yanks auth checks
        assert client.post("/yanks", json={"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 5}).status_code == 401
        assert client.post("/yanks", headers=_hdr("tok-ops", "y-ops"), json={"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 5}).status_code == 403
        assert client.post("/yanks", headers=_hdr("tok-t1", "y-t1"), json={"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 5}).status_code == 403

        # POST /yanks stale_time (cached)
        r_stale = client.post(
            "/yanks",
            headers=_hdr("tok-feed", "y-stale"),
            json={"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 4},
        )
        assert r_stale.status_code == 409 and r_stale.json()["error"]["code"] == "stale_time"

        # POST /yanks unknown_release
        r_unk = client.post(
            "/yanks",
            headers=_hdr("tok-feed", "y-unk"),
            json={"ecosystem": "heron", "package": "libz", "version": "9.9", "day": 5},
        )
        assert r_unk.status_code == 409 and r_unk.json()["error"]["code"] == "unknown_release"

        # POST /yanks with alternate spelling echoes RELEASED spelling ("2.1", NOT "2.1.0") and returns 200
        r_yank = client.post(
            "/yanks",
            headers=_hdr("tok-feed", "y-ok"),
            json={"ecosystem": "heron", "package": "libz", "version": "2.1.0", "day": 6},
        )
        assert r_yank.status_code == 200
        assert r_yank.json() == {
            "yank": {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 6}
        }

        # Replay of yank returns identical 200
        r_yank_replay = client.post(
            "/yanks",
            headers=_hdr("tok-feed", "y-ok"),
            json={"ecosystem": "heron", "package": "libz", "version": "2.1.0", "day": 6},
        )
        assert r_yank_replay.status_code == 200 and r_yank_replay.json() == r_yank.json()

        # Re-yanking (with another spelling) -> 409 already_yanked
        r_yank2 = client.post(
            "/yanks",
            headers=_hdr("tok-feed", "y-dup"),
            json={"ecosystem": "heron", "package": "libz", "version": "0!2.1", "day": 6},
        )
        assert r_yank2.status_code == 409 and r_yank2.json()["error"]["code"] == "already_yanked"

        # Re-releasing a yanked version is still 409 already_released
        r_rel_dup = client.post(
            "/releases",
            headers=_hdr("tok-feed", "r-dup-yanked"),
            json={"ecosystem": "heron", "package": "libz", "version": "2.1.0", "day": 6},
        )
        assert r_rel_dup.status_code == 409 and r_rel_dup.json()["error"]["code"] == "already_released"

        # Scanner may still report a yanked release!
        r_scan_yanked = client.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "s-yanked"),
            json={"day": 6, "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.1.0"}]},
        )
        assert r_scan_yanked.status_code == 200

        # POST /freezes auth checks
        assert client.post("/freezes", json={"deployment_id": "d1", "from": 6, "until": 7, "day": 6}).status_code == 401
        assert client.post("/freezes", headers=_hdr("tok-feed", "f-feed"), json={"deployment_id": "d1", "from": 6, "until": 7, "day": 6}).status_code == 403
        assert client.post("/freezes", headers=_hdr("tok-scanner", "f-scan"), json={"deployment_id": "d1", "from": 6, "until": 7, "day": 6}).status_code == 403

        # POST /freezes validation checks (422)
        for bad_body in (
            {"deployment_id": "d1", "from": 5, "until": 7, "day": 6},   # from < day
            {"deployment_id": "d1", "from": 8, "until": 7, "day": 6},   # until < from
            {"deployment_id": "d1", "from": 6, "until": 7, "day": -1},  # day < 0
            {"deployment_id": "d1", "from": True, "until": 7, "day": 6},
            {"deployment_id": "d1", "from": 6, "until": 7, "day": 6, "extra": 1},
        ):
            assert client.post("/freezes", headers=_hdr("tok-ops", f"f-bad-{bad_body}"), json=bad_body).status_code == 422

        # CRITICAL §4 ORDER: stale_time (409) MUST come BEFORE deployment_id not_found (404)!
        r_f_stale = client.post(
            "/freezes",
            headers=_hdr("tok-t1", "f-stale-unknown"),
            json={"deployment_id": "nonexistent", "from": 5, "until": 6, "day": 5},
        )
        assert r_f_stale.status_code == 409
        assert r_f_stale.json()["error"]["code"] == "stale_time"

        # Another team's deployment -> 404 not_found (NOT 403!), cached under Idempotency-Key
        r_f_other = client.post(
            "/freezes",
            headers=_hdr("tok-t1", "f-other"),
            json={"deployment_id": "d2", "from": 7, "until": 9, "day": 6},
        )
        assert r_f_other.status_code == 404
        assert r_f_other.json()["error"]["code"] == "not_found"
        # Replaying with same key returns cached 404
        r_f_other_replay = client.post(
            "/freezes",
            headers=_hdr("tok-t1", "f-other"),
            json={"deployment_id": "d2", "from": 7, "until": 9, "day": 6},
        )
        assert r_f_other_replay.status_code == 404

        # Team freezes own deployment -> 201
        r_f_ok = client.post(
            "/freezes",
            headers=_hdr("tok-t1", "f-ok-1"),
            json={"deployment_id": "d1", "from": 7, "until": 10, "day": 7},
        )
        assert r_f_ok.status_code == 201
        assert r_f_ok.json() == {"freeze": {"deployment_id": "d1", "from": 7, "until": 10, "day": 7}}

        # Overlapping / duplicate freeze by ops -> 201 allowed
        r_f_ov = client.post(
            "/freezes",
            headers=_hdr("tok-ops", "f-ok-2"),
            json={"deployment_id": "d1", "from": 7, "until": 10, "day": 7},
        )
        assert r_f_ov.status_code == 201
