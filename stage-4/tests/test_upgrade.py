"""Stage 1 -> Stage 2 upgrade, verbatim idempotency replay, Stage 2 round-trip & tamper rejection."""
from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path
from typing import Any

from starlette.testclient import TestClient

from app.main import create_app as create_stage2_app
from app.state import EXPORT_CHECKSUM_PREFIX, _compute_checksum


def _create_stage1_app(data_dir: str):
    """Load frozen Stage 1 app cleanly in an isolated module namespace."""
    stage1_root = Path(__file__).resolve().parents[2] / "stage-1"  # sibling stage-1 in this public copy
    saved = {k: v for k, v in sys.modules.items() if k == "app" or k.startswith("app.")}
    for k in list(saved):
        sys.modules.pop(k, None)
    sys.path.insert(0, str(stage1_root))
    try:
        import app.main as s1_main
        return s1_main.create_app(data_dir)
    finally:
        sys.path.pop(0)
        for k in [k for k in sys.modules if k == "app" or k.startswith("app.")]:
            sys.modules.pop(k, None)
        sys.modules.update(saved)


def _hdr(tok: str, key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {tok}"}
    if key is not None:
        h["Idempotency-Key"] = key
    return h


def test_stage1_to_stage2_upgrade_and_verbatim_idempotency(tmp_path: Path) -> None:
    s1_app = _create_stage1_app(str(tmp_path / "s1-data"))
    with TestClient(s1_app) as s1:
        assert s1.post(
            "/_test/reset",
            json={
                "teams": [{"team_id": "t1", "token": "tok-t1"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 2, 4]}
                ],
                "feed_token": "tok-feed",
                "scanner_token": "tok-scanner",
                "ops_token": "tok-ops",
            },
        ).status_code == 204

        rel_resp = s1.post(
            "/releases",
            headers=_hdr("tok-feed", "s1-rel-1"),
            json={"package": "libz", "version": "1.0.0", "day": 0},
        )
        assert rel_resp.status_code == 201
        s1_rel_json = rel_resp.json()
        assert "ecosystem" not in s1_rel_json["release"]

        assert s1.post(
            "/releases",
            headers=_hdr("tok-feed", "s1-rel-2"),
            json={"package": "libz", "version": "1.1.0", "day": 0},
        ).status_code == 201
        adv_resp = s1.post(
            "/advisories",
            headers=_hdr("tok-feed", "s1-adv-1"),
            json={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 80,
                "likelihood": 100,
                "day": 1,
            },
        )
        assert adv_resp.status_code == 201
        s1_adv_json = adv_resp.json()
        assert "ecosystem" not in s1_adv_json["advisory"]

        scan_resp = s1.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "s1-scan-1"),
            json={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )
        assert scan_resp.status_code == 200
        s1_scan_json = scan_resp.json()

        plan_resp = s1.post(
            "/plans",
            headers=_hdr("tok-ops", "s1-plan-1"),
            json={"day": 2, "slots": 3},
        )
        assert plan_resp.status_code == 201
        s1_plan_json = plan_resp.json()
        assert len(s1_plan_json["plan"]["upgrades"]) == 1

        exp_resp = s1.get("/_test/export")
        assert exp_resp.status_code == 200
        s1_doc = exp_resp.json()
        assert s1_doc["format"] == "exposure-stage-1-export"
        assert s1_doc["version"] == 1

    # Import frozen Stage 1 export into Stage 2
    s2_app = create_stage2_app(str(tmp_path / "s2-data"))
    with TestClient(s2_app) as s2:
        imp = s2.post("/_test/import", json=s1_doc)
        assert imp.status_code == 204, imp.text

        # All entities mapped to "plain" on live reads
        dep = s2.get("/deployments/d1", headers=_hdr("tok-ops")).json()["deployment"]
        assert dep["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
        exps = s2.get("/exposures", headers=_hdr("tok-ops")).json()["exposures"]
        assert len(exps) == 1 and exps[0]["ecosystem"] == "plain" and exps[0]["opened_day"] == 2
        adv = s2.get("/advisories/A1", headers=_hdr("tok-ops")).json()["advisory"]
        assert adv["ecosystem"] == "plain"

        # Pre-export Stage 1 idempotency responses MUST replay VERBATIM (no injected "ecosystem"!)
        replay_rel = s2.post(
            "/releases",
            headers=_hdr("tok-feed", "s1-rel-1"),
            json={"package": "libz", "version": "1.0.0", "day": 0},
        )
        assert replay_rel.status_code == 201
        assert replay_rel.json() == s1_rel_json
        assert "ecosystem" not in replay_rel.json()["release"]

        replay_adv = s2.post(
            "/advisories",
            headers=_hdr("tok-feed", "s1-adv-1"),
            json={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 80,
                "likelihood": 100,
                "day": 1,
            },
        )
        assert replay_adv.status_code == 201
        assert replay_adv.json() == s1_adv_json

        replay_scan = s2.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "s1-scan-1"),
            json={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )
        assert replay_scan.status_code == 200
        assert replay_scan.json() == s1_scan_json

        replay_plan = s2.post(
            "/plans",
            headers=_hdr("tok-ops", "s1-plan-1"),
            json={"day": 2, "slots": 3},
        )
        assert replay_plan.status_code == 201
        assert replay_plan.json() == s1_plan_json

        # Pre-export planned day still returns 409 already_planned with a new key
        assert s2.post(
            "/plans",
            headers=_hdr("tok-ops", "s2-plan-dup"),
            json={"day": 2, "slots": 3},
        ).json()["error"]["code"] == "already_planned"

        # Stage 2 can export and re-import while STILL preserving Stage 1 verbatim replays!
        s2_doc = s2.get("/_test/export").json()
        assert s2_doc["format"] == "exposure-stage-4-export"
        assert s2_doc["version"] == 4

    s2_app_b = create_stage2_app(str(tmp_path / "s2-data-b"))
    with TestClient(s2_app_b) as s2b:
        assert s2b.post("/_test/import", json=s2_doc).status_code == 204
        replay_rel2 = s2b.post(
            "/releases",
            headers=_hdr("tok-feed", "s1-rel-1"),
            json={"package": "libz", "version": "1.0.0", "day": 0},
        )
        assert replay_rel2.status_code == 201
        assert replay_rel2.json() == s1_rel_json


def test_stage2_uninitialized_shared_slot_export_and_tamper_rejection(tmp_path: Path) -> None:
    app = create_stage2_app(str(tmp_path / "data"))
    with TestClient(app) as client:
        # Uninitialized v4 export/import round-trip
        uninit = client.get("/_test/export").json()
        assert uninit["format"] == "exposure-stage-4-export"
        assert uninit["version"] == 4
        assert uninit["state"]["initialized"] is False
        assert uninit["state"]["yanks"] == []
        assert uninit["state"]["freezes"] == []
        assert uninit["state"]["min_as_of"] == 0
        assert uninit["state"]["acceptances"] == []
        assert len(uninit["state"]) == 20
        assert client.post("/_test/import", json=uninit).status_code == 204

        # Set up 2 deployments sharing 1 slot on heron libz -> len(upgrades) == 2 > slots == 1!
        assert client.post(
            "/_test/reset",
            json={
                "teams": [{"team_id": "t1", "token": "tok-t1"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0]},
                    {"deployment_id": "d2", "team_id": "t1", "criticality": 4, "windows": [0]},
                ],
                "feed_token": "tok-feed",
                "scanner_token": "tok-scanner",
                "ops_token": "tok-ops",
            },
        ).status_code == 204
        assert client.post("/releases", headers=_hdr("tok-feed", "r1"), json={"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0}).status_code == 201
        assert client.post("/releases", headers=_hdr("tok-feed", "r2"), json={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}).status_code == 201
        assert client.post("/releases", headers=_hdr("tok-feed", "r3"), json={"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 0}).status_code == 201
        assert client.post("/yanks", headers=_hdr("tok-feed", "y1"), json={"ecosystem": "heron", "package": "libz", "version": "3.0.0", "day": 0}).status_code == 200
        assert client.post(
            "/advisories",
            headers=_hdr("tok-feed", "a1"),
            json={"advisory_id": "A1", "ecosystem": "heron", "package": "libz", "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 80, "likelihood": 100, "day": 0},
        ).status_code == 201
        for did in ("d1", "d2"):
            assert client.post(
                f"/deployments/{did}/scans",
                headers=_hdr("tok-scanner", f"s-{did}"),
                json={"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}]},
            ).status_code == 200
        assert client.post("/freezes", headers=_hdr("tok-ops", "f1"), json={"deployment_id": "d2", "from": 5, "until": 10, "day": 0}).status_code == 201

        plan = client.post("/plans", headers=_hdr("tok-ops", "p1"), json={"day": 0, "slots": 1}).json()["plan"]
        assert len(plan["upgrades"]) == 2  # shared 1 slot for both d1 and d2!

        doc = client.get("/_test/export").json()
        # Deterministic re-export
        assert doc == client.get("/_test/export").json()
        assert doc["state"]["yanks"] == [{"ecosystem": "heron", "package": "libz", "version": "3.0"}]
        assert doc["state"]["freezes"] == [{"deployment_id": "d2", "from": 5, "until": 10}]
        # Re-importing shared-slot plan with len(upgrades) > slots succeeds!
        assert client.post("/_test/import", json=doc).status_code == 204

        # Tampered checksum -> 422 atomic (state unchanged)
        bad_chk = copy.deepcopy(doc)
        bad_chk["checksum"] = "0" * 64
        assert client.post("/_test/import", json=bad_chk).status_code == 422

        # Tampered plan with duplicate (dep, eco, pkg) -> 422
        bad_dup = copy.deepcopy(doc)
        bad_dup["state"]["plans"]["0"]["upgrades"].append(bad_dup["state"]["plans"]["0"]["upgrades"][0])
        bad_dup["checksum"] = _compute_checksum(EXPORT_CHECKSUM_PREFIX, bad_dup["state"])
        assert client.post("/_test/import", json=bad_dup).status_code == 422

        # Tampered plan with invalid ecosystem -> 422
        bad_eco = copy.deepcopy(doc)
        bad_eco["state"]["plans"]["0"]["upgrades"][0]["ecosystem"] = "pip"
        bad_eco["checksum"] = _compute_checksum(EXPORT_CHECKSUM_PREFIX, bad_eco["state"])
        assert client.post("/_test/import", json=bad_eco).status_code == 422

        # Tampered scan package with no matching release -> 422
        bad_exp = copy.deepcopy(doc)
        bad_exp["state"]["deployments"][0]["scans"][0]["packages"][0]["ecosystem"] = "wren"
        bad_exp["checksum"] = _compute_checksum(EXPORT_CHECKSUM_PREFIX, bad_exp["state"])
        assert client.post("/_test/import", json=bad_exp).status_code == 422

        # Live state remains completely untouched after all failed imports!
        assert client.get("/summary", headers=_hdr("tok-ops")).json()["open_exposures"] == 2
