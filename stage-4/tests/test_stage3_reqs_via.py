"""Stage 3 tests: POST /releases `requires` contract & GET /exposures `via` graph."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from starlette.testclient import TestClient

from app.main import create_app

TEST_DIR = Path(os.environ.get("EXPOSURE_TEST_DIR", "<workspace>/dark-factory/starfield-buildathon-2026/challenges/exposure/test"))


def _hdr(token: str, key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {token}"}
    if key is not None:
        h["Idempotency-Key"] = key
    return h


def _base_reset() -> dict:
    return {
        "teams": [{"team_id": "t1", "token": "tok-t1"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


def test_release_requires_validation_echo_and_raw_idempotency(tmp_path: Path) -> None:
    app = create_app(str(tmp_path / "data"))
    with TestClient(app) as client:
        assert client.post("/_test/reset", json=_base_reset()).status_code == 204

        # Omitted requires -> echoed as []
        r1 = client.post(
            "/releases",
            headers=_hdr("tok-feed", "rel-omitted"),
            json={"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0},
        )
        assert r1.status_code == 201
        assert r1.json()["release"]["requires"] == []

        # Reusing key with explicit requires: [] -> 409 idempotency_key_reuse (raw body differs!)
        r1_reuse = client.post(
            "/releases",
            headers=_hdr("tok-feed", "rel-omitted"),
            json={"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": []},
        )
        assert r1_reuse.status_code == 409
        assert r1_reuse.json()["error"]["code"] == "idempotency_key_reuse"

        # Invalid requires shapes -> 422
        bad_bodies = [
            {"ecosystem": "wren", "package": "p1", "version": "1.0.0", "day": 0, "requires": None},
            {"ecosystem": "wren", "package": "p1", "version": "1.0.0", "day": 0, "requires": {}},
            {"ecosystem": "wren", "package": "p1", "version": "1.0.0", "day": 0, "requires": "libz"},
            # Self-dependency
            {"ecosystem": "wren", "package": "p1", "version": "1.0.0", "day": 0,
             "requires": [{"package": "p1", "range": {"introduced": None, "fixed": None}}]},
            # Duplicate target package
            {"ecosystem": "wren", "package": "p1", "version": "1.0.0", "day": 0,
             "requires": [
                 {"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}},
                 {"package": "libz", "range": {"introduced": None, "fixed": "2.0.0"}},
             ]},
            # Extra "ecosystem" key inside requirement item
            {"ecosystem": "wren", "package": "p1", "version": "1.0.0", "day": 0,
             "requires": [{"ecosystem": "wren", "package": "libz", "range": {"introduced": None, "fixed": None}}]},
            # Missing range key
            {"ecosystem": "wren", "package": "p1", "version": "1.0.0", "day": 0,
             "requires": [{"package": "libz"}]},
            # 11 items (> 10 max)
            {"ecosystem": "wren", "package": "p1", "version": "1.0.0", "day": 0,
             "requires": [{"package": f"dep{i}", "range": {"introduced": None, "fixed": None}} for i in range(11)]},
            # Equivalent versions introduced == fixed across wren/heron/crane
            {"ecosystem": "wren", "package": "p1", "version": "1.0.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.0.0+b1"}}]},
            {"ecosystem": "heron", "package": "p1", "version": "1.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": "1.0", "fixed": "1.0.0"}}]},
            {"ecosystem": "crane", "package": "p1", "version": "1.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": "1.0", "fixed": "1.0-0"}}]},
            # Inverted range
            {"ecosystem": "plain", "package": "p1", "version": "1.0.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}]},
            # Version > 64 chars
            {"ecosystem": "wren", "package": "p1", "version": "1.0.0+" + "a" * 60, "day": 0},
        ]
        for idx, body in enumerate(bad_bodies):
            resp = client.post("/releases", headers=_hdr("tok-feed", f"bad-{idx}"), json=body)
            assert resp.status_code == 422, f"case {idx} got {resp.status_code}: {resp.text}"

        # 10 requirements referencing unreleased packages in caller's exact order -> 201
        ten_reqs = [
            {"package": f"zdep{9 - i}", "range": {"introduced": "1.0.0", "fixed": None}}
            for i in range(10)
        ]
        r10 = client.post(
            "/releases",
            headers=_hdr("tok-feed", "rel-10"),
            json={"ecosystem": "wren", "package": "hub", "version": "1.0.0", "day": 0, "requires": ten_reqs},
        )
        assert r10.status_code == 201
        assert r10.json()["release"]["requires"] == ten_reqs

        # Equivalent release spelling -> 409 already_released (after 422 validation)
        r_dup = client.post(
            "/releases",
            headers=_hdr("tok-feed", "rel-dup"),
            json={"ecosystem": "wren", "package": "hub", "version": "1.0.0+build9", "day": 0, "requires": []},
        )
        assert r_dup.status_code == 409
        assert r_dup.json()["error"]["code"] == "already_released"


def test_via_graph_adversarial_edge_cases_vs_world3_tops(tmp_path: Path) -> None:
    if str(TEST_DIR) not in sys.path:
        sys.path.insert(0, str(TEST_DIR))
    import world_3

    app = create_app(str(tmp_path / "data"))
    with TestClient(app) as client:
        assert client.post("/_test/reset", json=_base_reset()).status_code == 204

        # Build rich graph on wren + isolated heron/leaf:
        # - solo: top-level itself
        # - top1 -> mid1 -> leaf, top2 -> mid1 -> leaf (diamond + fan-in, sorted ["top1", "top2"])
        # - broken-top -> brokentgt with range [2.0.0, 3.0.0), deployment runs brokentgt@1.0.0 (out of range, STILL forms via edge!)
        # - cyc1 <-> cyc2 -> cyc-down (pure cycle & downstream -> [])
        # - entry-top -> ecyc1 <-> ecyc2 (top reaching cycle -> ["entry-top"])
        # - miss-top -> not-installed (missing target ignored; miss-top is top-level)
        # - heron/leaf: same name in different ecosystem -> ["leaf"] (not reached by wren/mid1!)
        releases = [
            ("wren", "solo", "1.0.0", []),
            ("wren", "leaf", "1.0.0", []),
            ("wren", "mid1", "1.0.0", [{"package": "leaf", "range": {"introduced": None, "fixed": None}}]),
            ("wren", "top2", "1.0.0", [{"package": "mid1", "range": {"introduced": None, "fixed": None}}]),
            ("wren", "top1", "1.0.0", [{"package": "mid1", "range": {"introduced": None, "fixed": None}}]),
            ("wren", "brokentgt", "1.0.0", []),
            ("wren", "brokentop", "1.0.0", [{"package": "brokentgt", "range": {"introduced": "2.0.0", "fixed": "3.0.0"}}]),
            ("wren", "cyc1", "1.0.0", [{"package": "cyc2", "range": {"introduced": None, "fixed": None}}]),
            ("wren", "cyc2", "1.0.0", [
                {"package": "cyc1", "range": {"introduced": None, "fixed": None}},
                {"package": "cycdown", "range": {"introduced": None, "fixed": None}},
            ]),
            ("wren", "cycdown", "1.0.0", []),
            ("wren", "ecyc1", "1.0.0", [{"package": "ecyc2", "range": {"introduced": None, "fixed": None}}]),
            ("wren", "ecyc2", "1.0.0", [{"package": "ecyc1", "range": {"introduced": None, "fixed": None}}]),
            ("wren", "entrytop", "1.0.0", [{"package": "ecyc1", "range": {"introduced": None, "fixed": None}}]),
            ("wren", "misstop", "1.0.0", [{"package": "ghost", "range": {"introduced": None, "fixed": None}}]),
            ("heron", "leaf", "1.0", []),
        ]
        wants_map: dict[str, list] = {}
        for idx, (eco, pkg, ver, reqs) in enumerate(releases):
            resp = client.post(
                "/releases",
                headers=_hdr("tok-feed", f"r-{idx}"),
                json={"ecosystem": eco, "package": pkg, "version": ver, "day": 0, "requires": reqs},
            )
            assert resp.status_code == 201, resp.text
            wants_map[f"{eco}/{pkg}"] = [(f"{eco}/{r['package']}", r["range"]) for r in reqs]
            # Open an advisory on every package so GET /exposures reports `via` for all of them
            aresp = client.post(
                "/advisories",
                headers=_hdr("tok-feed", f"a-{idx}"),
                json={
                    "advisory_id": f"ADV-{idx:02d}",
                    "ecosystem": eco,
                    "package": pkg,
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 0,
                },
            )
            assert aresp.status_code == 201, aresp.text

        # Scan with version-equivalent spelling on top1 (1.0.0+b7) and heron/leaf (1.0.0)
        scan_pkgs = [
            {"ecosystem": eco, "package": pkg, "version": ("1.0.0+b7" if pkg == "top1" else ("1.0.0" if eco == "heron" else ver))}
            for eco, pkg, ver, _ in releases
        ]
        sresp = client.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "scan-1"),
            json={"day": 0, "packages": scan_pkgs},
        )
        assert sresp.status_code == 200, sresp.text

        exps = client.get("/exposures?limit=100", headers=_hdr("tok-ops")).json()["exposures"]
        got_via = {f"{e['ecosystem']}/{e['package']}": e["via"] for e in exps}

        running_dict = {f"{p['ecosystem']}/{p['package']}": p["version"] for p in scan_pkgs}
        expected_tops = world_3.tops(running_dict, lambda k, _v: wants_map[k])

        assert got_via == expected_tops
        assert got_via["wren/solo"] == ["solo"]
        assert got_via["wren/leaf"] == ["top1", "top2"]
        assert got_via["wren/brokentgt"] == ["brokentop"]
        assert got_via["wren/cyc1"] == []
        assert got_via["wren/cyc2"] == []
        assert got_via["wren/cycdown"] == []
        assert got_via["wren/ecyc1"] == ["entrytop"]
        assert got_via["wren/ecyc2"] == ["entrytop"]
        assert got_via["wren/misstop"] == ["misstop"]
        assert got_via["heron/leaf"] == ["leaf"]
