"""Stage 3 tests: Stage 2 -> Stage 3 live upgrade, v3 export/import tamper rejection & SIGKILL history durability."""
from __future__ import annotations

import copy
import importlib.util
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
from starlette.testclient import TestClient

from app.main import create_app as create_stage3_app
from app.state import EXPORT_CHECKSUM_PREFIX, _compute_checksum

STAGE2_DIR = Path(__file__).resolve().parents[2] / "stage-2"
STAGE3_DIR = Path(__file__).resolve().parents[1]


def _load_stage2_create_app():
    saved_modules = {k: v for k, v in sys.modules.items() if k == "app" or k.startswith("app.")}
    for k in list(saved_modules):
        sys.modules.pop(k, None)
    sys.path.insert(0, str(STAGE2_DIR))
    try:
        spec = importlib.util.spec_from_file_location("app.main", STAGE2_DIR / "app" / "main.py")
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.create_app
    finally:
        sys.path.remove(str(STAGE2_DIR))
        for k in [k for k in sys.modules if k == "app" or k.startswith("app.")]:
            sys.modules.pop(k, None)
        sys.modules.update(saved_modules)


def _hdr(token: str, key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {token}"}
    if key is not None:
        h["Idempotency-Key"] = key
    return h


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_stage2_to_stage3_upgrade_min_as_of_and_verbatim_idempotency(tmp_path: Path) -> None:
    create_stage2_app = _load_stage2_create_app()
    s2_app = create_stage2_app(str(tmp_path / "s2-data"))

    with TestClient(s2_app) as s2:
        assert s2.post(
            "/_test/reset",
            json={
                "teams": [{"team_id": "t1", "token": "tok-t1"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 2, 4]},
                    {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [1, 3]},
                ],
                "feed_token": "tok-feed",
                "scanner_token": "tok-scanner",
                "ops_token": "tok-ops",
            },
        ).status_code == 204

        rel_resp = s2.post(
            "/releases",
            headers=_hdr("tok-feed", "s2-rel-1"),
            json={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
        )
        assert rel_resp.status_code == 201
        s2_rel_json = rel_resp.json()
        assert "requires" not in s2_rel_json["release"]

        assert s2.post(
            "/releases",
            headers=_hdr("tok-feed", "s2-rel-2"),
            json={"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 0},
        ).status_code == 201
        assert s2.post(
            "/advisories",
            headers=_hdr("tok-feed", "s2-adv-1"),
            json={
                "advisory_id": "A1",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 80,
                "likelihood": 200,
                "day": 1,
            },
        ).status_code == 201
        # d1 scanned on day 2; d2 never scanned; highest_accepted_day advanced to 5 via freeze
        assert s2.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "s2-scan-1"),
            json={"day": 2, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
        ).status_code == 200
        assert s2.post(
            "/freezes",
            headers=_hdr("tok-ops", "s2-freeze-1"),
            json={"deployment_id": "d2", "from": 6, "until": 8, "day": 5},
        ).status_code == 201

        s2_doc = s2.get("/_test/export").json()
        assert s2_doc["format"] == "exposure-stage-2-export"
        assert s2_doc["version"] == 2

    # Import Stage 2 export into Stage 3
    s3_app = create_stage3_app(str(tmp_path / "s3-data"))
    with TestClient(s3_app) as s3:
        imp = s3.post("/_test/import", json=s2_doc)
        assert imp.status_code == 204, imp.text

        # min_as_of == 5: earlier days MUST return 422, day 5 MUST return 200
        for bad_day in (0, 2, 4):
            assert s3.get(f"/exposures?as_of={bad_day}", headers=_hdr("tok-ops")).status_code == 422
            assert s3.get(f"/summary?as_of={bad_day}", headers=_hdr("tok-ops")).status_code == 422
            assert s3.get(f"/deployments/d1?as_of={bad_day}", headers=_hdr("tok-ops")).status_code == 422

        # as_of == 5 preserves actual last_scan_day (2 for d1, None for d2) and via == ["libz"]
        d1_at_5 = s3.get("/deployments/d1?as_of=5", headers=_hdr("tok-ops")).json()["deployment"]
        assert d1_at_5["last_scan_day"] == 2
        d2_at_5 = s3.get("/deployments/d2?as_of=5", headers=_hdr("tok-ops")).json()["deployment"]
        assert d2_at_5["last_scan_day"] is None and d2_at_5["packages"] == []

        exps_at_5 = s3.get("/exposures?as_of=5", headers=_hdr("tok-ops")).json()["exposures"]
        assert len(exps_at_5) == 1
        assert exps_at_5[0]["via"] == ["libz"]
        assert exps_at_5[0]["opened_day"] == 2

        # Pre-export Stage 2 idempotency response replays VERBATIM (no "requires" injected!)
        replay_rel = s3.post(
            "/releases",
            headers=_hdr("tok-feed", "s2-rel-1"),
            json={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
        )
        assert replay_rel.status_code == 201
        assert replay_rel.json() == s2_rel_json
        assert "requires" not in replay_rel.json()["release"]

        # Same key with "requires": [] added -> 409 idempotency_key_reuse
        reuse_rel = s3.post(
            "/releases",
            headers=_hdr("tok-feed", "s2-rel-1"),
            json={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0, "requires": []},
        )
        assert reuse_rel.status_code == 409
        assert reuse_rel.json()["error"]["code"] == "idempotency_key_reuse"

        # Continue quarter on day 6 (close A1 on d1), export v4, re-import into a fresh service -> min_as_of=5 & history preserved!
        assert s3.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "s3-scan-close"),
            json={"day": 6, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.1.0"}]},
        ).status_code == 200
        s3_doc = s3.get("/_test/export").json()
        assert s3_doc["format"] == "exposure-stage-4-export"
        assert s3_doc["version"] == 4
        assert s3_doc["state"]["min_as_of"] == 5
        assert len(s3_doc["state"]["deployments"][0]["base_open"]) == 1

    s3_app_b = create_stage3_app(str(tmp_path / "s3-data-b"))
    with TestClient(s3_app_b) as s3b:
        assert s3b.post("/_test/import", json=s3_doc).status_code == 204
        assert s3b.get("/exposures?as_of=4", headers=_hdr("tok-ops")).status_code == 422
        assert len(s3b.get("/exposures?as_of=5", headers=_hdr("tok-ops")).json()["exposures"]) == 1
        assert s3b.get("/exposures?as_of=6", headers=_hdr("tok-ops")).json()["exposures"] == []

        # Tamper tests (all MUST return 422 and leave state completely unchanged!)
        def _resign(st_obj: dict) -> dict:
            return {
                "format": "exposure-stage-4-export",
                "version": 4,
                "checksum": _compute_checksum(EXPORT_CHECKSUM_PREFIX, st_obj),
                "state": st_obj,
            }

        # 1. Tampered overlapping base_open intervals
        t1 = copy.deepcopy(s3_doc["state"])
        intervals = t1["deployments"][0]["base_open"]
        intervals.append(copy.deepcopy(intervals[0]))
        assert s3b.post("/_test/import", json=_resign(t1)).status_code == 422

        # 2. Tampered scans[-1] mismatching live packages
        t2 = copy.deepcopy(s3_doc["state"])
        t2["deployments"][0]["scans"][-1]["packages"] = []
        assert s3b.post("/_test/import", json=_resign(t2)).status_code == 422

        # 3. Tampered settings_history[-1] mismatching live criticality
        t3 = copy.deepcopy(s3_doc["state"])
        t3["deployments"][0]["settings_history"][-1]["criticality"] = 1
        assert s3b.post("/_test/import", json=_resign(t3)).status_code == 422

        # 4. Tampered invalid self-require
        t4 = copy.deepcopy(s3_doc["state"])
        t4["releases"][0]["requires"] = [{"package": "libz", "range": {"introduced": None, "fixed": None}}]
        assert s3b.post("/_test/import", json=_resign(t4)).status_code == 422

        # 5. Tampered checksum
        t5 = copy.deepcopy(s3_doc)
        t5["checksum"] = "f" * 64
        assert s3b.post("/_test/import", json=t5).status_code == 422

        # State still completely intact after all rejected imports
        assert len(s3b.get("/exposures?as_of=5", headers=_hdr("tok-ops")).json()["exposures"]) == 1
        assert s3b.get("/exposures?as_of=6", headers=_hdr("tok-ops")).json()["exposures"] == []


def test_sigkill_preserves_full_as_of_history_and_requires(tmp_path: Path) -> None:
    data_dir = tmp_path / "sigkill-data"
    port = _free_port()
    env = dict(os.environ)
    env["DATA_DIR"] = str(data_dir)
    env["PYTHONPATH"] = str(STAGE3_DIR)

    def _spawn() -> subprocess.Popen:
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port), "--workers", "1"],
            cwd=str(STAGE3_DIR),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.time() + 15.0
        while time.time() < deadline:
            try:
                r = httpx.get(f"http://127.0.0.1:{port}/health", timeout=0.5)
                if r.status_code == 200:
                    return proc
            except Exception:
                time.sleep(0.05)
        proc.kill()
        raise RuntimeError("uvicorn failed to start")

    proc1 = _spawn()
    try:
        base = f"http://127.0.0.1:{port}"
        with httpx.Client(base_url=base, timeout=5.0) as c:
            assert c.post("/_test/reset", json={
                "teams": [{"team_id": "t1", "token": "tok-t1"}],
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0, 3]}],
                "feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops",
            }).status_code == 204
            assert c.post("/releases", headers=_hdr("tok-feed", "r1"),
                          json={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}).status_code == 201
            assert c.post("/releases", headers=_hdr("tok-feed", "r2"),
                          json={"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0}).status_code == 201
            assert c.post("/releases", headers=_hdr("tok-feed", "r3"),
                          json={"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
                                "requires": [{"package": "libz", "range": {"introduced": None, "fixed": None}}]}).status_code == 201
            assert c.post("/advisories", headers=_hdr("tok-feed", "a1"),
                          json={"advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                                "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 90, "likelihood": 500, "day": 0}).status_code == 201
            assert c.post("/deployments/d1/scans", headers=_hdr("tok-scanner", "s1"),
                          json={"day": 1, "packages": [
                              {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                              {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                          ]}).status_code == 200
            assert c.post("/deployments/d1/changes", headers=_hdr("tok-ops", "c1"),
                          json={"day": 2, "criticality": 5}).status_code == 200
            assert c.post("/deployments/d1/scans", headers=_hdr("tok-scanner", "s2"),
                          json={"day": 3, "packages": [
                              {"ecosystem": "wren", "package": "libz", "version": "2.0.0"},
                              {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                          ]}).status_code == 200

            before = {
                d: (
                    c.get(f"/exposures?as_of={d}", headers=_hdr("tok-ops")).json(),
                    c.get(f"/summary?as_of={d}", headers=_hdr("tok-ops")).json(),
                    c.get(f"/deployments/d1?as_of={d}", headers=_hdr("tok-ops")).json(),
                )
                for d in range(4)
            }
        # Hard SIGKILL + append torn garbage bytes to active WAL file
        os.kill(proc1.pid, signal.SIGKILL)
        proc1.wait(timeout=5)
        wals = sorted(data_dir.glob("wal-*.log"))
        assert wals
        with open(wals[-1], "ab") as wf:
            wf.write(b"\x00\x00\x00\x20CORRUPT_TORN_TAIL")
    finally:
        if proc1.poll() is None:
            proc1.kill()

    proc2 = _spawn()
    try:
        base = f"http://127.0.0.1:{port}"
        with httpx.Client(base_url=base, timeout=5.0) as c:
            after = {
                d: (
                    c.get(f"/exposures?as_of={d}", headers=_hdr("tok-ops")).json(),
                    c.get(f"/summary?as_of={d}", headers=_hdr("tok-ops")).json(),
                    c.get(f"/deployments/d1?as_of={d}", headers=_hdr("tok-ops")).json(),
                )
                for d in range(4)
            }
            assert after == before
            assert after[1][0]["exposures"][0]["via"] == ["api"]
            assert after[2][1]["risk"] == 5 * 90
            assert after[3][0]["exposures"] == []
    finally:
        proc2.terminate()
        proc2.wait(timeout=5)
