"""Subprocess SIGKILL durability & WAL tail-truncation recovery across Stage 2 yanks/freezes/plans."""
from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_server(data_dir: Path, port: int) -> subprocess.Popen:
    stage2_root = Path(__file__).resolve().parent.parent
    env = os.environ.copy()
    env["DATA_DIR"] = str(data_dir)
    prev_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{stage2_root}:{prev_pp}" if prev_pp else str(stage2_root)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--workers",
            "1",
            "--log-level",
            "error",
        ],
        cwd=str(stage2_root),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        try:
            r = httpx.get(f"http://127.0.0.1:{port}/health", timeout=0.5)
            if r.status_code == 200:
                return proc
        except Exception:
            pass
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early: {proc.stderr.read().decode() if proc.stderr else ''}")
        time.sleep(0.05)
    proc.kill()
    raise RuntimeError("server failed to start")


def test_sigkill_and_torn_wal_recovery_stage2(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    proc = _start_server(data_dir, port)
    try:
        with httpx.Client(base_url=base, timeout=2.0) as client:
            assert client.post(
                "/_test/reset",
                json={
                    "teams": [{"team_id": "t1", "token": "tok-t1"}],
                    "deployments": [
                        {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        {"deployment_id": "d2", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
                    ],
                    "feed_token": "tok-feed",
                    "scanner_token": "tok-scanner",
                    "ops_token": "tok-ops",
                },
            ).status_code == 204
            for v in ("1.0", "2.0", "3.0"):
                assert client.post(
                    "/releases",
                    headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": f"r-{v}"},
                    json={"ecosystem": "heron", "package": "libz", "version": v, "day": 0},
                ).status_code == 201
            assert client.post(
                "/yanks",
                headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": "y-3"},
                json={"ecosystem": "heron", "package": "libz", "version": "3.0.0", "day": 1},
            ).status_code == 200
            assert client.post(
                "/freezes",
                headers={"Authorization": "Bearer tok-t1", "Idempotency-Key": "f-d1"},
                json={"deployment_id": "d1", "from": 2, "until": 4, "day": 1},
            ).status_code == 201
            assert client.post(
                "/advisories",
                headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": "a-1"},
                json={
                    "advisory_id": "A1",
                    "ecosystem": "heron",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                    "severity": 80,
                    "likelihood": 100,
                    "day": 1,
                },
            ).status_code == 201
            for did in ("d1", "d2"):
                assert client.post(
                    f"/deployments/{did}/scans",
                    headers={"Authorization": "Bearer tok-scanner", "Idempotency-Key": f"s-{did}"},
                    json={"day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}]},
                ).status_code == 200
            amendment = client.post(
                "/advisories/A1/amendments",
                headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": "amend"},
                json={"day": 2, "severity": 95},
            )
            assert amendment.status_code == 200
            late = client.post(
                "/deployments/d1/scans",
                headers={"Authorization": "Bearer tok-scanner", "Idempotency-Key": "late"},
                json={"day": 1, "packages": []},
            )
            assert late.status_code == 200
            acceptance = client.post(
                "/acceptances",
                headers={"Authorization": "Bearer tok-ops", "Idempotency-Key": "accept"},
                json={"day": 2, "deployment_id": "d2", "advisory_id": "A1", "until": 2},
            )
            assert acceptance.status_code == 201
            ops = {"Authorization": "Bearer tok-ops"}
            historical = client.get("/exposures?as_of=1&known=1", headers=ops).json()
            assert len(historical["exposures"]) == 2
            before_export = client.get("/_test/export").json()
    finally:
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=5)

    # Append corrupt partial bytes to WAL tail to simulate mid-write crash
    cur_gen = int((data_dir / "CURRENT").read_text().strip())
    wal_path = data_dir / f"wal-{cur_gen}.log"
    with open(wal_path, "ab") as f:
        f.write(b"\x00\x00\x00\x50corrupted_partial_frame")

    # Restart on fresh port and verify every single yank, freeze, exposure, and idempotency record survived
    port2 = _free_port()
    base2 = f"http://127.0.0.1:{port2}"
    proc2 = _start_server(data_dir, port2)
    try:
        with httpx.Client(base_url=base2, timeout=2.0) as client:
            after_export = client.get("/_test/export").json()
            assert after_export == before_export
            assert client.get("/exposures?as_of=1&known=1", headers=ops).json() == historical
            current = client.get("/exposures", headers=ops).json()["exposures"]
            assert [(r["deployment_id"], r["fix_by"], r["accepted_until"]) for r in current] == [("d2", 8, 2)]

            # On day 3, d1 is frozen, d2's acceptance expired, and 3.0 is yanked.
            plan = client.post(
                "/plans",
                headers={"Authorization": "Bearer tok-ops", "Idempotency-Key": "p-2"},
                json={"day": 3, "slots": 5},
            )
            assert plan.status_code == 201
            assert plan.json()["plan"]["upgrades"] == [
                {"deployment_id": "d2", "ecosystem": "heron", "package": "libz", "version": "2.0"}
            ]
    finally:
        proc2.terminate()
        proc2.wait(timeout=5)
