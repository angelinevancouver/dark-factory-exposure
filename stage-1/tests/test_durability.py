"""Subprocess SIGKILL crash-durability and WAL tail-truncation recovery tests."""
from __future__ import annotations

import os
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

import httpx

from app.storage import Storage


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _start_server(data_dir: Path, port: int) -> subprocess.Popen:
    env = os.environ.copy()
    env["DATA_DIR"] = str(data_dir)
    env["PORT"] = str(port)
    stage_root = str(Path(__file__).resolve().parents[1])
    env["PYTHONPATH"] = stage_root + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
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
            "warning",
            "--no-access-log",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(f"server exited early: {out!r} {err!r}")
        try:
            r = httpx.get(f"http://127.0.0.1:{port}/health", timeout=0.5)
            if r.status_code == 200:
                return proc
        except Exception:
            pass
        time.sleep(0.05)
    proc.kill()
    raise RuntimeError("server did not become healthy within 10s")


def _auth(tok: str, key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {tok}"}
    if key is not None:
        h["Idempotency-Key"] = key
    return h


def test_sigkill_full_state_and_refusal_durability(tmp_path: Path) -> None:
    data_dir = tmp_path / "durable_data"
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"

    proc = _start_server(data_dir, port)
    try:
        with httpx.Client(base_url=base_url, timeout=5.0) as c:
            reset_body = {
                "teams": [{"team_id": "t1", "token": "tok-t1"}],
                "deployments": [
                    {
                        "deployment_id": "d1",
                        "team_id": "t1",
                        "criticality": 3,
                        "windows": [2, 0],
                    }
                ],
                "feed_token": "tok-feed",
                "scanner_token": "tok-scanner",
                "ops_token": "tok-ops",
            }
            assert c.post("/_test/reset", json=reset_body).status_code == 204
            assert (
                c.post(
                    "/releases",
                    headers=_auth("tok-feed", "rel-1"),
                    json={"package": "libz", "version": "1.0.0", "day": 1},
                ).status_code
                == 201
            )
            assert (
                c.post(
                    "/releases",
                    headers=_auth("tok-feed", "rel-2"),
                    json={"package": "libz", "version": "1.1.0", "day": 1},
                ).status_code
                == 201
            )
            assert (
                c.post(
                    "/advisories",
                    headers=_auth("tok-feed", "adv-1"),
                    json={
                        "advisory_id": "A1",
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                        "severity": 80,
                        "likelihood": 200,
                        "day": 2,
                    },
                ).status_code
                == 201
            )
            assert (
                c.post(
                    "/deployments/d1/scans",
                    headers=_auth("tok-scanner", "sc-1"),
                    json={"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                ).status_code
                == 200
            )
            assert (
                c.post(
                    "/deployments/d1/changes",
                    headers=_auth("tok-ops", "chg-1"),
                    json={"day": 3, "criticality": 5},
                ).status_code
                == 200
            )
            assert (
                c.post(
                    "/advisories/A1/exploited",
                    headers=_auth("tok-feed", "exp-1"),
                    json={"day": 3},
                ).status_code
                == 200
            )
            # Cached refusal (stale_time)
            ref = c.post(
                "/releases",
                headers=_auth("tok-feed", "stale-ref"),
                json={"package": "libz", "version": "2.0.0", "day": 0},
            )
            assert ref.status_code == 409 and ref.json()["error"]["code"] == "stale_time"

            # Rotate feed token
            assert (
                c.post(
                    "/tokens",
                    headers=_auth("tok-ops", "rot-1"),
                    json={"role": "feed", "token": "tok-feed-v2", "day": 4},
                ).status_code
                == 200
            )
            # Generate plan on day 4 (in window? d1 windows=[2, 0], day 4%7=4 -> empty upgrades)
            plan_resp = c.post(
                "/plans",
                headers=_auth("tok-ops", "plan-4"),
                json={"day": 4, "slots": 5},
            )
            assert plan_resp.status_code == 201

            summary_before = c.get("/summary", headers=_auth("tok-ops")).json()
            exposures_before = c.get("/exposures", headers=_auth("tok-ops")).json()

        # Abrupt SIGKILL (no graceful shutdown!)
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    # Restart on the exact same DATA_DIR
    port2 = _free_port()
    proc2 = _start_server(data_dir, port2)
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{port2}", timeout=5.0) as c:
            # Summary and exposures match identically
            assert c.get("/summary", headers=_auth("tok-ops")).json() == summary_before
            assert c.get("/exposures", headers=_auth("tok-ops")).json() == exposures_before

            # Old rotated feed token is still 401
            assert (
                c.post(
                    "/releases",
                    headers=_auth("tok-feed", "new-k"),
                    json={"package": "libz", "version": "9.0.0", "day": 5},
                ).status_code
                == 401
            )

            # New feed token replays pre-rotation idempotency keys (both 201 and cached 409 refusal!)
            r_rel = c.post(
                "/releases",
                headers=_auth("tok-feed-v2", "rel-1"),
                json={"package": "libz", "version": "1.0.0", "day": 1},
            )
            assert r_rel.status_code == 201
            r_ref = c.post(
                "/releases",
                headers=_auth("tok-feed-v2", "stale-ref"),
                json={"package": "libz", "version": "2.0.0", "day": 0},
            )
            assert r_ref.status_code == 409 and r_ref.json()["error"]["code"] == "stale_time"

            # Plan day 4 still remembered -> 409 already_planned with new key
            r_dup_plan = c.post(
                "/plans",
                headers=_auth("tok-ops", "plan-4-dup"),
                json={"day": 4, "slots": 5},
            )
            assert r_dup_plan.status_code == 409
            assert r_dup_plan.json()["error"]["code"] == "already_planned"

            # Rotating back to tok-feed still refused -> 409 token_taken
            r_taken = c.post(
                "/tokens",
                headers=_auth("tok-ops", "rot-back"),
                json={"role": "feed", "token": "tok-feed", "day": 5},
            )
            assert r_taken.status_code == 409
            assert r_taken.json()["error"]["code"] == "token_taken"
    finally:
        proc2.kill()
        proc2.wait(timeout=5)


def test_wal_torn_tail_truncation_recovery(tmp_path: Path) -> None:
    """Verify startup recovers cleanly from <8-byte header, partial payload, and CRC32 mismatch."""
    for label, corrupt_tail in (
        ("short_header", b"\x00\x00\x01"),
        ("zero_length", struct.pack(">II", 0, 0)),
        ("partial_payload", struct.pack(">II", 50, 12345) + b'{"op":"release"'),
        ("bad_crc", struct.pack(">II", 2, 0xDEADBEEF) + b"{}"),
    ):
        d = tmp_path / label
        st_store = Storage(str(d))
        state = st_store.open()
        assert state.initialized is False
        # Append a valid idempotency record
        rec = {
            "op": "idempotency_only",
            "idem": {
                "caller_id": "role:feed",
                "key": "k1",
                "path": "/releases",
                "req_canonical": "{}",
                "status": 409,
                "resp_body": {"error": {"code": "stale_time", "message": "stale"}},
            },
        }
        st_store.append_wal(rec)
        valid_size = st_store.wal_size
        gen = st_store.current_gen
        st_store.close()

        wal_file = d / f"wal-{gen}.log"
        with open(wal_file, "ab") as f:
            f.write(corrupt_tail)
        assert wal_file.stat().st_size == valid_size + len(corrupt_tail)

        # Reopen must cleanly replay valid frame and truncate corrupt tail
        st_store2 = Storage(str(d))
        recovered = st_store2.open()
        assert ("role:feed", "k1") in recovered.idempotency
        assert wal_file.stat().st_size == valid_size
        st_store2.close()
