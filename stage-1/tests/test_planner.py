"""Planner Rule 3 & Rule 4 invariants + world_1.py multi-seed score & largest-scale latency."""
from __future__ import annotations

import importlib.util
import os
import sys
import time
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient

from app.main import create_app
from app.models import compute_fix_by
from app.planner import compute_plan
from app.state import ServiceState


def _load_world_1():
    world_path = Path(
        os.environ.get("EXPOSURE_TEST_DIR", "<workspace>/dark-factory/starfield-buildathon-2026/challenges/exposure/test")) / "world_1.py"
    spec = importlib.util.spec_from_file_location("world_1_bench", world_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["world_1_bench"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_planner_rule3_rule4_edge_cases() -> None:
    st = ServiceState.from_reset_data(
        {
            "teams": [{"team_id": "t1", "token": "t1"}],
            "deployments": [
                {"deployment_id": "d_in", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d_out", "team_id": "t1", "criticality": 5, "windows": [1]},
            ],
            "feed_token": "f",
            "scanner_token": "s",
            "ops_token": "o",
        }
    )

    def apply(rec: dict) -> None:
        rec["idem"] = {
            "caller_id": "role:feed",
            "key": f"k-{len(st.idempotency)}",
            "path": "/x",
            "req_canonical": "{}",
            "status": 200,
            "resp_body": {},
        }
        st.apply_wal_record(rec)

    # Releases: 1.0.0, 1.1.0, 1.2.0
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        apply({"op": "release", "package": "pkg", "version": v, "day": 0})

    # Advisory A1 affects [1.0.0, 1.1.0) with low severity=10
    apply(
        {
            "op": "advisory",
            "advisory_id": "A1",
            "package": "pkg",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 10,
            "likelihood": 0,
            "day": 0,
        }
    )
    # Advisory A2 affects [1.1.0, 1.2.0) with CRITICAL severity=100 (regression trap on 1.1.0!)
    apply(
        {
            "op": "advisory",
            "advisory_id": "A2",
            "package": "pkg",
            "ranges": [{"introduced": "1.1.0", "fixed": "1.2.0"}],
            "severity": 100,
            "likelihood": 1000,
            "day": 0,
        }
    )
    # Scan both deployments on 1.0.0
    for did in ("d_in", "d_out"):
        apply({"op": "scan", "deployment_id": did, "day": 0, "packages": [["pkg", "1.0.0"]]})

    # Zero slots -> empty
    assert compute_plan(st, day=0, slots=0) == []

    # Out-of-window deployment d_out is never upgraded; d_in chooses 1.2.0 avoiding A2 regression!
    ups = compute_plan(st, day=0, slots=5)
    assert ups == [{"deployment_id": "d_in", "package": "pkg", "version": "1.2.0"}]

    # Now test negative net_score closer STILL emitted for Rule 4 compliance!
    # Add A3 affecting [1.1.0, null) severity=100 so EVERY closer of A1 opens A3 (negative net_score)
    apply(
        {
            "op": "advisory",
            "advisory_id": "A3",
            "package": "pkg",
            "ranges": [{"introduced": "1.1.0", "fixed": None}],
            "severity": 100,
            "likelihood": 1000,
            "day": 0,
        }
    )
    ups_neg = compute_plan(st, day=0, slots=5)
    assert len(ups_neg) == 1
    assert ups_neg[0]["deployment_id"] == "d_in"
    assert ups_neg[0]["version"] == "1.2.0"


def _baseline_loss(world_1, quarter: dict) -> int:
    """Compute §14 starting policy loss directly via world_1.World with an in-memory stub."""

    class BaselineService:
        def __init__(self) -> None:
            self.st = ServiceState()

        def reset(self, body: dict) -> None:
            self.st = ServiceState.from_reset_data(body)

        def get(self, path: str, token: str, **params):
            if path == "/exposures":
                limit = int(params.get("limit", 100))
                after_raw = params.get("after")
                after = tuple(after_raw.split("/")) if after_raw else None
                caller = self.st.active_tokens[token]
                items, has_more = self.st.list_exposures(caller, params.get("deployment_id"), limit, after)
                return {"exposures": items, "has_more": has_more}
            raise AssertionError(path)

        def post(self, path: str, token: str, body: dict, key: str):
            st = self.st
            d = body["day"]
            idem = {
                "caller_id": "x",
                "key": key,
                "path": path,
                "req_canonical": "{}",
                "status": 200,
                "resp_body": {},
            }
            if path == "/releases":
                st.apply_wal_record({"op": "release", "package": body["package"], "version": body["version"], "day": d, "idem": idem})
                return 201, {"release": body}
            if path == "/advisories":
                st.apply_wal_record({"op": "advisory", **body, "idem": idem})
                return 201, {"advisory": st.advisories[body["advisory_id"]].to_api_dict()}
            if path.startswith("/advisories/") and path.endswith("/exploited"):
                aid = path.split("/")[2]
                st.apply_wal_record({"op": "exploited", "advisory_id": aid, "day": d, "idem": idem})
                return 200, {"advisory": st.advisories[aid].to_api_dict()}
            if path.startswith("/deployments/") and path.endswith("/scans"):
                did = path.split("/")[2]
                pkgs = [[p["package"], p["version"]] for p in body["packages"]]
                st.apply_wal_record({"op": "scan", "deployment_id": did, "day": d, "packages": pkgs, "idem": idem})
                return 200, {"deployment": st.deployments[did].to_api_dict()}
            if path.startswith("/deployments/") and path.endswith("/changes"):
                did = path.split("/")[2]
                st.apply_wal_record({"op": "change", "deployment_id": did, "day": d, "criticality": body.get("criticality"), "windows": body.get("windows"), "idem": idem})
                return 200, {"deployment": st.deployments[did].to_api_dict()}
            if path == "/tokens":
                st.apply_wal_record({"op": "token", "role": body.get("role"), "team_id": body.get("team_id"), "token": body["token"], "day": d, "idem": idem})
                return 200, {"token": {"day": d}}
            if path == "/plans":
                slots = body["slots"]
                dow = 1 << (d % 7)
                cands = []
                for did, exp_map in st.open_exposures.items():
                    dep = st.deployments[did]
                    if not (dep.wmask & dow):
                        continue
                    for aid, exp in exp_map.items():
                        adv = st.advisories[aid]
                        cur_t = world_1.version(exp.version)
                        closers = [
                            v for vt, v in st.sorted_releases.get(exp.package, ())
                            if vt > cur_t and aid not in st.advisories_covering(exp.package, v)
                        ]
                        if not closers:
                            continue
                        w = world_1.weight(dep.criticality, adv.severity, adv.exploited_day, d, exp.fix_by)
                        cands.append((-w, did, aid, exp.package, closers[0]))
                cands.sort()
                seen = set()
                ups = []
                for _, did, _, pkg, ver in cands:
                    if len(ups) >= slots:
                        break
                    if (did, pkg) in seen:
                        continue
                    seen.add((did, pkg))
                    ups.append({"deployment_id": did, "package": pkg, "version": ver})
                st.apply_wal_record({"op": "plan", "day": d, "slots": slots, "upgrades": ups, "idem": idem})
                return 201, {"plan": {"day": d, "slots": slots, "upgrades": ups}}
            raise AssertionError(path)

    svc = BaselineService()
    w = world_1.World(quarter, svc)
    res = w.play()
    return res.loss


class _TestClientService:
    """Adapter connecting world_1.World directly to our Starlette app via TestClient."""

    def __init__(self, client: TestClient) -> None:
        self.client = client
        self.slowest = 0.0
        self.slowest_plan = 0.0

    def reset(self, body: dict) -> None:
        r = self.client.post("/_test/reset", json=body)
        assert r.status_code == 204

    def get(self, path: str, token: str, **params):
        t0 = time.perf_counter()
        r = self.client.get(path, headers={"Authorization": f"Bearer {token}"}, params=params)
        dt = time.perf_counter() - t0
        self.slowest = max(self.slowest, dt)
        assert r.status_code == 200, f"GET {path} -> {r.status_code}: {r.text}"
        return r.json()

    def post(self, path: str, token: str, body: dict, key: str):
        t0 = time.perf_counter()
        r = self.client.post(
            path,
            headers={"Authorization": f"Bearer {token}", "Idempotency-Key": key},
            json=body,
        )
        dt = time.perf_counter() - t0
        self.slowest = max(self.slowest, dt)
        if path == "/plans":
            self.slowest_plan = max(self.slowest_plan, dt)
        return r.status_code, r.json()


def test_world_1_multi_seed_and_largest_benchmark(tmp_path: Path) -> None:
    world_1 = _load_world_1()
    scores = []
    max_plan_ms = 0.0

    for seed in (1, 7, 13, 42, 99):
        q = world_1.make_quarter(seed)
        base_loss = _baseline_loss(world_1, q)

        app = create_app(str(tmp_path / f"seed-{seed}"))
        with TestClient(app) as client:
            svc = _TestClientService(client)
            w = world_1.World(q, svc)
            res = w.play()
            world_1.audit(w)
            score = 100.0 * (base_loss - res.loss) / base_loss
            scores.append(score)
            max_plan_ms = max(max_plan_ms, svc.slowest_plan * 1000.0)
            assert score > 40.0, f"seed {seed} score too low: {score:.2f}"
            assert svc.slowest_plan < 0.25, f"seed {seed} plan latency {svc.slowest_plan:.3f}s"

    mean_score = sum(scores) / len(scores)
    assert mean_score > 50.0, f"5-seed mean score too low: {mean_score:.2f}"

    # Max-volume quarter (300 deps, 20 teams, 100 pkgs, 600 advs, 180 days)
    q_max = world_1.make_quarter(42, **world_1.largest())
    base_max = _baseline_loss(world_1, q_max)
    app_max = create_app(str(tmp_path / "largest"))
    with TestClient(app_max) as client:
        svc_max = _TestClientService(client)
        w_max = world_1.World(q_max, svc_max)
        res_max = w_max.play()
        world_1.audit(w_max)
        max_score = 100.0 * (base_max - res_max.loss) / base_max
        print(
            f"\nBENCHMARK: 5-seed scores={[round(s, 2) for s in scores]} "
            f"mean={mean_score:.2f}, largest_score={max_score:.2f}, "
            f"largest_max_plan_ms={svc_max.slowest_plan * 1000.0:.2f}ms"
        )
        assert max_score > 55.0
        assert svc_max.slowest_plan < 0.50
