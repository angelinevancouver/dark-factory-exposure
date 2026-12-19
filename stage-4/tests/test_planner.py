"""Stage 2 planner Rule 3 & Rule 4 invariants + world_2.py 5-seed & largest-scale benchmarks."""
from __future__ import annotations

import os
import importlib.util
import sys
import time
from pathlib import Path

import httpx
from starlette.testclient import TestClient

from app.main import create_app
from app.models import plan_slot_cost
from app.planner import compute_plan
from app.state import ServiceState


def _load_world_2():
    test_dir = Path(
        os.environ.get("EXPOSURE_TEST_DIR", "<workspace>/dark-factory/starfield-buildathon-2026/challenges/exposure/test")
    )
    if str(test_dir) not in sys.path:
        sys.path.insert(0, str(test_dir))
    spec = importlib.util.spec_from_file_location("world_2_bench", test_dir / "world_2.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["world_2_bench"] = mod
    spec.loader.exec_module(mod)
    return mod


def _apply_rec(st: ServiceState, rec: dict) -> None:
    rec["idem"] = {
        "caller_id": "role:feed",
        "key": f"k-{len(st.idempotency)}",
        "path": "/x",
        "req_canonical": "{}",
        "status": 200,
        "resp_body": {},
    }
    st.apply_wal_record(rec)


def test_planner_slot_sharing_yanks_freezes_and_rule4_edge_cases() -> None:
    st = ServiceState.from_reset_data(
        {
            "teams": [{"team_id": "t1", "token": "t1"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d_frozen", "team_id": "t1", "criticality": 5, "windows": [0]},
            ],
            "feed_token": "f",
            "scanner_token": "s",
            "ops_token": "o",
        }
    )

    # Heron libz: 1.0, 2.0 (clean), 3.0 (yanked)
    for v in ("1.0", "2.0", "3.0"):
        _apply_rec(st, {"op": "release", "ecosystem": "heron", "package": "libz", "version": v, "day": 0})
    _apply_rec(st, {"op": "yank", "ecosystem": "heron", "package": "libz", "version": "3.0", "day": 0})

    # Advisory A1 affects [1.0, 2.0)
    _apply_rec(
        st,
        {
            "op": "advisory",
            "advisory_id": "A1",
            "ecosystem": "heron",
            "package": "libz",
            "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
            "severity": 70,
            "likelihood": 100,
            "day": 0,
        },
    )

    # d1 & d2 exposed on 1.0.0 (alternate spelling!), d3 unexposed on 1.0 (Wait: 1.0 IS exposed, let's release 0.5 clean for d3!)
    _apply_rec(st, {"op": "release", "ecosystem": "heron", "package": "libz", "version": "0.5", "day": 0})
    _apply_rec(st, {"op": "scan", "deployment_id": "d1", "day": 0, "packages": [["heron", "libz", "1.0.0"]]})
    _apply_rec(st, {"op": "scan", "deployment_id": "d2", "day": 0, "packages": [["heron", "libz", "0!1.0"]]})
    _apply_rec(st, {"op": "scan", "deployment_id": "d3", "day": 0, "packages": [["heron", "libz", "0.5"]]})
    _apply_rec(st, {"op": "scan", "deployment_id": "d_frozen", "day": 0, "packages": [["heron", "libz", "1.0"]]})

    # Freeze d_frozen on day 0..0
    _apply_rec(st, {"op": "freeze", "deployment_id": "d_frozen", "from": 0, "until": 0, "day": 0})

    ups = compute_plan(st, day=0, slots=1)
    assert plan_slot_cost(ups) == 1
    # Must upgrade d1, d2 (closing) AND piggyback d3 (unexposed) to released spelling "2.0" (NOT yanked "3.0"), NEVER d_frozen!
    assert {u["deployment_id"] for u in ups} == {"d1", "d2", "d3"}
    assert all(u["version"] == "2.0" and u["ecosystem"] == "heron" for u in ups)

    # Now yank 2.0 too: zero closing non-yanked targets remain -> Rule 4 permits empty plan
    _apply_rec(st, {"op": "yank", "ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0})
    assert compute_plan(st, day=0, slots=1) == []


def test_planner_negative_net_tied_rule4_and_freeze_gap_gt7() -> None:
    # Test 1: Negative-net Rule 4 fallback with TIED net values across 2 deployments (no TypeError on Deployment!)
    st = ServiceState.from_reset_data(
        {
            "teams": [{"team_id": "t1", "token": "t1"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]},
            ],
            "feed_token": "f",
            "scanner_token": "s",
            "ops_token": "o",
        }
    )
    for v in ("1.0.0", "2.0.0"):
        _apply_rec(st, {"op": "release", "ecosystem": "wren", "package": "pkg", "version": v, "day": 0})
    # Low severity A1 on 1.0.0, huge severity A2 on 2.0.0 -> upgrading is negative net!
    _apply_rec(
        st,
        {
            "op": "advisory",
            "advisory_id": "A1",
            "ecosystem": "wren",
            "package": "pkg",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 10,
            "likelihood": 0,
            "day": 0,
        },
    )
    _apply_rec(
        st,
        {
            "op": "advisory",
            "advisory_id": "A2",
            "ecosystem": "wren",
            "package": "pkg",
            "ranges": [{"introduced": "2.0.0", "fixed": None}],
            "severity": 100,
            "likelihood": 1000,
            "day": 0,
        },
    )
    _apply_rec(st, {"op": "scan", "deployment_id": "d1", "day": 0, "packages": [["wren", "pkg", "1.0.0"]]})
    _apply_rec(st, {"op": "scan", "deployment_id": "d2", "day": 0, "packages": [["wren", "pkg", "1.0.0"]]})

    # Rule 4 requires using slot 1 even though net < 0; tied net must not crash and must not double-count shared slot
    ups = compute_plan(st, day=0, slots=1)
    assert plan_slot_cost(ups) == 1
    assert len(ups) >= 1

    # Test 2: Freeze lookahead > 7 days prioritizes deployment facing 21-day freeze over 7-day gap
    st2 = ServiceState.from_reset_data(
        {
            "teams": [{"team_id": "t1", "token": "t1"}],
            "deployments": [
                {"deployment_id": "d_normal", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d_locking", "team_id": "t1", "criticality": 3, "windows": [0]},
            ],
            "feed_token": "f",
            "scanner_token": "s",
            "ops_token": "o",
        }
    )
    for v in ("1.0.0", "2.0.0"):
        _apply_rec(st2, {"op": "release", "ecosystem": "plain", "package": "p1", "version": v, "day": 0})
    _apply_rec(
        st2,
        {
            "op": "advisory",
            "advisory_id": "A1",
            "ecosystem": "plain",
            "package": "p1",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 70,
            "likelihood": 0,
            "day": 0,
        },
    )
    _apply_rec(st2, {"op": "scan", "deployment_id": "d_normal", "day": 0, "packages": [["plain", "p1", "1.0.0"]]})
    _apply_rec(st2, {"op": "scan", "deployment_id": "d_locking", "day": 0, "packages": [["plain", "p1", "1.0.0"]]})
    # Freeze d_locking across days 7..21 so its next window is day 28 (gap=28 > 7!)
    _apply_rec(st2, {"op": "freeze", "deployment_id": "d_locking", "from": 7, "until": 21, "day": 0})

    ups2 = compute_plan(st2, day=0, slots=1)
    assert len(ups2) == 1
    assert ups2[0]["deployment_id"] == "d_locking"


class _TestClientService:
    """Adapter exposing Starlette TestClient with world_1/world_2's Http interface."""

    def __init__(self, client: TestClient) -> None:
        self._client = client
        self.slowest = 0.0
        self.plan_max = 0.0
        self.calls = 0

    def reset(self, body: dict) -> None:
        resp = self._client.post("/_test/reset", json=body)
        assert resp.status_code == 204, resp.text

    def get(self, path: str, token: str, **params) -> dict:
        t0 = time.monotonic()
        resp = self._client.get(path, params=params, headers={"Authorization": f"Bearer {token}"})
        dt = time.monotonic() - t0
        self.calls += 1
        self.slowest = max(self.slowest, dt)
        assert resp.status_code == 200, (path, resp.status_code, resp.text)
        return resp.json()

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        t0 = time.monotonic()
        resp = self._client.post(
            path,
            json=body,
            headers={"Authorization": f"Bearer {token}", "Idempotency-Key": key},
        )
        dt = time.monotonic() - t0
        self.calls += 1
        self.slowest = max(self.slowest, dt)
        if path == "/plans":
            self.plan_max = max(self.plan_max, dt)
        return resp.status_code, (resp.json() if resp.content else {})


def _baseline_loss(w2, quarter: dict) -> int:
    """Compute exact Stage 2 starting policy loss via in-memory World runner."""
    from app.models import parse_version

    class _BaselineService:
        def __init__(self) -> None:
            self.st = ServiceState()

        def reset(self, body: dict) -> None:
            self.st = ServiceState.from_reset_data(body)

        def get(self, path: str, token: str, **params) -> dict:
            if path == "/summary":
                return self.st.compute_summary()
            if path == "/exposures":
                caller = self.st.active_tokens[token]
                dep_id = params.get("deployment_id")
                eco = params.get("ecosystem")
                limit = int(params.get("limit", 100))
                after_raw = params.get("after")
                after = tuple(after_raw.split("/")) if after_raw else None
                exps, more = self.st.list_exposures(caller, dep_id, eco, limit, after)
                return {"exposures": exps, "has_more": more}
            if path.startswith("/deployments/"):
                did = path.split("/")[2]
                return {"deployment": self.st.deployments[did].to_api_dict()}
            if path.startswith("/advisories/"):
                aid = path.split("/")[2]
                return {"advisory": self.st.advisories[aid].to_api_dict()}
            raise AssertionError(f"unexpected GET {path}")

        def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
            if path == "/releases":
                eco = body.get("ecosystem", "plain")
                _apply_rec(self.st, {"op": "release", "ecosystem": eco, "package": body["package"], "version": body["version"], "day": body["day"]})
                return 201, {"release": {"ecosystem": eco, "package": body["package"], "version": body["version"], "day": body["day"]}}
            if path == "/yanks":
                eco = body.get("ecosystem", "plain")
                vk = parse_version(eco, body["version"])
                rel_v = self.st.releases[(eco, body["package"])][vk]
                _apply_rec(self.st, {"op": "yank", "ecosystem": eco, "package": body["package"], "version": rel_v, "day": body["day"]})
                return 200, {"yank": {"ecosystem": eco, "package": body["package"], "version": rel_v, "day": body["day"]}}
            if path == "/freezes":
                _apply_rec(self.st, {"op": "freeze", "deployment_id": body["deployment_id"], "from": body["from"], "until": body["until"], "day": body["day"]})
                return 201, {"freeze": dict(body)}
            if path == "/advisories":
                eco = body.get("ecosystem", "plain")
                _apply_rec(self.st, {"op": "advisory", "advisory_id": body["advisory_id"], "ecosystem": eco, "package": body["package"], "ranges": body["ranges"], "severity": body["severity"], "likelihood": body["likelihood"], "day": body["day"]})
                return 201, {"advisory": self.st.advisories[body["advisory_id"]].to_api_dict()}
            if path.endswith("/exploited"):
                aid = path.split("/")[2]
                _apply_rec(self.st, {"op": "exploited", "advisory_id": aid, "day": body["day"]})
                return 200, {"advisory": self.st.advisories[aid].to_api_dict()}
            if path.endswith("/scans"):
                did = path.split("/")[2]
                triples = [[p.get("ecosystem", "plain"), p["package"], p["version"]] for p in body["packages"]]
                _apply_rec(self.st, {"op": "scan", "deployment_id": did, "day": body["day"], "packages": triples})
                return 200, {"deployment": self.st.deployments[did].to_api_dict()}
            if path.endswith("/changes"):
                did = path.split("/")[2]
                _apply_rec(self.st, {"op": "change", "deployment_id": did, "day": body["day"], "criticality": body.get("criticality"), "windows": body.get("windows")})
                return 200, {"deployment": self.st.deployments[did].to_api_dict()}
            if path == "/tokens":
                _apply_rec(self.st, {"op": "token", "role": body.get("role"), "team_id": body.get("team_id"), "token": body["token"], "day": body["day"]})
                out = {"role": body["role"], "day": body["day"]} if "role" in body else {"team_id": body["team_id"], "day": body["day"]}
                return 200, {"token": out}
            if path == "/plans":
                day, slots = body["day"], body["slots"]
                ups = _starting_policy_plan(self.st, day, slots)
                return 201, {"plan": {"day": day, "slots": slots, "upgrades": ups}}
            raise AssertionError(f"unexpected POST {path}")

    svc = _BaselineService()
    res = w2.World(quarter, svc, stage=2).play()
    return res.loss


def _starting_policy_plan(st: ServiceState, day: int, slots: int) -> list[dict[str, str]]:
    """Exact Stage 2 starting policy from stage-2.md."""
    if slots <= 0:
        return []
    dow_bit = 1 << (day % 7)
    rows = []
    for did, exps in st.open_exposures.items():
        dep = st.deployments[did]
        if not (dep.wmask & dow_bit) or st.is_frozen(did, day):
            continue
        for aid, exp in exps.items():
            adv = st.advisories[aid]
            from app.models import compute_weight
            w = compute_weight(dep.criticality, adv.severity, adv.exploited_day, exp.fix_by, day)
            rows.append((-w, did, aid, exp))
    rows.sort()
    upgrades: list[dict[str, str]] = []
    chosen_dp: set[tuple[str, str, str]] = set()
    used_shared: set[tuple[str, str, tuple]] = set()
    used_slots = 0

    from app.models import parse_version, version_in_ranges
    for _, did, aid, exp in rows:
        eco, pkg = exp.ecosystem, exp.package
        if (did, eco, pkg) in chosen_dp:
            continue
        dep = st.deployments[did]
        cur_vk = parse_version(eco, dep.packages[(eco, pkg)])
        pkey = (eco, pkg)
        yanked = st.yanked.get(pkey, ())
        adv_ranges = st.advisories[aid].parsed_ranges

        for vk, vstr in st.sorted_releases.get(pkey, ()):
            if vk <= cur_vk or vk in yanked:
                continue
            if version_in_ranges(vk, adv_ranges):
                continue
            extra = 1 if (eco == "plain" or (eco, pkg, vk) not in used_shared) else 0
            if used_slots + extra <= slots:
                upgrades.append({"deployment_id": did, "ecosystem": eco, "package": pkg, "version": vstr})
                chosen_dp.add((did, eco, pkg))
                if eco != "plain":
                    used_shared.add((eco, pkg, vk))
                used_slots += extra
                break
    return upgrades


def test_world2_five_seed_benchmark_and_audit(tmp_path: Path) -> None:
    w2 = _load_world_2()
    seeds = (42, 7, 13, 99, 2026)
    scores: list[float] = []
    max_plan_ms = 0.0

    for seed in seeds:
        quarter = w2.make_quarter(seed)
        base_loss = _baseline_loss(w2, quarter)
        app = create_app(str(tmp_path / f"seed-{seed}"))
        with TestClient(app) as client:
            svc = _TestClientService(client)
            world = w2.World(quarter, svc, stage=2)
            res = world.play()
            w2.audit(world)
            score = 100.0 * (1.0 - res.loss / base_loss)
            scores.append(score)
            max_plan_ms = max(max_plan_ms, svc.plan_max * 1000.0)
            print(f"seed={seed}: base={base_loss:,} ours={res.loss:,} score={score:.2f} max_plan={svc.plan_max*1000:.2f}ms")

    mean_score = sum(scores) / len(scores)
    print(f"world_2 5-seed mean={mean_score:.2f} scores={[round(s, 2) for s in scores]} max_plan={max_plan_ms:.2f}ms")
    assert mean_score >= 55.0
    assert max_plan_ms < 500.0


def test_world2_largest_audit_and_latency(tmp_path: Path) -> None:
    w2 = _load_world_2()
    quarter = w2.make_quarter(42, **w2.largest())
    base_loss = _baseline_loss(w2, quarter)
    app = create_app(str(tmp_path / "largest"))
    with TestClient(app) as client:
        svc = _TestClientService(client)
        world = w2.World(quarter, svc, stage=2)
        res = world.play()
        w2.audit(world)
        score = 100.0 * (1.0 - res.loss / base_loss)
        plan_ms = svc.plan_max * 1000.0
        print(f"world_2.largest(): base={base_loss:,} ours={res.loss:,} score={score:.2f} max_plan={plan_ms:.2f}ms")
        assert score >= 65.0
        assert plan_ms < 500.0
