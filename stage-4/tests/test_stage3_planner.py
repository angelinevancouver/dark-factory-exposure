"""Stage 3 planner tests: Rule 3/4 adversarial bundles, cycles, piggybacking & determinism."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from starlette.testclient import TestClient

from app.main import create_app


def _hdr(token: str, key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {token}"}
    if key is not None:
        h["Idempotency-Key"] = key
    return h


def _base_reset(deployments: list[dict] | None = None) -> dict:
    return {
        "teams": [{"team_id": "t1", "token": "tok-t1"}],
        "deployments": deployments
        or [{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


def test_spec_three_package_wren_bundle_slots_2_vs_3(tmp_path: Path) -> None:
    """Exact spec example: libz + api + worker; 3 slots closes via libz 1.1.0 (not 2.0.0); 2 slots stays open."""
    for slots_budget, expect_closed in ((2, False), (3, True)):
        app = create_app(str(tmp_path / f"data-{slots_budget}"))
        with TestClient(app) as client:
            assert client.post("/_test/reset", json=_base_reset()).status_code == 204
            rels = [
                ("libz", "1.0.0", []),
                ("libz", "1.1.0", []),
                ("libz", "2.0.0", []),
                ("api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
                ("api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]),
                ("worker", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
                ("worker", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}]),
            ]
            for i, (pkg, ver, reqs) in enumerate(rels):
                assert client.post(
                    "/releases",
                    headers=_hdr("tok-feed", f"r-{i}"),
                    json={"ecosystem": "wren", "package": pkg, "version": ver, "day": 0, "requires": reqs},
                ).status_code == 201
            assert client.post(
                "/advisories",
                headers=_hdr("tok-feed", "a1"),
                json={
                    "advisory_id": "A1",
                    "ecosystem": "wren",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                    "severity": 95,
                    "likelihood": 900,
                    "day": 0,
                },
            ).status_code == 201
            assert client.post(
                "/deployments/d1/scans",
                headers=_hdr("tok-scanner", "s1"),
                json={"day": 0, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                ]},
            ).status_code == 200

            plan = client.post(
                "/plans", headers=_hdr("tok-ops", "p1"), json={"day": 0, "slots": slots_budget}
            ).json()["plan"]
            ups = {(u["package"], u["version"]) for u in plan["upgrades"]}
            if expect_closed:
                assert ups == {("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")}
            else:
                assert ("libz", "1.1.0") not in ups and ("libz", "2.0.0") not in ups


def test_preexisting_broken_unrelated_and_missing_dep_forbidden(tmp_path: Path) -> None:
    app = create_app(str(tmp_path / "data"))
    with TestClient(app) as client:
        assert client.post("/_test/reset", json=_base_reset()).status_code == 204
        rels = [
            # Unrelated broken pair: badholder 1.0.0 requires badtgt >= 2.0.0, dep runs badtgt 1.0.0
            ("wren", "badtgt", "1.0.0", []),
            ("wren", "badholder", "1.0.0", [{"package": "badtgt", "range": {"introduced": "2.0.0", "fixed": None}}]),
            # Vulnerable pkg with two fixes: 1.1.0 requires non-installed "ghost" (FORBIDDEN), 1.2.0 requires nothing (VALID)
            ("wren", "vuln", "1.0.0", []),
            ("wren", "vuln", "1.1.0", [{"package": "ghost", "range": {"introduced": None, "fixed": None}}]),
            ("wren", "vuln", "1.2.0", []),
        ]
        for i, (eco, pkg, ver, reqs) in enumerate(rels):
            assert client.post(
                "/releases",
                headers=_hdr("tok-feed", f"r-{i}"),
                json={"ecosystem": eco, "package": pkg, "version": ver, "day": 0, "requires": reqs},
            ).status_code == 201
        assert client.post(
            "/advisories",
            headers=_hdr("tok-feed", "a1"),
            json={
                "advisory_id": "A1",
                "ecosystem": "wren",
                "package": "vuln",
                "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                "severity": 80,
                "likelihood": 500,
                "day": 0,
            },
        ).status_code == 201
        assert client.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "s1"),
            json={"day": 0, "packages": [
                {"ecosystem": "wren", "package": "badtgt", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "badholder", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "vuln", "version": "1.0.0"},
            ]},
        ).status_code == 200

        plan = client.post("/plans", headers=_hdr("tok-ops", "p1"), json={"day": 0, "slots": 1}).json()["plan"]
        assert plan["upgrades"] == [
            {"deployment_id": "d1", "ecosystem": "wren", "package": "vuln", "version": "1.2.0"}
        ]


def test_mutual_two_cycle_simultaneous_upgrade_and_negative_net_rule4(tmp_path: Path) -> None:
    app = create_app(str(tmp_path / "data"))
    with TestClient(app) as client:
        assert client.post("/_test/reset", json=_base_reset()).status_code == 204
        # Mutual cycle: a 1.0 <-> b 1.0 (<2.0); a 2.0 <-> b 2.0 (>=2.0)
        # Plus negative-net regression on a 2.0 (severe adv on 2.0, minor adv on 1.0) -> Phase 1c MUST still close when slots=2!
        rels = [
            ("wren", "pkga", "1.0.0", [{"package": "pkgb", "range": {"introduced": None, "fixed": "2.0.0"}}]),
            ("wren", "pkgb", "1.0.0", [{"package": "pkga", "range": {"introduced": None, "fixed": "2.0.0"}}]),
            ("wren", "pkga", "2.0.0", [{"package": "pkgb", "range": {"introduced": "2.0.0", "fixed": None}}]),
            ("wren", "pkgb", "2.0.0", [{"package": "pkga", "range": {"introduced": "2.0.0", "fixed": None}}]),
        ]
        for i, (eco, pkg, ver, reqs) in enumerate(rels):
            assert client.post(
                "/releases",
                headers=_hdr("tok-feed", f"r-{i}"),
                json={"ecosystem": eco, "package": pkg, "version": ver, "day": 0, "requires": reqs},
            ).status_code == 201
        assert client.post(
            "/advisories",
            headers=_hdr("tok-feed", "a1"),
            json={"advisory_id": "A-OLD", "ecosystem": "wren", "package": "pkga",
                  "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 10, "likelihood": 0, "day": 0},
        ).status_code == 201
        assert client.post(
            "/advisories",
            headers=_hdr("tok-feed", "a2"),
            json={"advisory_id": "A-NEW", "ecosystem": "wren", "package": "pkga",
                  "ranges": [{"introduced": "2.0.0", "fixed": None}], "severity": 100, "likelihood": 1000, "day": 0},
        ).status_code == 201
        assert client.post(
            "/deployments/d1/scans",
            headers=_hdr("tok-scanner", "s1"),
            json={"day": 0, "packages": [
                {"ecosystem": "wren", "package": "pkga", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "pkgb", "version": "1.0.0"},
            ]},
        ).status_code == 200

        # With 1 slot -> impossible to break 2-cycle
        p1 = client.post("/plans", headers=_hdr("tok-ops", "p1"), json={"day": 0, "slots": 1}).json()["plan"]
        assert p1["upgrades"] == []

        # Day 1 with 2 slots -> Phase 1c MUST close A-OLD via simultaneous {pkga 2.0.0, pkgb 2.0.0}
        p2 = client.post("/plans", headers=_hdr("tok-ops", "p2"), json={"day": 1, "slots": 2}).json()["plan"]
        assert {(u["package"], u["version"]) for u in p2["upgrades"]} == {
            ("pkga", "2.0.0"), ("pkgb", "2.0.0")
        }


def test_cross_process_pythonhashseed_determinism() -> None:
    stage3_dir = Path(__file__).resolve().parents[1]
    world_dir = Path(os.environ.get("EXPOSURE_TEST_DIR", "<workspace>/dark-factory/starfield-buildathon-2026/challenges/exposure/test"))
    script = """
import json, world_3
from app.state import ServiceState
from app.planner import compute_plan
from app.validation import (
    validate_reset_body, validate_release_body, validate_yank_body,
    validate_freeze_body, validate_advisory_body, validate_exploited_body,
    validate_scan_body, validate_change_body, validate_plan_body, validate_token_body,
)
class Svc:
    def __init__(self): self.st = ServiceState()
    def reset(self, b): self.st = ServiceState.from_reset_data(validate_reset_body(b))
    def post(self, path, tok, body, key=None):
        c = self.st.active_tokens[tok]
        idem = {"caller_id": c.caller_id, "key": key or "k", "path": path, "req_canonical": "x", "status": 200, "resp_body": {}}
        if path == "/releases":
            e, p, v, d, rr, _ = validate_release_body(body)
            self.st.apply_wal_record({"op": "release", "ecosystem": e, "package": p, "version": v, "day": d, "requires": rr, "idem": idem})
            return 201, {"release": {"ecosystem": e, "package": p, "version": v, "day": d, "requires": rr}}
        if path == "/yanks":
            e, p, v, d = validate_yank_body(body)
            self.st.apply_wal_record({"op": "yank", "ecosystem": e, "package": p, "version": v, "day": d, "idem": idem})
            return 200, {}
        if path == "/freezes":
            did, f, u, d = validate_freeze_body(body)
            self.st.apply_wal_record({"op": "freeze", "deployment_id": did, "from": f, "until": u, "day": d, "idem": idem})
            return 201, {}
        if path == "/advisories":
            cl = validate_advisory_body(body)
            self.st.apply_wal_record({"op": "advisory", **cl, "idem": idem})
            return 201, {}
        if path.endswith("/exploited"):
            aid = path.split("/")[2]
            d, since = validate_exploited_body(body)
            self.st.apply_wal_record({"op": "exploited", "advisory_id": aid, "day": d, "since": since, "idem": idem})
            return 200, {}
        if path.endswith("/scans"):
            did = path.split("/")[2]
            d, pkgs = validate_scan_body(body)
            self.st.apply_wal_record({"op": "scan", "deployment_id": did, "day": d, "packages": [[e, p, v] for (e, p), v in pkgs.items()], "idem": idem})
            return 200, {}
        if path.endswith("/changes"):
            did = path.split("/")[2]
            d, cr, w = validate_change_body(body)
            self.st.apply_wal_record({"op": "change", "deployment_id": did, "day": d, "criticality": cr, "windows": w, "idem": idem})
            return 200, {}
        if path == "/tokens":
            cl = validate_token_body(body)
            self.st.apply_wal_record({"op": "token", **cl, "idem": idem})
            return 200, {}
        if path == "/plans":
            d, sl = validate_plan_body(body)
            ups = compute_plan(self.st, d, sl)
            self.st.apply_wal_record({"op": "plan", "day": d, "slots": sl, "upgrades": ups, "idem": idem})
            return 201, {"plan": {"day": d, "slots": sl, "upgrades": ups}}
        raise ValueError(path)
    def get(self, path, tok, **params):
        c = self.st.active_tokens[tok]
        if path == "/exposures":
            after = tuple(params["after"].split("/")) if "after" in params else None
            exps, more = self.st.list_exposures(c, params.get("deployment_id"), params.get("ecosystem"), int(params.get("limit", 100)), after, as_of=params.get("as_of"))
            return {"exposures": exps, "has_more": more}
        if path == "/summary":
            return self.st.compute_summary(as_of=params.get("as_of"))
        if path.startswith("/deployments/"):
            did = path.split("/")[2]
            dep = self.st.deployments[did]
            return {"deployment": dep.to_api_dict() if "as_of" not in params else dep.to_api_dict_at(params["as_of"])}
        if path.startswith("/advisories/"):
            return {"advisory": self.st.advisories[path.split("/")[2]].to_api_dict()}
        raise ValueError(path)

q = world_3.make_quarter(42, deployments=40, packages=20, advisories=60, days=30, profile="shared")
w = world_3.World(q, Svc(), stage=3)
res = w.play()
print(json.dumps({"loss": res.loss, "plans": w.service.st.plans}, sort_keys=True))
"""
    outputs = []
    for seed in ("1", "999"):
        env = dict(os.environ)
        env["PYTHONHASHSEED"] = seed
        env["PYTHONPATH"] = f"{stage3_dir}:{world_dir}"
        out = subprocess.check_output([sys.executable, "-c", script], env=env, text=True)
        outputs.append(out.strip())
    assert outputs[0] == outputs[1]
