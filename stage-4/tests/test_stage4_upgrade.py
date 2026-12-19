"""Historical migration, strict envelope validation, and compacted recovery."""
import copy
import importlib
import json
import sys
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from app.main import create_app
from app.state import EXPORT_CHECKSUM_PREFIX, STAGE3_EXPORT_CHECKSUM_PREFIX, _compute_checksum
from test_stage3_as_of import _base_reset, _hdr
from test_stage4_advisories import rows


def _frozen_app(stage):
    saved = {name: module for name, module in sys.modules.items()
             if name == "app" or name.startswith("app.")}
    for name in saved:
        del sys.modules[name]
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / f"stage-{stage}"))
    try:
        return importlib.import_module("app.main").create_app
    finally:
        sys.path.pop(0)
        for name in list(sys.modules):
            if name == "app" or name.startswith("app."):
                del sys.modules[name]
        sys.modules.update(saved)


def post(client, path, key, status, role="feed", **body):
    result = client.post(path, headers=_hdr(f"tok-{role}", key), json=body)
    assert result.status_code == status, result.text
    return result.json()


def resign(doc):
    doc["checksum"] = _compute_checksum(EXPORT_CHECKSUM_PREFIX, doc["state"])
    return doc


def publish(client):
    return post(client, "/advisories", "adv", 201, day=0, advisory_id="A", package="lib",
                ranges=[{"introduced": None, "fixed": "2.0.0"}], severity=60, likelihood=0)


def scan(client, did, version, day, key, status=200):
    packages = [{"package": "lib", "version": version}] if version else []
    return post(client, f"/deployments/{did}/scans", key, status, "scanner", day=day, packages=packages)


@pytest.mark.parametrize("amend_day", [5, 6])
def test_stage3_anchor_amendment_and_compacted_restart(tmp_path, monkeypatch, amend_day):
    with TestClient(_frozen_app(3)(str(tmp_path / "v3"))) as old:
        assert old.post("/_test/reset", json=_base_reset()).status_code == 204
        for index, version in enumerate(("1.0.0", "2.0.0")):
            post(old, "/releases", f"r{index}", 201, day=0, package="lib", version=version)
        original = publish(old)
        scan(old, "d1", "1.0.0", 0, "s1")
        scan(old, "d2", "1.0.0", 0, "s2")
        scan(old, "d2", "2.0.0", 1, "same-day-clear")
        scan(old, "d2", "1.0.0", 1, "same-day-reopen")
        scan(old, "d2", "2.0.0", 3, "s3")
        post(old, "/plans", "p", 201, "ops", day=5, slots=0)
        v3 = old.get("/_test/export").json()
        assert v3["version"] == 3

    data = tmp_path / "v4"
    monkeypatch.setattr("app.storage.WAL_COMPACT_THRESHOLD_BYTES", 1)
    with TestClient(create_app(str(data))) as client:
        assert client.post("/_test/import", json=v3).status_code == 204
        before = client.get("/_test/export").json()
        broken_v3 = copy.deepcopy(v3)
        broken_v3["state"]["closed_exposures"].pop()
        broken_v3["checksum"] = _compute_checksum(STAGE3_EXPORT_CHECKSUM_PREFIX, broken_v3["state"])
        for _ in range(2):
            assert client.post("/_test/import", json=broken_v3).status_code == 422
            assert client.get("/_test/export").json() == before
        assert len(rows(client, as_of=2, known=5)) == 2
        assert publish(client) == original
        assert scan(client, "d1", "1.0.0", 4, "late", 409)["error"]["code"] == "stale_time"
        assert client.get("/exposures?as_of=2&known=4", headers=_hdr("tok-ops")).status_code == 422
        assert rows(client, as_of=5, known=5)[0]["opened_day"] == 0
        post(client, "/advisories/A/amendments", "amend", 200, day=amend_day, severity=95,
             ranges=[{"introduced": "2.0.0", "fixed": None}])
        assert [(r["deployment_id"], r["opened_day"]) for r in rows(client)] == [("d2", amend_day)]
        if amend_day == 6:
            assert [(r["deployment_id"], r["fix_by"]) for r in rows(client, as_of=5, known=5)] == [("d1", 90)]
        else:
            assert [(r["deployment_id"], r["fix_by"]) for r in rows(client, as_of=5, known=5)] == [("d2", 12)]
        scan(client, "d1", "2.0.0", 7, "s4")
        assert rows(client)[0]["opened_day"] == 7
        post(client, "/advisories/A/withdrawal", "w", 200, day=8)
        assert rows(client) == []
        generation = int((data / "CURRENT").read_text())
        assert (data / f"wal-{generation}.log").stat().st_size == 0
        want = client.get("/_test/export").json()

        missing = copy.deepcopy(want)
        missing["state"]["deployments"][1]["base_closed"].pop()
        assert client.post("/_test/import", json=resign(missing)).status_code == 422
        assert client.get("/_test/export").json() == want

        bad = copy.deepcopy(want)
        dep = bad["state"]["deployments"][1]
        dep["base_scan_history"][0]["packages"][0]["version"] = "2.0.0"
        for _ in range(2):
            assert client.post("/_test/import", json=resign(bad)).status_code == 422
            assert client.get("/_test/export").json() == want

    with TestClient(create_app(str(data))) as restarted:
        assert restarted.get("/_test/export").json() == want
        assert restarted.post("/_test/import", json=want).status_code == 204
        assert restarted.get("/_test/export").json() == want
        assert [(r["deployment_id"], r["opened_day"], r["fix_by"])
                for r in rows(restarted, as_of=2, known=5)] == [("d1", 0, 90), ("d2", 1, 91)]
        assert [r["deployment_id"] for r in rows(restarted, as_of=3)] == ["d1"]
        assert rows(restarted) == []
        scan(restarted, "d1", "1.0.0", 9, "old-version-after-restore")
        assert rows(restarted) == []


@pytest.mark.parametrize("cross_with_plan", [False, True])
def test_first_crossing_is_validated_and_persisted(tmp_path, monkeypatch, cross_with_plan):
    monkeypatch.setattr("app.storage.WAL_COMPACT_THRESHOLD_BYTES", 1)
    with TestClient(create_app(str(tmp_path))) as client:
        assert client.post("/_test/reset", json=_base_reset()).status_code == 204
        post(client, "/releases", "r", 201, day=0, package="lib", version="1.0.0")
        publish(client)
        scan(client, "d1", "1.0.0", 5, "s1")
        post(client, "/plans", "p5", 201, "ops", day=5, slots=0)
        if cross_with_plan:
            post(client, "/plans", "p6", 201, "ops", day=6, slots=0)
        else:
            post(client, "/advisories/A/amendments", "a6", 200, day=6, severity=65)
        scan(client, "d1", None, 5, "s2")
        post(client, "/deployments/d1/changes", "c6", 200, "ops", day=6, criticality=3)
        want = client.get("/_test/export").json()
        assert want["state"]["event_days"] == [0, 0, 5, 5, 6, 5, 6]
        assert want["state"]["day_watermarks"][-1] == {"day": 6, "seq": 5}
        assert len(rows(client, as_of=5, known=5)) == 1
        assert rows(client, as_of=5) == []
        assert client.post("/_test/import", json=want).status_code == 204

        bad = copy.deepcopy(want)
        bad["state"]["day_watermarks"][-1]["seq"] = 7
        assert client.post("/_test/import", json=resign(bad)).status_code == 422
        assert client.get("/_test/export").json() == want
        assert len(rows(client, as_of=5, known=5)) == 1

    with TestClient(create_app(str(tmp_path))) as restarted:
        assert restarted.get("/_test/export").json() == want
        assert len(rows(restarted, as_of=5, known=5)) == 1


@pytest.mark.parametrize("stage", [1, 2, 3, 4])
def test_all_envelope_versions_reject_malformed_digests_atomically(tmp_path, stage):
    producer = _frozen_app(stage) if stage < 4 else create_app
    with TestClient(producer(str(tmp_path / "source"))) as source:
        assert source.post("/_test/reset", json=_base_reset()).status_code == 204
        export = source.get("/_test/export").json()
    assert export["version"] == stage

    dest = tmp_path / "dest"
    with TestClient(create_app(str(dest))) as target:
        assert target.post("/_test/import", json=export).status_code == 204
        original = target.get("/_test/export").json()
        malformed = copy.deepcopy(export)
        malformed["state"]["highest_accepted_day"] = "overflow-value"
        for numeric in ("1e1000", "-1e1000", "NaN", "Infinity"):
            raw = json.dumps(malformed).replace('"overflow-value"', numeric)
            response = target.post("/_test/import", content=raw)
            assert response.status_code == 422
            assert response.json()["error"]["code"] == "validation_failed"
            assert target.get("/_test/export").json() == original
        for digest in ("é" * 64, "z" * 64, "0" * 63, 7, "é" * 64):
            assert target.post("/_test/import", json={**export, "checksum": digest}).status_code == 422
            assert target.get("/_test/export").json() == original

    with TestClient(create_app(str(dest))) as restarted:
        assert restarted.get("/_test/export").json() == original



def test_re_signed_backdated_amendment_cannot_change_a_known_day(tmp_path):
    with TestClient(create_app(str(tmp_path))) as client:
        assert client.post("/_test/reset", json=_base_reset()).status_code == 204
        post(client, "/releases", "r", 201, day=0, package="lib", version="1.0.0")
        publish(client)
        scan(client, "d1", "1.0.0", 1, "s")
        post(client, "/plans", "p", 201, "ops", day=8, slots=0)
        post(client, "/advisories/A/amendments", "m", 200, day=8, severity=95)
        original = client.get("/_test/export").json()
        bad = copy.deepcopy(original)
        advisory = bad["state"]["advisories"][0]
        advisory["amended_day"] = advisory["revisions"][1]["day"] = 7
        bad["state"]["event_days"][-1] = 7
        assert client.post("/_test/import", json=resign(bad)).status_code == 422
        assert client.get("/_test/export").json() == original
        assert rows(client, as_of=7, known=7)[0]["fix_by"] == 91
