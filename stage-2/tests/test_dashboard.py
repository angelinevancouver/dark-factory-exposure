"""Playwright Chromium end-to-end tests for GET /dashboard (zero external hosts & full UI contract)."""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx
import pytest

playwright = pytest.importorskip("playwright.sync_api")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_server(data_dir: Path, port: int) -> subprocess.Popen:
    stage2_root = Path(__file__).resolve().parent.parent
    py_exe = os.environ.get("UVICORN_PYTHON", sys.executable)
    env = os.environ.copy()
    env["DATA_DIR"] = str(data_dir)
    prev_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{stage2_root}:{prev_pp}" if prev_pp else str(stage2_root)
    proc = subprocess.Popen(
        [
            py_exe,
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


def test_dashboard_full_playwright_contract(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    proc = _start_server(data_dir, port)

    try:
        with httpx.Client(base_url=base, timeout=3.0) as api:
            # Seed 60 exposures across ecosystems + special ID chars (.:_-) + exploited/overdue/open states
            deps = [
                {"deployment_id": f"dep_{i:02d}.svc:1-a", "team_id": "t1", "criticality": 3, "windows": [0]}
                for i in range(60)
            ]
            assert api.post(
                "/_test/reset",
                json={
                    "teams": [{"team_id": "t1", "token": "tok-t1"}],
                    "deployments": deps,
                    "feed_token": "tok-feed",
                    "scanner_token": "tok-scanner",
                    "ops_token": "tok-ops",
                },
            ).status_code == 204

            for eco, ver in (
                ("plain", "1.0.0"),
                ("wren", "1.0.0-rc.1+b1"),
                ("heron", "2.0"),
                ("crane", "1:1.2~rc1-1"),
            ):
                assert api.post(
                    "/releases",
                    headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": f"r-{eco}"},
                    json={"ecosystem": eco, "package": "libz", "version": ver, "day": 0},
                ).status_code == 201

            # A-exp: exploited & overdue (sev 95 -> fix_by = 7)
            assert api.post(
                "/advisories",
                headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": "a-exp"},
                json={"advisory_id": "ADV.exp:1", "ecosystem": "heron", "package": "libz", "ranges": [{"introduced": "1.0", "fixed": None}], "severity": 95, "likelihood": 100, "day": 0},
            ).status_code == 201
            # A-od: overdue only (sev 95 -> fix_by = 7)
            assert api.post(
                "/advisories",
                headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": "a-od"},
                json={"advisory_id": "ADV.od:2", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": "1.0.0-alpha", "fixed": None}], "severity": 95, "likelihood": 100, "day": 0},
            ).status_code == 201
            # A-open: open only (sev 20 -> fix_by = 180)
            assert api.post(
                "/advisories",
                headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": "a-open"},
                json={"advisory_id": "ADV.open:3", "ecosystem": "crane", "package": "libz", "ranges": [{"introduced": "1:0", "fixed": None}], "severity": 20, "likelihood": 100, "day": 0},
            ).status_code == 201

            # dep_00 gets heron + wren + crane; dep_01..dep_59 get heron (total 60 heron + 1 wren + 1 crane = 62 exposures, 0 plain!)
            assert api.post(
                "/deployments/dep_00.svc:1-a/scans",
                headers={"Authorization": "Bearer tok-scanner", "Idempotency-Key": "s-0"},
                json={
                    "day": 0,
                    "packages": [
                        {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
                        {"ecosystem": "wren", "package": "libz", "version": "1.0.0-rc.1+scan"},
                        {"ecosystem": "crane", "package": "libz", "version": "1:1.2~rc1-1"},
                    ],
                },
            ).status_code == 200
            for i in range(1, 60):
                assert api.post(
                    f"/deployments/dep_{i:02d}.svc:1-a/scans",
                    headers={"Authorization": "Bearer tok-scanner", "Idempotency-Key": f"s-{i}"},
                    json={"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0"}]},
                ).status_code == 200

            # Flag ADV.exp:1 exploited on day 10 (makes ADV.exp:1 exploited+overdue, ADV.od:2 overdue, ADV.open:3 open!)
            assert api.post(
                "/advisories/ADV.exp:1/exploited",
                headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": "exp-1"},
                json={"day": 10},
            ).status_code == 200

            expected_summary = api.get("/summary", headers={"Authorization": "Bearer tok-ops"}).json()
            expected_50 = api.get("/exposures?limit=50", headers={"Authorization": "Bearer tok-ops"}).json()["exposures"]

            with playwright.sync_playwright() as p:
                browser = p.chromium.launch()
                page = browser.new_page()
                seen_urls: list[str] = []
                page.on("request", lambda req: seen_urls.append(req.url))

                page.goto(f"{base}/dashboard", wait_until="networkidle")

                # Pre-open invisibility: zero summary-*, exposure-*, refresh, ecosystem, error visible
                for tid in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk", "dashboard-refresh", "exposures-ecosystem", "dashboard-error"):
                    assert not page.get_by_test_id(tid).is_visible(), f"{tid} should be hidden pre-open"
                assert page.locator("[data-testid^='exposure-']").count() == 0

                # Invalid / empty / space-padded / team / feed / scanner tokens show dashboard-error and NO fleet
                for bad_tok in ("", "wrong", " tok-ops", "tok-ops ", "tok-t1", "tok-feed", "tok-scanner"):
                    page.get_by_test_id("dashboard-token").fill(bad_tok)
                    page.get_by_test_id("dashboard-open").click()
                    page.get_by_test_id("dashboard-error").wait_for(state="visible", timeout=3000)
                    assert page.get_by_test_id("dashboard-error").inner_text().strip() != ""
                    assert not page.get_by_test_id("summary-day").is_visible()
                    assert not page.get_by_test_id("dashboard-refresh").is_visible()
                    assert page.locator("[data-testid^='exposure-']").count() == 0

                # Valid ops token opens fleet atomically
                page.get_by_test_id("dashboard-token").fill("tok-ops")
                page.get_by_test_id("dashboard-open").click()
                page.locator("[data-testid='summary-day']:visible, [data-testid='dashboard-error']:visible").first.wait_for(timeout=3000)
                assert not page.get_by_test_id("dashboard-error").is_visible()

                # Verify exact 5 plain decimal integer summary fields
                assert page.get_by_test_id("summary-day").inner_text().strip() == str(expected_summary["day"])
                assert page.get_by_test_id("summary-open-exposures").inner_text().strip() == str(expected_summary["open_exposures"])
                assert page.get_by_test_id("summary-overdue").inner_text().strip() == str(expected_summary["overdue"])
                assert page.get_by_test_id("summary-exploited-open").inner_text().strip() == str(expected_summary["exploited_open"])
                assert page.get_by_test_id("summary-risk").inner_text().strip() == str(expected_summary["risk"])

                # Exact 50 direct children in exact GET /exposures order
                rows = page.locator("[data-testid='exposures'] > *")
                assert rows.count() == 50
                for idx, exp in enumerate(expected_50[:5]):
                    key = f"{exp['deployment_id']}/{exp['advisory_id']}"
                    assert rows.nth(idx).get_attribute("data-testid") == f"exposure-{key}"
                    assert page.get_by_test_id(f"exposure-{key}-package").inner_text().strip() == f"{exp['ecosystem']} {exp['package']}"
                    assert page.get_by_test_id(f"exposure-{key}-version").inner_text().strip() == exp["version"]
                    assert page.get_by_test_id(f"exposure-{key}-due").inner_text().strip() == str(exp["fix_by"])

                # Verify state precedence: exploited > overdue > open
                assert page.get_by_test_id("exposure-dep_00.svc:1-a/ADV.exp:1-state").inner_text().strip() == "exploited"
                assert page.get_by_test_id("exposure-dep_00.svc:1-a/ADV.od:2-state").inner_text().strip() == "overdue"
                assert page.get_by_test_id("exposure-dep_00.svc:1-a/ADV.open:3-state").inner_text().strip() == "open"

                # Verify exact 5 <option> values on exposures-ecosystem
                opt_vals = page.locator("[data-testid='exposures-ecosystem'] option").evaluate_all("els => els.map(e => e.value)")
                assert opt_vals == ["", "plain", "wren", "heron", "crane"]

                # Ecosystem filter: plain -> 0 direct children inside exposures!
                page.get_by_test_id("exposures-ecosystem").select_option("plain")
                page.wait_for_function("() => document.querySelector('[data-testid=exposures]').children.length === 0")
                assert rows.count() == 0

                # Ecosystem filter: wren -> 1 row
                page.get_by_test_id("exposures-ecosystem").select_option("wren")
                page.wait_for_function("() => document.querySelector('[data-testid=exposures]').children.length === 1")
                assert page.get_by_test_id("exposure-dep_00.svc:1-a/ADV.od:2-package").inner_text().strip() == "wren libz"

                # Mutate state on day 12 (flag ADV.od:2 exploited) and click dashboard-refresh -> keeps wren filter & updates state!
                assert api.post(
                    "/advisories/ADV.od:2/exploited",
                    headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": "exp-od"},
                    json={"day": 12},
                ).status_code == 200
                page.get_by_test_id("dashboard-refresh").click()
                page.wait_for_function('() => document.querySelector("[data-testid=summary-day]").textContent.trim() === "12"')
                assert page.get_by_test_id("exposures-ecosystem").input_value() == "wren"
                assert rows.count() == 1
                assert page.get_by_test_id("exposure-dep_00.svc:1-a/ADV.od:2-state").inner_text().strip() == "exploited"

                # Re-opening resets ecosystem filter to ""
                page.get_by_test_id("dashboard-open").click()
                page.wait_for_function("() => document.querySelector('[data-testid=exposures]').children.length === 50")
                assert page.get_by_test_id("exposures-ecosystem").input_value() == ""

                # Re-opening with a team token hides previously shown fleet completely
                page.get_by_test_id("dashboard-token").fill("tok-t1")
                page.get_by_test_id("dashboard-open").click()
                page.get_by_test_id("dashboard-error").wait_for(state="visible", timeout=3000)
                assert not page.get_by_test_id("summary-day").is_visible()
                assert rows.count() == 0

                # Re-open with valid ops token, then rotate ops token via reset -> refresh hides fleet & shows error
                page.get_by_test_id("dashboard-token").fill("tok-ops")
                page.get_by_test_id("dashboard-open").click()
                page.get_by_test_id("summary-day").wait_for(state="visible", timeout=3000)
                assert api.post(
                    "/_test/reset",
                    json={
                        "teams": [],
                        "deployments": [],
                        "feed_token": "f2",
                        "scanner_token": "s2",
                        "ops_token": "tok-ops-new",
                    },
                ).status_code == 204
                page.get_by_test_id("dashboard-refresh").click()
                page.get_by_test_id("dashboard-error").wait_for(state="visible", timeout=3000)
                assert not page.get_by_test_id("summary-day").is_visible()

                # Zero external hosts verified!
                for u in seen_urls:
                    if u.startswith("data:"):
                        continue
                    parsed = urlparse(u)
                    assert parsed.hostname == "127.0.0.1" and parsed.port == port, f"external request: {u}"

                browser.close()
    finally:
        proc.terminate()
        proc.wait(timeout=5)
