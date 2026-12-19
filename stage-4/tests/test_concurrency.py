"""50-in-flight concurrency test covering Stage 2 endpoints (yanks, freezes, plans, dashboard)."""
from __future__ import annotations

import asyncio
from pathlib import Path

import httpx

from app.main import create_app


def test_50_concurrent_in_flight_stage2_requests(tmp_path: Path) -> None:
    app = create_app(str(tmp_path / "data"))

    async def _run() -> None:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                reset_resp = await client.post(
                    "/_test/reset",
                    json={
                        "teams": [{"team_id": f"t{i}", "token": f"tok-t{i}"} for i in range(5)],
                        "deployments": [
                            {
                                "deployment_id": f"d{i}",
                                "team_id": f"t{i % 5}",
                                "criticality": (i % 5) + 1,
                                "windows": [0, 1, 2, 3, 4, 5, 6],
                            }
                            for i in range(20)
                        ],
                        "feed_token": "tok-feed",
                        "scanner_token": "tok-scanner",
                        "ops_token": "tok-ops",
                    },
                )
                assert reset_resp.status_code == 204

                # Seed releases across all 4 ecosystems
                for eco, vers in (
                    ("plain", ("1.0.0", "2.0.0")),
                    ("wren", ("1.0.0-alpha", "1.0.0")),
                    ("heron", ("1.0", "2.0", "3.0")),
                    ("crane", ("1.0-1", "2.0-1")),
                ):
                    for v in vers:
                        r = await client.post(
                            "/releases",
                            headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": f"r-{eco}-{v}"},
                            json={"ecosystem": eco, "package": "libz", "version": v, "day": 0},
                        )
                        assert r.status_code == 201

                # Launch 50 concurrent mixed requests (scans, advisories, freezes, yank, reads, dashboard)
                tasks = []
                for i in range(20):
                    tasks.append(
                        client.post(
                            f"/deployments/d{i}/scans",
                            headers={"Authorization": "Bearer tok-scanner", "Idempotency-Key": f"s-{i}"},
                            json={
                                "day": 1,
                                "packages": [
                                    {"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
                                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0-alpha+b1"},
                                ],
                            },
                        )
                    )
                for i in range(10):
                    tasks.append(
                        client.post(
                            "/freezes",
                            headers={"Authorization": f"Bearer tok-t{i % 5}", "Idempotency-Key": f"f-{i}"},
                            json={"deployment_id": f"d{i}", "from": 5, "until": 7, "day": 1},
                        )
                    )
                tasks.append(
                    client.post(
                        "/yanks",
                        headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": "y-3"},
                        json={"ecosystem": "heron", "package": "libz", "version": "3.0.0", "day": 1},
                    )
                )
                for i in range(5):
                    tasks.append(
                        client.post(
                            "/advisories",
                            headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": f"a-{i}"},
                            json={
                                "advisory_id": f"A{i}",
                                "ecosystem": "heron",
                                "package": "libz",
                                "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                                "severity": 70,
                                "likelihood": 100,
                                "day": 1,
                            },
                        )
                    )
                for _ in range(7):
                    tasks.append(client.get("/dashboard"))
                for _ in range(7):
                    tasks.append(
                        client.get("/exposures?ecosystem=heron", headers={"Authorization": "Bearer tok-ops"})
                    )

                assert len(tasks) == 50
                responses = await asyncio.gather(*tasks)
                assert all(r.status_code in (200, 201) for r in responses), [r.status_code for r in responses]

                # Plan on day 1 succeeds cleanly and shares 1 slot across all 20 deployments
                plan_r = await client.post(
                    "/plans",
                    headers={"Authorization": "Bearer tok-ops", "Idempotency-Key": "p-1"},
                    json={"day": 1, "slots": 1},
                )
                assert plan_r.status_code == 201
                ups = plan_r.json()["plan"]["upgrades"]
                assert len(ups) == 20
                assert all(u["ecosystem"] == "heron" and u["version"] == "2.0" for u in ups)

    asyncio.run(_run())



def test_50_in_flight_stage4_preserve_cutoff_and_idempotency(tmp_path):
    from test_stage3_as_of import _base_reset, _hdr

    app = create_app(str(tmp_path / "stage4"))

    async def run():
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                async def post(path, role, key, **data):
                    return await client.post(path, headers=_hdr(f"tok-{role}", key), json=data)

                assert (await client.post("/_test/reset", json=_base_reset())).status_code == 204
                assert (await post("/releases", "feed", "r", package="lib", version="1.0.0", day=0)).status_code == 201
                assert (await post("/advisories", "feed", "a", advisory_id="A", package="lib",
                                   ranges=[{"introduced": None, "fixed": None}],
                                   severity=50, likelihood=0, day=0)).status_code == 201
                scan = "/deployments/d1/scans"
                pkgs = [{"package": "lib", "version": "1.0.0"}]
                assert (await post(scan, "scanner", "s", day=5, packages=pkgs)).status_code == 200
                assert (await post("/plans", "ops", "p6", day=6, slots=0)).status_code == 201

                requests = [
                    request for n in range(10) for request in (
                        post(scan, "scanner", "late", day=4, packages=pkgs),
                        post("/advisories/A/amendments", "feed", f"m{n}", day=7, severity=60),
                        post("/acceptances", "ops", f"a{n}", deployment_id="d1", advisory_id="A", day=7, until=9),
                        post("/plans", "ops", "p7", day=7, slots=0),
                        client.get("/exposures?as_of=5&known=5", headers=_hdr("tok-ops")),
                    )
                ]
                responses = await asyncio.gather(*requests)
                for i in range(0, len(responses), 5):
                    assert [r.status_code for r in responses[i:i + 5]] == [200, 200, 201, 201, 200]
                    assert responses[i + 4].json()["exposures"][0]["opened_day"] == 5
                actual = await client.get("/exposures", headers=_hdr("tok-ops"))
                assert [(r["opened_day"], r["accepted_until"]) for r in actual.json()["exposures"]] == [(4, 9)]
                envelope = (await client.get("/_test/export")).json()
                state = envelope["state"]
                assert state["event_days"].count(4) == 1
                assert state["event_days"].count(7) == 21
                assert state["day_watermarks"][1] == {"day": 6, "seq": 4}
                assert (await client.post("/_test/import", json=envelope)).status_code == 204

    asyncio.run(run())
