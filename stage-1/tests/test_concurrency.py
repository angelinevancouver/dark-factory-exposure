"""50-in-flight concurrency, linearizability, idempotency race, and token rotation tests."""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

import httpx
import pytest

from app.main import create_app


def _reset_payload() -> dict:
    return {
        "teams": [{"team_id": "t1", "token": "tok-t1"}],
        "deployments": [
            {"deployment_id": f"d{i}", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}
            for i in range(10)
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


@pytest.mark.anyio
async def test_50_concurrent_requests_races_and_latency(tmp_path: Path) -> None:
    app = create_app(str(tmp_path / "data"))
    app.state.ctx.startup()
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r = await client.post("/_test/reset", json=_reset_payload())
            assert r.status_code == 204

            # 1. 50 concurrent identical Idempotency-Key POST /releases -> ALL 50 return identical 201
            t0 = time.perf_counter()
            resps = await asyncio.gather(
                *[
                    client.post(
                        "/releases",
                        headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": "same-key"},
                        json={"package": "libz", "version": "1.0.0", "day": 0},
                    )
                    for _ in range(50)
                ]
            )
            dt = time.perf_counter() - t0
            assert dt < 1.0, f"50 identical release retries took {dt:.3f}s"
            assert all(x.status_code == 201 for x in resps)
            assert all(x.json() == resps[0].json() for x in resps)

            # 2. 50 concurrent DIFFERENT keys for the SAME release -> exactly 1 gets 201, 49 get 409 already_released
            t0 = time.perf_counter()
            resps = await asyncio.gather(
                *[
                    client.post(
                        "/releases",
                        headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": f"rel-race-{i}"},
                        json={"package": "libz", "version": "1.1.0", "day": 1},
                    )
                    for i in range(50)
                ]
            )
            dt = time.perf_counter() - t0
            assert dt < 1.0, f"50 racing releases took {dt:.3f}s"
            codes = [x.status_code for x in resps]
            assert codes.count(201) == 1
            assert codes.count(409) == 49
            assert all(
                x.json()["error"]["code"] == "already_released"
                for x in resps
                if x.status_code == 409
            )

            # 3. 50 concurrent DIFFERENT keys for POST /plans on day 2 -> exactly 1 gets 201, 49 get 409 already_planned
            t0 = time.perf_counter()
            resps = await asyncio.gather(
                *[
                    client.post(
                        "/plans",
                        headers={"Authorization": "Bearer tok-ops", "Idempotency-Key": f"plan-race-{i}"},
                        json={"day": 2, "slots": 5},
                    )
                    for i in range(50)
                ]
            )
            dt = time.perf_counter() - t0
            assert dt < 1.0, f"50 racing plans took {dt:.3f}s"
            codes = [x.status_code for x in resps]
            assert codes.count(201) == 1
            assert codes.count(409) == 49

            # 4. Mixed 50 in-flight reads + writes + token rotation
            async def rotate_feed():
                return await client.post(
                    "/tokens",
                    headers={"Authorization": "Bearer tok-ops", "Idempotency-Key": "rot-conc"},
                    json={"role": "feed", "token": "tok-feed-new", "day": 3},
                )

            async def old_feed_write(i: int):
                return await client.post(
                    "/releases",
                    headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": f"old-w-{i}"},
                    json={"package": "libz", "version": f"2.0.{i}", "day": 3},
                )

            async def read_summary():
                return await client.get("/summary", headers={"Authorization": "Bearer tok-ops"})

            tasks = [rotate_feed()] + [old_feed_write(i) for i in range(24)] + [read_summary() for _ in range(25)]
            t0 = time.perf_counter()
            results = await asyncio.gather(*tasks)
            dt = time.perf_counter() - t0
            assert dt < 1.0, f"50 mixed ops took {dt:.3f}s"
            assert results[0].status_code == 200
            assert all(x.status_code in (201, 401) for x in results[1:25])
            assert all(x.status_code == 200 for x in results[25:])
            # After rotation completes, old token MUST be 401
            r_after = await client.post(
                "/releases",
                headers={"Authorization": "Bearer tok-feed", "Idempotency-Key": "after-rot"},
                json={"package": "libz", "version": "9.9.9", "day": 3},
            )
            assert r_after.status_code == 401
    finally:
        app.state.ctx.shutdown()
