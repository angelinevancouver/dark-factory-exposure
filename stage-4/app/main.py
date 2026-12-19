"""Starlette ASGI application for Stage 4 Exposure service."""
from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from typing import Any

from starlette.applications import Starlette
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from app import storage
from app.dashboard import DASHBOARD_HTML
from app.models import Advisory, CallerIdentity, parse_version
from app.planner import compute_plan
from app.state import ServiceState
from app.storage import Storage
from app.validation import (
    ValidationError,
    canonical_json,
    strict_parse_json_object,
    validate_acceptance_body,
    validate_advisory_body,
    validate_amendment_body,
    validate_as_of_query,
    validate_change_body,
    validate_exploited_body,
    validate_exposures_query,
    validate_freeze_body,
    validate_idempotency_key,
    validate_known_query,
    validate_plan_body,
    validate_release_body,
    validate_reset_body,
    validate_scan_body,
    validate_token_body,
    validate_withdrawal_body,
    validate_yank_body,
)


def _error_body(code: str, message: str) -> dict[str, Any]:
    return {"error": {"code": code, "message": message}}


def _error_response(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(_error_body(code, message), status_code=status)


def _authenticate(request: Request, state: ServiceState) -> CallerIdentity | None:
    headers = request.headers.getlist("authorization")
    if len(headers) != 1:
        return None
    header = headers[0]
    if not header.startswith("Bearer "):
        return None
    token = header[7:]
    if not token:
        return None
    return state.active_tokens.get(token)


class AppContext:
    def __init__(self, data_dir: str) -> None:
        self.storage = Storage(data_dir)
        self.state: ServiceState = ServiceState()
        self.write_lock = asyncio.Lock()

    def startup(self) -> None:
        self.state = self.storage.open()

    def shutdown(self) -> None:
        self.storage.close()


def create_app(data_dir: str | None = None) -> Starlette:
    resolved_dir = data_dir or os.environ.get("DATA_DIR", "/data")
    ctx = AppContext(resolved_dir)

    @asynccontextmanager
    async def lifespan(_app: Starlette):
        ctx.startup()
        try:
            yield
        finally:
            ctx.shutdown()

    async def _commit_wal_record(record: dict[str, Any]) -> None:
        await asyncio.to_thread(ctx.storage.append_wal, record)
        ctx.state.apply_wal_record(record)
        if ctx.storage.wal_size >= storage.WAL_COMPACT_THRESHOLD_BYTES:
            await asyncio.to_thread(ctx.storage.maybe_compact, ctx.state)

    async def _record_refusal(
        caller_id: str,
        idem_key: str,
        path: str,
        req_canonical: str,
        status: int,
        code: str,
        message: str,
    ) -> JSONResponse:
        body = _error_body(code, message)
        record = {
            "op": "idempotency_only",
            "idem": {
                "caller_id": caller_id,
                "key": idem_key,
                "path": path,
                "req_canonical": req_canonical,
                "status": status,
                "resp_body": body,
            },
        }
        await _commit_wal_record(record)
        return JSONResponse(body, status_code=status)

    def _check_idempotency(
        caller: CallerIdentity,
        idem_key: str,
        path: str,
        req_canonical: str,
    ) -> JSONResponse | None:
        rec = ctx.state.idempotency.get((caller.caller_id, idem_key))
        if rec is None:
            return None
        if rec.path == path and rec.req_canonical == req_canonical:
            return JSONResponse(rec.resp_body, status_code=rec.status)
        return _error_response(
            409,
            "idempotency_key_reuse",
            "Idempotency-Key already used with a different request",
        )

    # ---- Unauthenticated operational, UI & test endpoints -----------------------------

    async def health(_request: Request) -> Response:
        return JSONResponse({"status": "ok"}, status_code=200)

    async def get_dashboard(_request: Request) -> Response:
        return HTMLResponse(
            DASHBOARD_HTML,
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    async def test_reset(request: Request) -> Response:
        raw_bytes = await request.body()
        async with ctx.write_lock:
            try:
                parsed = strict_parse_json_object(raw_bytes)
                cleaned = validate_reset_body(parsed)
            except ValidationError as exc:
                return _error_response(422, "validation_failed", exc.message)
            new_state = ServiceState.from_reset_data(cleaned)
            await asyncio.to_thread(ctx.storage.write_snapshot_generation, new_state)
            ctx.state = new_state
            return Response(status_code=204)

    async def test_export(_request: Request) -> Response:
        return JSONResponse(ctx.state.to_export_envelope(), status_code=200)

    async def test_import(request: Request) -> Response:
        raw_bytes = await request.body()
        async with ctx.write_lock:
            try:
                parsed = strict_parse_json_object(raw_bytes)
                new_state = ServiceState.from_export_envelope(parsed)
            except ValidationError as exc:
                return _error_response(422, "validation_failed", exc.message)
            await asyncio.to_thread(ctx.storage.write_snapshot_generation, new_state)
            ctx.state = new_state
            return Response(status_code=204)

    # ---- Authenticated write endpoints ------------------------------------------------

    async def post_tokens(request: Request) -> Response:
        raw_bytes = await request.body()
        path = request.url.path
        async with ctx.write_lock:
            caller = _authenticate(request, ctx.state)
            if caller is None:
                return _error_response(401, "unauthenticated", "invalid or missing token")
            if caller.role != "ops":
                return _error_response(403, "forbidden", "ops role required")
            try:
                idem_key = validate_idempotency_key(
                    request.headers.getlist("idempotency-key")
                )
                parsed = strict_parse_json_object(raw_bytes)
                cleaned = validate_token_body(parsed)
            except ValidationError as exc:
                return _error_response(422, "validation_failed", exc.message)

            req_canonical = canonical_json(parsed)
            idem_resp = _check_idempotency(caller, idem_key, path, req_canonical)
            if idem_resp is not None:
                return idem_resp

            day = cleaned["day"]
            if day < ctx.state.highest_accepted_day:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "stale_time",
                    "day is earlier than highest accepted day",
                )

            role = cleaned["role"]
            team_id = cleaned["team_id"]
            new_tok = cleaned["token"]

            if team_id is not None and team_id not in ctx.state.teams:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    404,
                    "not_found",
                    f"unknown team_id: {team_id}",
                )

            if new_tok in ctx.state.ever_used_tokens:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "token_taken",
                    "token is already in use or has been used previously",
                )

            if role is not None:
                resp_body = {"token": {"role": role, "day": day}}
            else:
                resp_body = {"token": {"team_id": team_id, "day": day}}

            record = {
                "op": "token",
                "role": role,
                "team_id": team_id,
                "token": new_tok,
                "day": day,
                "idem": {
                    "caller_id": caller.caller_id,
                    "key": idem_key,
                    "path": path,
                    "req_canonical": req_canonical,
                    "status": 200,
                    "resp_body": resp_body,
                },
            }
            await _commit_wal_record(record)
            return JSONResponse(resp_body, status_code=200)

    async def post_releases(request: Request) -> Response:
        raw_bytes = await request.body()
        path = request.url.path
        async with ctx.write_lock:
            caller = _authenticate(request, ctx.state)
            if caller is None:
                return _error_response(401, "unauthenticated", "invalid or missing token")
            if caller.role != "feed":
                return _error_response(403, "forbidden", "feed role required")
            try:
                idem_key = validate_idempotency_key(
                    request.headers.getlist("idempotency-key")
                )
                parsed = strict_parse_json_object(raw_bytes)
                eco, pkg, ver, day, raw_requires, _parsed_requires = (
                    validate_release_body(parsed)
                )
            except ValidationError as exc:
                return _error_response(422, "validation_failed", exc.message)

            req_canonical = canonical_json(parsed)
            idem_resp = _check_idempotency(caller, idem_key, path, req_canonical)
            if idem_resp is not None:
                return idem_resp

            if day < ctx.state.highest_accepted_day:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "stale_time",
                    "day is earlier than highest accepted day",
                )

            vk = parse_version(eco, ver)
            if vk in ctx.state.releases.get((eco, pkg), {}):
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "already_released",
                    f"{eco}/{pkg}@{ver} is already released",
                )

            resp_body = {
                "release": {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "day": day,
                    "requires": raw_requires,
                }
            }
            record = {
                "op": "release",
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "day": day,
                "requires": raw_requires,
                "idem": {
                    "caller_id": caller.caller_id,
                    "key": idem_key,
                    "path": path,
                    "req_canonical": req_canonical,
                    "status": 201,
                    "resp_body": resp_body,
                },
            }
            await _commit_wal_record(record)
            return JSONResponse(resp_body, status_code=201)

    async def post_yanks(request: Request) -> Response:
        raw_bytes = await request.body()
        path = request.url.path
        async with ctx.write_lock:
            caller = _authenticate(request, ctx.state)
            if caller is None:
                return _error_response(401, "unauthenticated", "invalid or missing token")
            if caller.role != "feed":
                return _error_response(403, "forbidden", "feed role required")
            try:
                idem_key = validate_idempotency_key(
                    request.headers.getlist("idempotency-key")
                )
                parsed = strict_parse_json_object(raw_bytes)
                eco, pkg, ver, day = validate_yank_body(parsed)
            except ValidationError as exc:
                return _error_response(422, "validation_failed", exc.message)

            req_canonical = canonical_json(parsed)
            idem_resp = _check_idempotency(caller, idem_key, path, req_canonical)
            if idem_resp is not None:
                return idem_resp

            if day < ctx.state.highest_accepted_day:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "stale_time",
                    "day is earlier than highest accepted day",
                )

            vk = parse_version(eco, ver)
            pkey = (eco, pkg)
            released_ver = ctx.state.releases.get(pkey, {}).get(vk)
            if released_ver is None:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "unknown_release",
                    f"release {eco}/{pkg}@{ver} is not known",
                )

            if vk in ctx.state.yanked.get(pkey, ()):
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "already_yanked",
                    f"{eco}/{pkg}@{released_ver} is already yanked",
                )

            resp_body = {
                "yank": {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": released_ver,
                    "day": day,
                }
            }
            record = {
                "op": "yank",
                "ecosystem": eco,
                "package": pkg,
                "version": released_ver,
                "day": day,
                "idem": {
                    "caller_id": caller.caller_id,
                    "key": idem_key,
                    "path": path,
                    "req_canonical": req_canonical,
                    "status": 200,
                    "resp_body": resp_body,
                },
            }
            await _commit_wal_record(record)
            return JSONResponse(resp_body, status_code=200)

    async def post_freezes(request: Request) -> Response:
        raw_bytes = await request.body()
        path = request.url.path
        async with ctx.write_lock:
            caller = _authenticate(request, ctx.state)
            if caller is None:
                return _error_response(401, "unauthenticated", "invalid or missing token")
            if caller.role not in ("ops", "team"):
                return _error_response(403, "forbidden", "ops or team role required")
            try:
                idem_key = validate_idempotency_key(
                    request.headers.getlist("idempotency-key")
                )
                parsed = strict_parse_json_object(raw_bytes)
                deployment_id, from_day, until_day, day = validate_freeze_body(parsed)
            except ValidationError as exc:
                return _error_response(422, "validation_failed", exc.message)

            req_canonical = canonical_json(parsed)
            idem_resp = _check_idempotency(caller, idem_key, path, req_canonical)
            if idem_resp is not None:
                return idem_resp

            if day < ctx.state.highest_accepted_day:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "stale_time",
                    "day is earlier than highest accepted day",
                )

            dep = ctx.state.deployments.get(deployment_id)
            if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    404,
                    "not_found",
                    f"unknown deployment: {deployment_id}",
                )

            resp_body = {
                "freeze": {
                    "deployment_id": deployment_id,
                    "from": from_day,
                    "until": until_day,
                    "day": day,
                }
            }
            record = {
                "op": "freeze",
                "deployment_id": deployment_id,
                "from": from_day,
                "until": until_day,
                "day": day,
                "idem": {
                    "caller_id": caller.caller_id,
                    "key": idem_key,
                    "path": path,
                    "req_canonical": req_canonical,
                    "status": 201,
                    "resp_body": resp_body,
                },
            }
            await _commit_wal_record(record)
            return JSONResponse(resp_body, status_code=201)

    async def post_advisories(request: Request) -> Response:
        raw_bytes = await request.body()
        path = request.url.path
        async with ctx.write_lock:
            caller = _authenticate(request, ctx.state)
            if caller is None:
                return _error_response(401, "unauthenticated", "invalid or missing token")
            if caller.role != "feed":
                return _error_response(403, "forbidden", "feed role required")
            try:
                idem_key = validate_idempotency_key(
                    request.headers.getlist("idempotency-key")
                )
                parsed = strict_parse_json_object(raw_bytes)
                cleaned = validate_advisory_body(parsed)
            except ValidationError as exc:
                return _error_response(422, "validation_failed", exc.message)

            req_canonical = canonical_json(parsed)
            idem_resp = _check_idempotency(caller, idem_key, path, req_canonical)
            if idem_resp is not None:
                return idem_resp

            day = cleaned["day"]
            if day < ctx.state.highest_accepted_day:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "stale_time",
                    "day is earlier than highest accepted day",
                )

            aid = cleaned["advisory_id"]
            if aid in ctx.state.advisories:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "already_exists",
                    f"advisory {aid} already exists",
                )

            advisory = Advisory(
                aid, cleaned["ecosystem"], cleaned["package"], cleaned["ranges"],
                cleaned["parsed_ranges"], cleaned["severity"], cleaned["likelihood"], day,
            )
            resp_body = {"advisory": advisory.to_api_dict()}
            record = {
                "op": "advisory",
                "advisory_id": aid,
                "ecosystem": cleaned["ecosystem"],
                "package": cleaned["package"],
                "ranges": cleaned["ranges"],
                "severity": cleaned["severity"],
                "likelihood": cleaned["likelihood"],
                "day": day,
                "idem": {
                    "caller_id": caller.caller_id,
                    "key": idem_key,
                    "path": path,
                    "req_canonical": req_canonical,
                    "status": 201,
                    "resp_body": resp_body,
                },
            }
            await _commit_wal_record(record)
            return JSONResponse(resp_body, status_code=201)

    async def mutate_advisory(request: Request, op: str) -> Response:
        raw_bytes = await request.body()
        advisory_id = request.path_params["advisory_id"]
        path = request.url.path
        async with ctx.write_lock:
            caller = _authenticate(request, ctx.state)
            if caller is None:
                return _error_response(401, "unauthenticated", "invalid or missing token")
            if caller.role != "feed":
                return _error_response(403, "forbidden", "feed role required")
            adv = ctx.state.advisories.get(advisory_id)
            if adv is None:
                return _error_response(
                    404, "not_found", f"unknown advisory: {advisory_id}"
                )
            try:
                idem_key = validate_idempotency_key(
                    request.headers.getlist("idempotency-key")
                )
                parsed = strict_parse_json_object(raw_bytes)
                if op == "amendment":
                    day, ranges, severity = validate_amendment_body(adv.ecosystem, parsed)
                    updates = {"ranges": ranges, "severity": severity}
                elif op == "withdrawal":
                    day = validate_withdrawal_body(parsed)
                    updates = {}
                else:
                    day, since = validate_exploited_body(parsed)
                    updates = {"since": since}
            except ValidationError as exc:
                return _error_response(422, "validation_failed", exc.message)

            req_canonical = canonical_json(parsed)
            idem_resp = _check_idempotency(caller, idem_key, path, req_canonical)
            if idem_resp is not None:
                return idem_resp

            if day < ctx.state.highest_accepted_day:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "stale_time",
                    "day is earlier than highest accepted day",
                )

            if adv.withdrawn_day is not None:
                return await _record_refusal(
                    caller.caller_id, idem_key, path, req_canonical,
                    409, "withdrawn", f"advisory {advisory_id} is withdrawn",
                )

            adv_dict = adv.to_api_dict()
            if op == "amendment":
                adv_dict.update({key: value for key, value in updates.items() if value is not None})
                adv_dict["amended_day"] = day
            elif op == "withdrawal":
                adv_dict["withdrawn_day"] = day
            else:
                if adv.exploited_day is not None:
                    return await _record_refusal(
                        caller.caller_id, idem_key, path, req_canonical, 409,
                        "already_exploited", f"advisory {advisory_id} is already flagged exploited",
                    )
                if since < adv.published_day:
                    return await _record_refusal(
                        caller.caller_id, idem_key, path, req_canonical, 409,
                        "before_publication", "exploit predates advisory publication",
                    )
                adv_dict["exploited_day"] = since
            resp_body = {"advisory": adv_dict}
            record = {
                "op": op,
                **updates,
                "advisory_id": advisory_id,
                "day": day,
                "idem": {
                    "caller_id": caller.caller_id,
                    "key": idem_key,
                    "path": path,
                    "req_canonical": req_canonical,
                    "status": 200,
                    "resp_body": resp_body,
                },
            }
            await _commit_wal_record(record)
            return JSONResponse(resp_body, status_code=200)

    async def post_advisory_exploited(request: Request) -> Response:
        return await mutate_advisory(request, "exploited")

    async def post_advisory_amendment(request: Request) -> Response:
        return await mutate_advisory(request, "amendment")

    async def post_advisory_withdrawal(request: Request) -> Response:
        return await mutate_advisory(request, "withdrawal")

    async def post_acceptances(request: Request) -> Response:
        raw_bytes = await request.body()
        path = request.url.path
        async with ctx.write_lock:
            caller = _authenticate(request, ctx.state)
            if caller is None:
                return _error_response(401, "unauthenticated", "invalid or missing token")
            if caller.role not in ("ops", "team"):
                return _error_response(403, "forbidden", "ops or team role required")
            try:
                idem_key = validate_idempotency_key(request.headers.getlist("idempotency-key"))
                parsed = strict_parse_json_object(raw_bytes)
                did, aid, day, until = validate_acceptance_body(parsed)
            except ValidationError as exc:
                return _error_response(422, "validation_failed", exc.message)

            req_canonical = canonical_json(parsed)
            idem_resp = _check_idempotency(caller, idem_key, path, req_canonical)
            if idem_resp is not None:
                return idem_resp
            if day < ctx.state.highest_accepted_day:
                return await _record_refusal(
                    caller.caller_id, idem_key, path, req_canonical,
                    409, "stale_time", "day is earlier than highest accepted day",
                )
            dep = ctx.state.deployments.get(did)
            if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
                return await _record_refusal(
                    caller.caller_id, idem_key, path, req_canonical,
                    404, "not_found", f"unknown deployment: {did}",
                )
            if aid not in ctx.state.open_exposures.get(did, {}):
                return await _record_refusal(
                    caller.caller_id, idem_key, path, req_canonical,
                    409, "not_exposed", f"deployment {did} has no open exposure to {aid}",
                )
            resp_body = {"acceptance": {"deployment_id": did, "advisory_id": aid, "from": day, "until": until}}
            await _commit_wal_record({
                "op": "acceptance", "deployment_id": did, "advisory_id": aid, "day": day, "until": until,
                "idem": {
                    "caller_id": caller.caller_id, "key": idem_key, "path": path,
                    "req_canonical": req_canonical, "status": 201, "resp_body": resp_body,
                },
            })
            return JSONResponse(resp_body, status_code=201)

    async def post_deployment_scans(request: Request) -> Response:
        raw_bytes = await request.body()
        deployment_id = request.path_params["deployment_id"]
        path = request.url.path
        async with ctx.write_lock:
            caller = _authenticate(request, ctx.state)
            if caller is None:
                return _error_response(401, "unauthenticated", "invalid or missing token")
            if caller.role != "scanner":
                return _error_response(403, "forbidden", "scanner role required")
            dep = ctx.state.deployments.get(deployment_id)
            if dep is None:
                return _error_response(
                    404, "not_found", f"unknown deployment: {deployment_id}"
                )
            try:
                idem_key = validate_idempotency_key(
                    request.headers.getlist("idempotency-key")
                )
                parsed = strict_parse_json_object(raw_bytes)
                day, pkgs = validate_scan_body(parsed)
            except ValidationError as exc:
                return _error_response(422, "validation_failed", exc.message)

            req_canonical = canonical_json(parsed)
            idem_resp = _check_idempotency(caller, idem_key, path, req_canonical)
            if idem_resp is not None:
                return idem_resp

            earliest = max(ctx.state.min_scan_day, ctx.state.highest_accepted_day - 14)
            if day < earliest:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "stale_time",
                    "scan day is earlier than the allowed window",
                )

            for (eco, pkg), ver in pkgs.items():
                vk = parse_version(eco, ver)
                if vk not in ctx.state.releases.get((eco, pkg), {}):
                    return await _record_refusal(
                        caller.caller_id,
                        idem_key,
                        path,
                        req_canonical,
                        409,
                        "unknown_release",
                        f"release {eco}/{pkg}@{ver} is not known",
                    )

            sorted_pkg_triples = [
                [eco, pkg, pkgs[(eco, pkg)]] for eco, pkg in sorted(pkgs)
            ]
            dep_dict = dep.to_api_dict()
            if dep.last_scan_day is None or day >= dep.last_scan_day:
                dep_dict["packages"] = [
                    {"ecosystem": eco, "package": pkg, "version": ver}
                    for eco, pkg, ver in sorted_pkg_triples
                ]
                dep_dict["last_scan_day"] = day
            resp_body = {"deployment": dep_dict}
            record = {
                "op": "scan",
                "deployment_id": deployment_id,
                "day": day,
                "packages": sorted_pkg_triples,
                "idem": {
                    "caller_id": caller.caller_id,
                    "key": idem_key,
                    "path": path,
                    "req_canonical": req_canonical,
                    "status": 200,
                    "resp_body": resp_body,
                },
            }
            await _commit_wal_record(record)
            return JSONResponse(resp_body, status_code=200)

    async def post_deployment_changes(request: Request) -> Response:
        raw_bytes = await request.body()
        deployment_id = request.path_params["deployment_id"]
        path = request.url.path
        async with ctx.write_lock:
            caller = _authenticate(request, ctx.state)
            if caller is None:
                return _error_response(401, "unauthenticated", "invalid or missing token")
            if caller.role != "ops":
                return _error_response(403, "forbidden", "ops role required")
            dep = ctx.state.deployments.get(deployment_id)
            if dep is None:
                return _error_response(
                    404, "not_found", f"unknown deployment: {deployment_id}"
                )
            try:
                idem_key = validate_idempotency_key(
                    request.headers.getlist("idempotency-key")
                )
                parsed = strict_parse_json_object(raw_bytes)
                day, crit, wins = validate_change_body(parsed)
            except ValidationError as exc:
                return _error_response(422, "validation_failed", exc.message)

            req_canonical = canonical_json(parsed)
            idem_resp = _check_idempotency(caller, idem_key, path, req_canonical)
            if idem_resp is not None:
                return idem_resp

            if day < ctx.state.highest_accepted_day:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "stale_time",
                    "day is earlier than highest accepted day",
                )

            new_crit = crit if crit is not None else dep.criticality
            new_wins = list(wins) if wins is not None else list(dep.windows)
            dep_dict = dep.to_api_dict()
            dep_dict["criticality"] = new_crit
            dep_dict["windows"] = new_wins
            resp_body = {"deployment": dep_dict}

            record = {
                "op": "change",
                "deployment_id": deployment_id,
                "day": day,
                "criticality": crit,
                "windows": list(wins) if wins is not None else None,
                "idem": {
                    "caller_id": caller.caller_id,
                    "key": idem_key,
                    "path": path,
                    "req_canonical": req_canonical,
                    "status": 200,
                    "resp_body": resp_body,
                },
            }
            await _commit_wal_record(record)
            return JSONResponse(resp_body, status_code=200)

    async def post_plans(request: Request) -> Response:
        raw_bytes = await request.body()
        path = request.url.path
        async with ctx.write_lock:
            caller = _authenticate(request, ctx.state)
            if caller is None:
                return _error_response(401, "unauthenticated", "invalid or missing token")
            if caller.role != "ops":
                return _error_response(403, "forbidden", "ops role required")
            try:
                idem_key = validate_idempotency_key(
                    request.headers.getlist("idempotency-key")
                )
                parsed = strict_parse_json_object(raw_bytes)
                day, slots = validate_plan_body(parsed)
            except ValidationError as exc:
                return _error_response(422, "validation_failed", exc.message)

            req_canonical = canonical_json(parsed)
            idem_resp = _check_idempotency(caller, idem_key, path, req_canonical)
            if idem_resp is not None:
                return idem_resp

            if day < ctx.state.highest_accepted_day:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "stale_time",
                    "day is earlier than highest accepted day",
                )

            if day in ctx.state.plans:
                return await _record_refusal(
                    caller.caller_id,
                    idem_key,
                    path,
                    req_canonical,
                    409,
                    "already_planned",
                    f"plan for day {day} already exists",
                )

            upgrades = compute_plan(ctx.state, day, slots)
            resp_body = {
                "plan": {
                    "day": day,
                    "slots": slots,
                    "upgrades": upgrades,
                }
            }
            record = {
                "op": "plan",
                "day": day,
                "slots": slots,
                "upgrades": upgrades,
                "idem": {
                    "caller_id": caller.caller_id,
                    "key": idem_key,
                    "path": path,
                    "req_canonical": req_canonical,
                    "status": 201,
                    "resp_body": resp_body,
                },
            }
            await _commit_wal_record(record)
            return JSONResponse(resp_body, status_code=201)

    # ---- Authenticated read endpoints (lock-free on committed state) ------------------

    async def get_advisory(request: Request) -> Response:
        state = ctx.state
        caller = _authenticate(request, state)
        if caller is None:
            return _error_response(401, "unauthenticated", "invalid or missing token")
        if caller.role != "ops":
            return _error_response(403, "forbidden", "ops role required")
        advisory_id = request.path_params["advisory_id"]
        adv = state.advisories.get(advisory_id)
        if adv is None:
            return _error_response(404, "not_found", f"unknown advisory: {advisory_id}")
        return JSONResponse({"advisory": adv.to_api_dict()}, status_code=200)

    async def get_deployment(request: Request) -> Response:
        state = ctx.state
        caller = _authenticate(request, state)
        if caller is None:
            return _error_response(401, "unauthenticated", "invalid or missing token")
        if caller.role not in ("ops", "team"):
            return _error_response(403, "forbidden", "ops or team role required")
        deployment_id = request.path_params["deployment_id"]
        dep = state.deployments.get(deployment_id)
        if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
            return _error_response(
                404, "not_found", f"unknown deployment: {deployment_id}"
            )
        try:
            as_of = validate_as_of_query(
                request.query_params.getlist("as_of"),
                state.min_as_of,
                state.highest_accepted_day,
            )
        except ValidationError as exc:
            return _error_response(422, "validation_failed", exc.message)
        dep_obj = dep.to_api_dict() if as_of is None else dep.to_api_dict_at(as_of)
        return JSONResponse({"deployment": dep_obj}, status_code=200)

    async def get_exposures(request: Request) -> Response:
        state = ctx.state
        caller = _authenticate(request, state)
        if caller is None:
            return _error_response(401, "unauthenticated", "invalid or missing token")
        if caller.role not in ("ops", "team"):
            return _error_response(403, "forbidden", "ops or team role required")

        qp = request.query_params
        try:
            deployment_id, ecosystem, limit, after, as_of, known = validate_exposures_query(
                qp.getlist("deployment_id"),
                qp.getlist("ecosystem"),
                qp.getlist("limit"),
                qp.getlist("after"),
                qp.getlist("as_of"),
                qp.getlist("known"),
                state.min_as_of,
                state.min_known,
                state.highest_accepted_day,
            )
        except ValidationError as exc:
            return _error_response(422, "validation_failed", exc.message)

        if deployment_id is not None:
            dep = state.deployments.get(deployment_id)
            if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
                return _error_response(
                    404, "not_found", f"unknown deployment: {deployment_id}"
                )

        exposures, has_more = state.list_exposures(
            caller, deployment_id, ecosystem, limit, after, as_of=as_of, known=known
        )
        return JSONResponse(
            {"exposures": exposures, "has_more": has_more}, status_code=200
        )

    async def get_summary(request: Request) -> Response:
        state = ctx.state
        caller = _authenticate(request, state)
        if caller is None:
            return _error_response(401, "unauthenticated", "invalid or missing token")
        if caller.role != "ops":
            return _error_response(403, "forbidden", "ops role required")
        try:
            as_of = validate_as_of_query(
                request.query_params.getlist("as_of"),
                state.min_as_of,
                state.highest_accepted_day,
            )
            known = validate_known_query(
                request.query_params.getlist("known"), as_of, state.min_known, state.highest_accepted_day,
            )
        except ValidationError as exc:
            return _error_response(422, "validation_failed", exc.message)
        return JSONResponse(state.compute_summary(as_of=as_of, known=known), status_code=200)

    # ---- Exception handlers -----------------------------------------------------------

    async def http_exception_handler(
        _request: Request, exc: StarletteHTTPException
    ) -> Response:
        if exc.status_code == 404:
            return _error_response(404, "not_found", "resource not found")
        if exc.status_code == 405:
            return _error_response(405, "method_not_allowed", "method not allowed")
        return _error_response(exc.status_code, "http_error", str(exc.detail))

    routes = [
        Route("/health", health, methods=["GET"]),
        Route("/dashboard", get_dashboard, methods=["GET"]),
        Route("/_test/reset", test_reset, methods=["POST"]),
        Route("/_test/export", test_export, methods=["GET"]),
        Route("/_test/import", test_import, methods=["POST"]),
        Route("/tokens", post_tokens, methods=["POST"]),
        Route("/releases", post_releases, methods=["POST"]),
        Route("/yanks", post_yanks, methods=["POST"]),
        Route("/freezes", post_freezes, methods=["POST"]),
        Route("/advisories", post_advisories, methods=["POST"]),
        Route(
            "/advisories/{advisory_id}/exploited",
            post_advisory_exploited,
            methods=["POST"],
        ),
        Route("/advisories/{advisory_id}/amendments", post_advisory_amendment, methods=["POST"]),
        Route("/advisories/{advisory_id}/withdrawal", post_advisory_withdrawal, methods=["POST"]),
        Route("/advisories/{advisory_id}", get_advisory, methods=["GET"]),
        Route("/acceptances", post_acceptances, methods=["POST"]),
        Route(
            "/deployments/{deployment_id}/scans",
            post_deployment_scans,
            methods=["POST"],
        ),
        Route(
            "/deployments/{deployment_id}/changes",
            post_deployment_changes,
            methods=["POST"],
        ),
        Route("/deployments/{deployment_id}", get_deployment, methods=["GET"]),
        Route("/exposures", get_exposures, methods=["GET"]),
        Route("/plans", post_plans, methods=["POST"]),
        Route("/summary", get_summary, methods=["GET"]),
    ]

    app = Starlette(
        routes=routes,
        lifespan=lifespan,
        exception_handlers={StarletteHTTPException: http_exception_handler},
    )
    app.state.ctx = ctx
    return app


app = create_app()
