"""Strict JSON decoding, canonicalization, and schema validation (spec §4, Stage 2, Stage 3)."""
from __future__ import annotations

import json
import math
from typing import Any

from app.models import (
    AS_OF_RE,
    ECOSYSTEM_SET,
    LIMIT_RE,
    ParsedRange,
    is_strict_int,
    is_valid_ecosystem,
    is_valid_id,
    is_valid_package,
    is_valid_version,
    parse_version,
)


class ValidationError(Exception):
    """Raised whenever an input violates §4/Stage 2/Stage 3 validation rules (maps to 422)."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def _reject_constant(token: str) -> Any:
    raise ValidationError(f"invalid JSON constant: {token}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValidationError("JSON number is outside the finite range")
    return value


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValidationError(f"duplicate JSON key: {k}")
        obj[k] = v
    return obj


def strict_parse_json_object(raw_bytes: bytes) -> dict[str, Any]:
    """Decode UTF-8 bytes as a strict JSON object (no NaN/Inf, no duplicate keys)."""
    if not raw_bytes:
        raise ValidationError("request body must be a JSON object")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("request body must be valid UTF-8") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_constant,
            parse_float=_parse_finite_float,
        )
    except ValidationError:
        raise
    except Exception as exc:
        raise ValidationError("malformed JSON body") from exc
    if not isinstance(parsed, dict):
        raise ValidationError("JSON body must be an object")
    return parsed


def canonical_json(obj: Any) -> str:
    """Deterministic compact JSON with sorted object keys and preserved array order."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def validate_idempotency_key(values: list[str]) -> str:
    """Validate Idempotency-Key header (1..200 chars, single header, no ASCII controls)."""
    if len(values) != 1:
        raise ValidationError("Idempotency-Key header is required exactly once")
    key = values[0]
    if not isinstance(key, str) or not (1 <= len(key) <= 200):
        raise ValidationError("Idempotency-Key must be 1 to 200 characters")
    for ch in key:
        o = ord(ch)
        if o < 32 or o == 127:
            raise ValidationError("Idempotency-Key contains invalid control character")
    return key


def require_exact_keys(obj: dict[str, Any], allowed: frozenset[str], ctx: str) -> None:
    keys = set(obj.keys())
    extra = keys - allowed
    if extra:
        raise ValidationError(f"unexpected field(s) in {ctx}: {sorted(extra)}")
    missing = allowed - keys
    if missing:
        raise ValidationError(f"missing field(s) in {ctx}: {sorted(missing)}")


def require_keys_with_optional(
    obj: dict[str, Any],
    required: frozenset[str],
    optional: frozenset[str],
    ctx: str,
) -> None:
    keys = set(obj.keys())
    extra = keys - (required | optional)
    if extra:
        raise ValidationError(f"unexpected field(s) in {ctx}: {sorted(extra)}")
    missing = required - keys
    if missing:
        raise ValidationError(f"missing field(s) in {ctx}: {sorted(missing)}")


def require_strict_int(
    value: Any,
    name: str,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if not is_strict_int(value):
        raise ValidationError(f"{name} must be an integer")
    if minimum is not None and value < minimum:
        raise ValidationError(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ValidationError(f"{name} must be <= {maximum}")
    return value


def require_nonempty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or len(value) == 0:
        raise ValidationError(f"{name} must be a non-empty string")
    return value


def require_valid_id(value: Any, name: str) -> str:
    if not is_valid_id(value):
        raise ValidationError(f"{name} must be a valid identifier")
    return value


def require_valid_ecosystem(value: Any, name: str = "ecosystem") -> str:
    if not is_valid_ecosystem(value):
        raise ValidationError(f"{name} must be one of {sorted(ECOSYSTEM_SET)}")
    return value


def extract_optional_ecosystem(
    obj: dict[str, Any], name: str = "ecosystem"
) -> str:
    """Return ecosystem from obj without mutating obj; defaults to 'plain' when omitted."""
    if "ecosystem" not in obj:
        return "plain"
    return require_valid_ecosystem(obj["ecosystem"], name)


def require_valid_package(value: Any, name: str) -> str:
    if not is_valid_package(value):
        raise ValidationError(f"{name} must be a valid package name")
    return value


def require_valid_version(ecosystem: str, value: Any, name: str) -> str:
    if not is_valid_version(ecosystem, value):
        raise ValidationError(f"{name} must be a valid {ecosystem} version")
    return value


def validate_windows(value: Any, name: str = "windows") -> list[int]:
    if not isinstance(value, list) or len(value) == 0:
        raise ValidationError(f"{name} must be a non-empty list of integers 0..6")
    seen: set[int] = set()
    out: list[int] = []
    for item in value:
        w = require_strict_int(item, f"{name}[]", 0, 6)
        if w in seen:
            raise ValidationError(f"{name} must contain distinct weekdays")
        seen.add(w)
        out.append(w)
    return out


_RANGE_KEYS = frozenset({"introduced", "fixed"})


def validate_single_range(
    ecosystem: str,
    item: Any,
    name: str,
) -> tuple[dict[str, str | None], ParsedRange]:
    if not isinstance(item, dict):
        raise ValidationError(f"{name} must be an object")
    require_exact_keys(item, _RANGE_KEYS, name)
    intro_raw = item["introduced"]
    fixed_raw = item["fixed"]
    if intro_raw is not None:
        require_valid_version(ecosystem, intro_raw, f"{name}.introduced")
        intro_t = parse_version(ecosystem, intro_raw)
    else:
        intro_t = None
    if fixed_raw is not None:
        require_valid_version(ecosystem, fixed_raw, f"{name}.fixed")
        fixed_t = parse_version(ecosystem, fixed_raw)
    else:
        fixed_t = None
    if intro_t is not None and fixed_t is not None and not (intro_t < fixed_t):
        raise ValidationError(f"{name}.introduced must be older than fixed")
    return (
        {"introduced": intro_raw, "fixed": fixed_raw},
        ParsedRange(introduced=intro_t, fixed=fixed_t),
    )


def validate_ranges(
    ecosystem: str,
    value: Any,
    name: str = "ranges",
) -> tuple[list[dict[str, str | None]], tuple[ParsedRange, ...]]:
    if not isinstance(value, list) or not (1 <= len(value) <= 10):
        raise ValidationError(f"{name} must be a list of 1 to 10 range objects")
    raw_ranges: list[dict[str, str | None]] = []
    parsed_ranges: list[ParsedRange] = []
    for idx, item in enumerate(value):
        raw_r, parsed_r = validate_single_range(ecosystem, item, f"{name}[{idx}]")
        raw_ranges.append(raw_r)
        parsed_ranges.append(parsed_r)
    return raw_ranges, tuple(parsed_ranges)


_REQUIRE_ITEM_KEYS = frozenset({"package", "range"})


def validate_requires(
    ecosystem: str,
    release_pkg: str,
    value: Any,
    name: str = "requires",
) -> tuple[list[dict[str, Any]], tuple[tuple[tuple[str, str], ParsedRange], ...]]:
    if not isinstance(value, list) or len(value) > 10:
        raise ValidationError(f"{name} must be a list of 0 to 10 requirement objects")
    raw_reqs: list[dict[str, Any]] = []
    parsed_reqs: list[tuple[tuple[str, str], ParsedRange]] = []
    seen_pkgs: set[str] = set()
    for idx, item in enumerate(value):
        if not isinstance(item, dict):
            raise ValidationError(f"{name}[{idx}] must be an object")
        require_exact_keys(item, _REQUIRE_ITEM_KEYS, f"{name}[{idx}]")
        req_pkg = require_valid_package(item["package"], f"{name}[{idx}].package")
        if req_pkg == release_pkg:
            raise ValidationError(f"{name}[{idx}].package must differ from release package")
        if req_pkg in seen_pkgs:
            raise ValidationError(f"duplicate required package in {name}: {req_pkg}")
        seen_pkgs.add(req_pkg)
        raw_r, parsed_r = validate_single_range(
            ecosystem, item["range"], f"{name}[{idx}].range"
        )
        raw_reqs.append({"package": req_pkg, "range": raw_r})
        parsed_reqs.append(((ecosystem, req_pkg), parsed_r))
    return raw_reqs, tuple(parsed_reqs)


_RESET_KEYS = frozenset(
    {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
)
_TEAM_KEYS = frozenset({"team_id", "token"})
_DEPLOYMENT_KEYS = frozenset({"deployment_id", "team_id", "criticality", "windows"})


def validate_reset_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, _RESET_KEYS, "reset body")

    feed_token = require_nonempty_str(body["feed_token"], "feed_token")
    scanner_token = require_nonempty_str(body["scanner_token"], "scanner_token")
    ops_token = require_nonempty_str(body["ops_token"], "ops_token")

    teams_raw = body["teams"]
    if not isinstance(teams_raw, list):
        raise ValidationError("teams must be a list")
    deps_raw = body["deployments"]
    if not isinstance(deps_raw, list):
        raise ValidationError("deployments must be a list")

    used_tokens: set[str] = set()
    for tok_name, tok in (
        ("feed_token", feed_token),
        ("scanner_token", scanner_token),
        ("ops_token", ops_token),
    ):
        if tok in used_tokens:
            raise ValidationError(f"duplicate token: {tok_name}")
        used_tokens.add(tok)

    team_ids: set[str] = set()
    teams: list[dict[str, str]] = []
    for idx, t in enumerate(teams_raw):
        if not isinstance(t, dict):
            raise ValidationError(f"teams[{idx}] must be an object")
        require_exact_keys(t, _TEAM_KEYS, f"teams[{idx}]")
        tid = require_valid_id(t["team_id"], f"teams[{idx}].team_id")
        if tid in team_ids:
            raise ValidationError(f"duplicate team_id: {tid}")
        team_ids.add(tid)
        ttok = require_nonempty_str(t["token"], f"teams[{idx}].token")
        if ttok in used_tokens:
            raise ValidationError(f"duplicate token in teams[{idx}]")
        used_tokens.add(ttok)
        teams.append({"team_id": tid, "token": ttok})

    dep_ids: set[str] = set()
    deployments: list[dict[str, Any]] = []
    for idx, d in enumerate(deps_raw):
        if not isinstance(d, dict):
            raise ValidationError(f"deployments[{idx}] must be an object")
        require_exact_keys(d, _DEPLOYMENT_KEYS, f"deployments[{idx}]")
        did = require_valid_id(d["deployment_id"], f"deployments[{idx}].deployment_id")
        if did in dep_ids:
            raise ValidationError(f"duplicate deployment_id: {did}")
        dep_ids.add(did)
        tid = require_valid_id(d["team_id"], f"deployments[{idx}].team_id")
        if tid not in team_ids:
            raise ValidationError(
                f"deployments[{idx}].team_id references unknown team: {tid}"
            )
        crit = require_strict_int(
            d["criticality"], f"deployments[{idx}].criticality", 1, 5
        )
        wins = validate_windows(d["windows"], f"deployments[{idx}].windows")
        deployments.append(
            {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": wins,
            }
        )

    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }


_TOKEN_ROLE_KEYS = frozenset({"role", "token", "day"})
_TOKEN_TEAM_KEYS = frozenset({"team_id", "token", "day"})


def validate_token_body(body: dict[str, Any]) -> dict[str, Any]:
    keys = set(body.keys())
    if keys == _TOKEN_ROLE_KEYS:
        role = body["role"]
        if role not in ("feed", "scanner"):
            raise ValidationError("role must be 'feed' or 'scanner'")
        token = require_nonempty_str(body["token"], "token")
        day = require_strict_int(body["day"], "day", 0)
        return {"role": role, "team_id": None, "token": token, "day": day}
    if keys == _TOKEN_TEAM_KEYS:
        team_id = require_valid_id(body["team_id"], "team_id")
        token = require_nonempty_str(body["token"], "token")
        day = require_strict_int(body["day"], "day", 0)
        return {"role": None, "team_id": team_id, "token": token, "day": day}
    raise ValidationError(
        "body must contain exact keys {role, token, day} or {team_id, token, day}"
    )


_RELEASE_REQUIRED_KEYS = frozenset({"package", "version", "day"})
_RELEASE_OPTIONAL_KEYS = frozenset({"ecosystem", "requires"})
_ECOSYSTEM_OPTIONAL = frozenset({"ecosystem"})


def validate_release_body(
    body: dict[str, Any],
) -> tuple[
    str,
    str,
    str,
    int,
    list[dict[str, Any]],
    tuple[tuple[tuple[str, str], ParsedRange], ...],
]:
    require_keys_with_optional(
        body, _RELEASE_REQUIRED_KEYS, _RELEASE_OPTIONAL_KEYS, "release body"
    )
    eco = extract_optional_ecosystem(body, "ecosystem")
    pkg = require_valid_package(body["package"], "package")
    ver = require_valid_version(eco, body["version"], "version")
    day = require_strict_int(body["day"], "day", 0)
    if "requires" in body:
        raw_reqs, parsed_reqs = validate_requires(eco, pkg, body["requires"], "requires")
    else:
        raw_reqs, parsed_reqs = [], ()
    return eco, pkg, ver, day, raw_reqs, parsed_reqs


def validate_yank_body(body: dict[str, Any]) -> tuple[str, str, str, int]:
    require_keys_with_optional(
        body, _RELEASE_REQUIRED_KEYS, _ECOSYSTEM_OPTIONAL, "yank body"
    )
    eco = extract_optional_ecosystem(body, "ecosystem")
    pkg = require_valid_package(body["package"], "package")
    ver = require_valid_version(eco, body["version"], "version")
    day = require_strict_int(body["day"], "day", 0)
    return eco, pkg, ver, day


_FREEZE_KEYS = frozenset({"deployment_id", "from", "until", "day"})


def validate_freeze_body(body: dict[str, Any]) -> tuple[str, int, int, int]:
    require_exact_keys(body, _FREEZE_KEYS, "freeze body")
    did = require_valid_id(body["deployment_id"], "deployment_id")
    day = require_strict_int(body["day"], "day", 0)
    from_day = require_strict_int(body["from"], "from", day)
    until_day = require_strict_int(body["until"], "until", from_day)
    return did, from_day, until_day, day


_ADVISORY_REQUIRED_KEYS = frozenset(
    {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
)


def validate_advisory_body(body: dict[str, Any]) -> dict[str, Any]:
    require_keys_with_optional(
        body, _ADVISORY_REQUIRED_KEYS, _ECOSYSTEM_OPTIONAL, "advisory body"
    )
    eco = extract_optional_ecosystem(body, "ecosystem")
    aid = require_valid_id(body["advisory_id"], "advisory_id")
    pkg = require_valid_package(body["package"], "package")
    raw_ranges, parsed_ranges = validate_ranges(eco, body["ranges"], "ranges")
    sev = require_strict_int(body["severity"], "severity", 0, 100)
    lik = require_strict_int(body["likelihood"], "likelihood", 0, 1000)
    day = require_strict_int(body["day"], "day", 0)
    return {
        "advisory_id": aid,
        "ecosystem": eco,
        "package": pkg,
        "ranges": raw_ranges,
        "parsed_ranges": parsed_ranges,
        "severity": sev,
        "likelihood": lik,
        "day": day,
    }


_DAY_KEY = frozenset({"day"})


def validate_exploited_body(body: dict[str, Any]) -> tuple[int, int]:
    require_keys_with_optional(body, _DAY_KEY, frozenset({"since"}), "exploited body")
    day = require_strict_int(body["day"], "day", 0)
    since = require_strict_int(body["since"], "since", 0, day) if "since" in body else day
    return day, since


def validate_amendment_body(
    ecosystem: str, body: dict[str, Any],
) -> tuple[int, list[dict[str, str | None]] | None, int | None]:
    require_keys_with_optional(body, _DAY_KEY, frozenset({"ranges", "severity"}), "amendment body")
    day = require_strict_int(body["day"], "day", 0)
    if "ranges" not in body and "severity" not in body:
        raise ValidationError("amendment requires ranges or severity")
    ranges = validate_ranges(ecosystem, body["ranges"], "ranges")[0] if "ranges" in body else None
    severity = require_strict_int(body["severity"], "severity", 0, 100) if "severity" in body else None
    return day, ranges, severity


def validate_withdrawal_body(body: dict[str, Any]) -> int:
    require_exact_keys(body, _DAY_KEY, "withdrawal body")
    return require_strict_int(body["day"], "day", 0)


def validate_acceptance_body(body: dict[str, Any]) -> tuple[str, str, int, int]:
    require_exact_keys(body, frozenset({"deployment_id", "advisory_id", "until", "day"}), "acceptance body")
    did = require_valid_id(body["deployment_id"], "deployment_id")
    aid = require_valid_id(body["advisory_id"], "advisory_id")
    day = require_strict_int(body["day"], "day", 0)
    until = require_strict_int(body["until"], "until", day)
    return did, aid, day, until


_SCAN_KEYS = frozenset({"day", "packages"})
_SCAN_PKG_REQUIRED_KEYS = frozenset({"package", "version"})


def validate_scan_body(body: dict[str, Any]) -> tuple[int, dict[tuple[str, str], str]]:
    require_exact_keys(body, _SCAN_KEYS, "scan body")
    day = require_strict_int(body["day"], "day", 0)
    pkgs_raw = body["packages"]
    if not isinstance(pkgs_raw, list):
        raise ValidationError("packages must be a list")
    pkgs: dict[tuple[str, str], str] = {}
    for idx, item in enumerate(pkgs_raw):
        if not isinstance(item, dict):
            raise ValidationError(f"packages[{idx}] must be an object")
        require_keys_with_optional(
            item, _SCAN_PKG_REQUIRED_KEYS, _ECOSYSTEM_OPTIONAL, f"packages[{idx}]"
        )
        eco = extract_optional_ecosystem(item, f"packages[{idx}].ecosystem")
        pkg = require_valid_package(item["package"], f"packages[{idx}].package")
        ver = require_valid_version(eco, item["version"], f"packages[{idx}].version")
        pkey = (eco, pkg)
        if pkey in pkgs:
            raise ValidationError(f"duplicate package in scan: {eco}/{pkg}")
        pkgs[pkey] = ver
    return day, pkgs


_CHANGE_ALLOWED_KEYS = frozenset({"day", "criticality", "windows"})


def validate_change_body(
    body: dict[str, Any],
) -> tuple[int, int | None, list[int] | None]:
    keys = set(body.keys())
    extra = keys - _CHANGE_ALLOWED_KEYS
    if extra:
        raise ValidationError(f"unexpected field(s) in change body: {sorted(extra)}")
    if "day" not in keys:
        raise ValidationError("missing required field: day")
    has_crit = "criticality" in keys
    has_wins = "windows" in keys
    if not (has_crit or has_wins):
        raise ValidationError("change body must include criticality and/or windows")
    day = require_strict_int(body["day"], "day", 0)
    crit = (
        require_strict_int(body["criticality"], "criticality", 1, 5)
        if has_crit
        else None
    )
    wins = validate_windows(body["windows"], "windows") if has_wins else None
    return day, crit, wins


_PLAN_KEYS = frozenset({"day", "slots"})


def validate_plan_body(body: dict[str, Any]) -> tuple[int, int]:
    require_exact_keys(body, _PLAN_KEYS, "plan body")
    day = require_strict_int(body["day"], "day", 0)
    slots = require_strict_int(body["slots"], "slots", 0, 1000)
    return day, slots


def validate_as_of_query(
    as_of_values: list[str],
    min_as_of: int,
    max_as_of: int,
) -> int | None:
    if len(as_of_values) > 1:
        raise ValidationError("duplicate as_of query parameter")
    if not as_of_values:
        return None
    raw = as_of_values[0]
    if len(raw) > 32 or AS_OF_RE.match(raw) is None:
        raise ValidationError("as_of must be a non-negative integer")
    val = int(raw)
    if val < min_as_of or val > max_as_of:
        raise ValidationError(f"as_of must be between {min_as_of} and {max_as_of}")
    return val


def validate_known_query(
    known_values: list[str], as_of: int | None, min_known: int, max_day: int,
) -> int | None:
    if len(known_values) > 1:
        raise ValidationError("duplicate known query parameter")
    if not known_values:
        return None
    if as_of is None:
        raise ValidationError("known requires as_of")
    raw = known_values[0]
    if len(raw) > 32 or AS_OF_RE.match(raw) is None:
        raise ValidationError("known must be a non-negative integer")
    val = int(raw)
    floor = max(as_of, min_known)
    if not floor <= val <= max_day:
        raise ValidationError(f"known must be between {floor} and {max_day}")
    return val


def validate_exposures_query(
    dep_values: list[str],
    eco_values: list[str],
    limit_values: list[str],
    after_values: list[str],
    as_of_values: list[str],
    known_values: list[str],
    min_as_of: int,
    min_known: int,
    max_as_of: int,
) -> tuple[str | None, str | None, int, tuple[str, str] | None, int | None, int | None]:
    """Validate all GET /exposures query parameters for 422 BEFORE state lookup (404)."""
    if len(dep_values) > 1:
        raise ValidationError("duplicate deployment_id query parameter")
    deployment_id: str | None = dep_values[0] if len(dep_values) == 1 else None

    if len(eco_values) > 1:
        raise ValidationError("duplicate ecosystem query parameter")
    ecosystem: str | None = None
    if len(eco_values) == 1:
        ecosystem = require_valid_ecosystem(eco_values[0], "ecosystem")

    if len(limit_values) > 1:
        raise ValidationError("duplicate limit query parameter")
    if len(after_values) > 1:
        raise ValidationError("duplicate after query parameter")

    if len(limit_values) == 1:
        raw_limit = limit_values[0]
        if LIMIT_RE.match(raw_limit) is None:
            raise ValidationError("limit must be an integer between 1 and 500")
        limit = int(raw_limit)
        if not (1 <= limit <= 500):
            raise ValidationError("limit must be between 1 and 500")
    else:
        limit = 100

    after: tuple[str, str] | None = None
    if len(after_values) == 1:
        raw_after = after_values[0]
        parts = raw_after.split("/")
        if len(parts) != 2 or not is_valid_id(parts[0]) or not is_valid_id(parts[1]):
            raise ValidationError("after must be <deployment_id>/<advisory_id>")
        after = (parts[0], parts[1])

    as_of = validate_as_of_query(as_of_values, min_as_of, max_as_of)

    known = validate_known_query(known_values, as_of, min_known, max_as_of)
    return deployment_id, ecosystem, limit, after, as_of, known
