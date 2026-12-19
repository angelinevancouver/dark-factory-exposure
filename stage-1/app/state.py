"""Authoritative in-memory ServiceState, deterministic WAL mutations, and export/import."""
from __future__ import annotations

import bisect
import hashlib
import hmac
from typing import Any

from app.models import (
    Advisory,
    CallerIdentity,
    Deployment,
    Exposure,
    IdempotencyRecord,
    Team,
    compute_fix_by,
    compute_weight,
    is_strict_int,
    parse_range_dict,
    parse_version,
    version_in_ranges,
    windows_bitmask,
)
from app.validation import (
    ValidationError,
    canonical_json,
    require_exact_keys,
    require_nonempty_str,
    require_strict_int,
    require_valid_id,
    require_valid_package,
    require_valid_version,
    validate_ranges,
    validate_windows,
)

EXPORT_FORMAT = "exposure-stage-1-export"
EXPORT_VERSION = 1
EXPORT_CHECKSUM_PREFIX = "exposure-stage-1-export-v1:"


def _compute_export_checksum(state_dict: dict[str, Any]) -> str:
    payload = EXPORT_CHECKSUM_PREFIX + canonical_json(state_dict)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class ServiceState:
    """Authoritative in-memory state for the Stage 1 Exposure service."""

    def __init__(self) -> None:
        self.initialized: bool = False
        self.highest_accepted_day: int = 0
        self.teams: dict[str, Team] = {}
        self.deployments: dict[str, Deployment] = {}
        self.active_tokens: dict[str, CallerIdentity] = {}
        self.caller_tokens: dict[str, str] = {}
        self.ever_used_tokens: set[str] = set()
        self.releases: dict[str, set[str]] = {}
        self.sorted_releases: dict[str, list[tuple[tuple[int, int, int], str]]] = {}
        self.advisories: dict[str, Advisory] = {}
        self.advisories_by_pkg: dict[str, list[str]] = {}
        self.open_exposures: dict[str, dict[str, Exposure]] = {}
        self.plans: dict[int, dict[str, Any]] = {}
        self.idempotency: dict[tuple[str, str], IdempotencyRecord] = {}
        # Derived cache (rebuilt lazily, never persisted): pkg -> {ver -> frozenset[advisory_id]}
        self._ver_advs_cache: dict[str, dict[str, frozenset[str]]] = {}

    @classmethod
    def from_reset_data(cls, reset_data: dict[str, Any]) -> ServiceState:
        st = cls()
        st.initialized = True
        st.highest_accepted_day = 0

        # Register role tokens
        for role, field_name in (
            ("feed", "feed_token"),
            ("scanner", "scanner_token"),
            ("ops", "ops_token"),
        ):
            tok = reset_data[field_name]
            cid = f"role:{role}"
            st.active_tokens[tok] = CallerIdentity(caller_id=cid, role=role, team_id=None)
            st.caller_tokens[cid] = tok
            st.ever_used_tokens.add(tok)

        # Register teams
        for t in reset_data["teams"]:
            tid = t["team_id"]
            tok = t["token"]
            cid = f"team:{tid}"
            st.teams[tid] = Team(team_id=tid)
            st.active_tokens[tok] = CallerIdentity(caller_id=cid, role="team", team_id=tid)
            st.caller_tokens[cid] = tok
            st.ever_used_tokens.add(tok)

        # Register deployments (preserving caller-supplied windows order verbatim)
        for d in reset_data["deployments"]:
            did = d["deployment_id"]
            wins = list(d["windows"])
            st.deployments[did] = Deployment(
                deployment_id=did,
                team_id=d["team_id"],
                criticality=d["criticality"],
                windows=wins,
                wmask=windows_bitmask(wins),
                packages={},
                last_scan_day=None,
            )

        return st

    # ---- Derived cache ----------------------------------------------------------------

    def advisories_covering(self, package: str, version_str: str) -> frozenset[str]:
        """Return frozenset of advisory_ids whose ranges contain (package, version_str)."""
        pkg_cache = self._ver_advs_cache.get(package)
        if pkg_cache is not None:
            cached = pkg_cache.get(version_str)
            if cached is not None:
                return cached
        else:
            pkg_cache = {}
            self._ver_advs_cache[package] = pkg_cache

        aids = self.advisories_by_pkg.get(package)
        if not aids:
            res: frozenset[str] = frozenset()
        else:
            v_tuple = parse_version(version_str)
            matched = [
                aid
                for aid in aids
                if version_in_ranges(v_tuple, self.advisories[aid].parsed_ranges)
            ]
            res = frozenset(matched)
        pkg_cache[version_str] = res
        return res

    # ---- Deterministic WAL mutation appliers ------------------------------------------

    def _record_idempotency(self, idem: dict[str, Any]) -> None:
        key = (idem["caller_id"], idem["key"])
        self.idempotency[key] = IdempotencyRecord(
            path=idem["path"],
            req_canonical=idem["req_canonical"],
            status=idem["status"],
            resp_body=idem["resp_body"],
        )

    def apply_wal_record(self, rec: dict[str, Any]) -> None:
        op = rec["op"]
        if op == "idempotency_only":
            self._record_idempotency(rec["idem"])
            return

        day = rec["day"]
        if day > self.highest_accepted_day:
            self.highest_accepted_day = day

        if op == "release":
            pkg = rec["package"]
            ver = rec["version"]
            rels = self.releases.setdefault(pkg, set())
            if ver not in rels:
                rels.add(ver)
                bisect.insort(
                    self.sorted_releases.setdefault(pkg, []),
                    (parse_version(ver), ver),
                )
        elif op == "advisory":
            aid = rec["advisory_id"]
            pkg = rec["package"]
            raw_ranges = [
                {"introduced": r["introduced"], "fixed": r["fixed"]}
                for r in rec["ranges"]
            ]
            parsed_ranges = tuple(parse_range_dict(r) for r in raw_ranges)
            adv = Advisory(
                advisory_id=aid,
                package=pkg,
                ranges=raw_ranges,
                parsed_ranges=parsed_ranges,
                severity=rec["severity"],
                likelihood=rec["likelihood"],
                published_day=day,
                exploited_day=None,
            )
            self.advisories[aid] = adv
            self.advisories_by_pkg.setdefault(pkg, []).append(aid)
            self._ver_advs_cache.pop(pkg, None)
            # Open exposures on any deployment currently running a vulnerable version of pkg
            fb = compute_fix_by(day, adv.severity)
            for did, dep in self.deployments.items():
                running_ver = dep.packages.get(pkg)
                if running_ver is not None and version_in_ranges(
                    parse_version(running_ver), parsed_ranges
                ):
                    self.open_exposures.setdefault(did, {})[aid] = Exposure(
                        deployment_id=did,
                        advisory_id=aid,
                        package=pkg,
                        version=running_ver,
                        opened_day=day,
                        fix_by=fb,
                    )
        elif op == "exploited":
            aid = rec["advisory_id"]
            self.advisories[aid].exploited_day = day
        elif op == "scan":
            did = rec["deployment_id"]
            dep = self.deployments[did]
            new_pkgs: dict[str, str] = {p: v for p, v in rec["packages"]}
            dep.packages = new_pkgs
            dep.last_scan_day = day

            cur_exps = self.open_exposures.get(did)
            next_exps: dict[str, Exposure] = {}
            for pkg, ver in new_pkgs.items():
                for aid in self.advisories_covering(pkg, ver):
                    existing = cur_exps.get(aid) if cur_exps is not None else None
                    if existing is not None:
                        next_exps[aid] = Exposure(
                            deployment_id=did,
                            advisory_id=aid,
                            package=pkg,
                            version=ver,
                            opened_day=existing.opened_day,
                            fix_by=existing.fix_by,
                        )
                    else:
                        adv = self.advisories[aid]
                        next_exps[aid] = Exposure(
                            deployment_id=did,
                            advisory_id=aid,
                            package=pkg,
                            version=ver,
                            opened_day=day,
                            fix_by=compute_fix_by(day, adv.severity),
                        )
            if next_exps:
                self.open_exposures[did] = next_exps
            else:
                self.open_exposures.pop(did, None)
        elif op == "change":
            did = rec["deployment_id"]
            dep = self.deployments[did]
            crit = rec.get("criticality")
            if crit is not None:
                dep.criticality = crit
            wins = rec.get("windows")
            if wins is not None:
                dep.windows = list(wins)
                dep.wmask = windows_bitmask(dep.windows)
        elif op == "token":
            role = rec.get("role")
            team_id = rec.get("team_id")
            new_tok = rec["token"]
            cid = f"role:{role}" if role is not None else f"team:{team_id}"
            old_tok = self.caller_tokens[cid]
            identity = self.active_tokens.pop(old_tok)
            self.active_tokens[new_tok] = identity
            self.caller_tokens[cid] = new_tok
            self.ever_used_tokens.add(new_tok)
        elif op == "plan":
            self.plans[day] = {
                "day": day,
                "slots": rec["slots"],
                "upgrades": [
                    {
                        "deployment_id": u["deployment_id"],
                        "package": u["package"],
                        "version": u["version"],
                    }
                    for u in rec["upgrades"]
                ],
            }
        else:
            raise ValueError(f"unknown WAL op: {op!r}")

        self._record_idempotency(rec["idem"])

    # ---- Read helpers -----------------------------------------------------------------

    def list_exposures(
        self,
        caller: CallerIdentity,
        deployment_id: str | None,
        limit: int,
        after: tuple[str, str] | None,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Return (exposures_page, has_more) sorted by (deployment_id, advisory_id) asc."""
        if deployment_id is not None:
            dep_ids = [deployment_id] if deployment_id in self.open_exposures else []
        elif caller.role == "team":
            dep_ids = sorted(
                did
                for did in self.open_exposures
                if self.deployments[did].team_id == caller.team_id
            )
        else:
            dep_ids = sorted(self.open_exposures)

        cur_day = self.highest_accepted_day
        items: list[dict[str, Any]] = []
        has_more = False

        for did in dep_ids:
            if after is not None and did < after[0]:
                continue
            exp_map = self.open_exposures[did]
            for aid in sorted(exp_map):
                if after is not None and (did, aid) <= after:
                    continue
                if len(items) == limit:
                    has_more = True
                    return items, has_more
                exp = exp_map[aid]
                adv = self.advisories[aid]
                items.append(
                    {
                        "deployment_id": exp.deployment_id,
                        "advisory_id": exp.advisory_id,
                        "package": exp.package,
                        "version": exp.version,
                        "opened_day": exp.opened_day,
                        "fix_by": exp.fix_by,
                        "exploited": adv.exploited_day is not None,
                        "overdue": cur_day > exp.fix_by,
                    }
                )
        return items, has_more

    def compute_summary(self) -> dict[str, int]:
        """Return exact integer fleet summary as of highest_accepted_day (§11)."""
        day = self.highest_accepted_day
        open_count = 0
        overdue_count = 0
        exploited_count = 0
        total_risk = 0

        for did, exp_map in self.open_exposures.items():
            crit = self.deployments[did].criticality
            for aid, exp in exp_map.items():
                adv = self.advisories[aid]
                open_count += 1
                if day > exp.fix_by:
                    overdue_count += 1
                if adv.exploited_day is not None:
                    exploited_count += 1
                total_risk += compute_weight(
                    crit, adv.severity, adv.exploited_day, exp.fix_by, day
                )

        return {
            "day": day,
            "open_exposures": open_count,
            "overdue": overdue_count,
            "exploited_open": exploited_count,
            "risk": total_risk,
        }

    # ---- Serialization, Snapshot & Export / Import (§5, §13) --------------------------

    def to_state_dict(self) -> dict[str, Any]:
        if not self.initialized:
            return {
                "initialized": False,
                "highest_accepted_day": 0,
                "teams": [],
                "deployments": [],
                "tokens": None,
                "ever_used_tokens": [],
                "releases": [],
                "advisories": [],
                "exposures": [],
                "plans": {},
                "idempotency": [],
            }

        tokens_obj = {
            "feed": self.caller_tokens["role:feed"],
            "scanner": self.caller_tokens["role:scanner"],
            "ops": self.caller_tokens["role:ops"],
            "teams": {
                tid: self.caller_tokens[f"team:{tid}"] for tid in sorted(self.teams)
            },
        }

        teams_list = [{"team_id": tid} for tid in sorted(self.teams)]
        deps_list = [
            self.deployments[did].to_api_dict() for did in sorted(self.deployments)
        ]

        releases_list: list[dict[str, str]] = []
        for pkg in sorted(self.releases):
            for _, ver in self.sorted_releases.get(pkg, ()):
                releases_list.append({"package": pkg, "version": ver})

        advisories_list = [
            self.advisories[aid].to_api_dict() for aid in sorted(self.advisories)
        ]

        exposures_list: list[dict[str, Any]] = []
        for did in sorted(self.open_exposures):
            exp_map = self.open_exposures[did]
            for aid in sorted(exp_map):
                exp = exp_map[aid]
                exposures_list.append(
                    {
                        "deployment_id": exp.deployment_id,
                        "advisory_id": exp.advisory_id,
                        "package": exp.package,
                        "version": exp.version,
                        "opened_day": exp.opened_day,
                        "fix_by": exp.fix_by,
                    }
                )

        plans_dict = {
            str(d): {
                "day": p["day"],
                "slots": p["slots"],
                "upgrades": [
                    {
                        "deployment_id": u["deployment_id"],
                        "package": u["package"],
                        "version": u["version"],
                    }
                    for u in p["upgrades"]
                ],
            }
            for d, p in sorted(self.plans.items())
        }

        idem_list = [
            {
                "caller_id": cid,
                "key": key,
                "path": rec.path,
                "req_canonical": rec.req_canonical,
                "status": rec.status,
                "resp_body": rec.resp_body,
            }
            for (cid, key), rec in sorted(self.idempotency.items())
        ]

        return {
            "initialized": True,
            "highest_accepted_day": self.highest_accepted_day,
            "teams": teams_list,
            "deployments": deps_list,
            "tokens": tokens_obj,
            "ever_used_tokens": sorted(self.ever_used_tokens),
            "releases": releases_list,
            "advisories": advisories_list,
            "exposures": exposures_list,
            "plans": plans_dict,
            "idempotency": idem_list,
        }

    def to_export_envelope(self) -> dict[str, Any]:
        state_dict = self.to_state_dict()
        return {
            "format": EXPORT_FORMAT,
            "version": EXPORT_VERSION,
            "checksum": _compute_export_checksum(state_dict),
            "state": state_dict,
        }

    @classmethod
    def from_state_dict(cls, data: Any) -> ServiceState:
        if not isinstance(data, dict):
            raise ValidationError("state must be an object")
        require_exact_keys(
            data,
            frozenset(
                {
                    "initialized",
                    "highest_accepted_day",
                    "teams",
                    "deployments",
                    "tokens",
                    "ever_used_tokens",
                    "releases",
                    "advisories",
                    "exposures",
                    "plans",
                    "idempotency",
                }
            ),
            "state",
        )

        initialized = data["initialized"]
        if type(initialized) is not bool:
            raise ValidationError("state.initialized must be a boolean")

        highest_day = require_strict_int(
            data["highest_accepted_day"], "state.highest_accepted_day", 0
        )

        if not initialized:
            if (
                highest_day != 0
                or data["tokens"] is not None
                or data["teams"] != []
                or data["deployments"] != []
                or data["ever_used_tokens"] != []
                or data["releases"] != []
                or data["advisories"] != []
                or data["exposures"] != []
                or data["plans"] != {}
                or data["idempotency"] != []
            ):
                raise ValidationError(
                    "uninitialized state must have null tokens and empty collections"
                )
            return cls()

        st = cls()
        st.initialized = True
        st.highest_accepted_day = highest_day

        # Teams
        teams_raw = data["teams"]
        if not isinstance(teams_raw, list):
            raise ValidationError("state.teams must be a list")
        for idx, t in enumerate(teams_raw):
            if not isinstance(t, dict):
                raise ValidationError(f"state.teams[{idx}] must be an object")
            require_exact_keys(t, frozenset({"team_id"}), f"state.teams[{idx}]")
            tid = require_valid_id(t["team_id"], f"state.teams[{idx}].team_id")
            if tid in st.teams:
                raise ValidationError(f"duplicate team_id in state: {tid}")
            st.teams[tid] = Team(team_id=tid)

        # ever_used_tokens
        ever_raw = data["ever_used_tokens"]
        if not isinstance(ever_raw, list):
            raise ValidationError("state.ever_used_tokens must be a list")
        for idx, tok in enumerate(ever_raw):
            tok_s = require_nonempty_str(tok, f"state.ever_used_tokens[{idx}]")
            if tok_s in st.ever_used_tokens:
                raise ValidationError("duplicate entry in state.ever_used_tokens")
            st.ever_used_tokens.add(tok_s)

        # tokens
        tokens_raw = data["tokens"]
        if not isinstance(tokens_raw, dict):
            raise ValidationError("state.tokens must be an object when initialized")
        require_exact_keys(
            tokens_raw,
            frozenset({"feed", "scanner", "ops", "teams"}),
            "state.tokens",
        )
        team_tokens_raw = tokens_raw["teams"]
        if not isinstance(team_tokens_raw, dict):
            raise ValidationError("state.tokens.teams must be an object")
        if set(team_tokens_raw.keys()) != set(st.teams.keys()):
            raise ValidationError("state.tokens.teams keys must match state.teams")

        for role in ("feed", "scanner", "ops"):
            tok = require_nonempty_str(tokens_raw[role], f"state.tokens.{role}")
            if tok in st.active_tokens:
                raise ValidationError(f"duplicate active token for {role}")
            if tok not in st.ever_used_tokens:
                raise ValidationError(f"active token for {role} not in ever_used_tokens")
            cid = f"role:{role}"
            st.active_tokens[tok] = CallerIdentity(caller_id=cid, role=role, team_id=None)
            st.caller_tokens[cid] = tok

        for tid, tok_raw in team_tokens_raw.items():
            tok = require_nonempty_str(tok_raw, f"state.tokens.teams[{tid}]")
            if tok in st.active_tokens:
                raise ValidationError(f"duplicate active token for team {tid}")
            if tok not in st.ever_used_tokens:
                raise ValidationError(f"active token for team {tid} not in ever_used_tokens")
            cid = f"team:{tid}"
            st.active_tokens[tok] = CallerIdentity(caller_id=cid, role="team", team_id=tid)
            st.caller_tokens[cid] = tok

        # Releases (must be loaded before validating deployments' running packages)
        rels_raw = data["releases"]
        if not isinstance(rels_raw, list):
            raise ValidationError("state.releases must be a list")
        for idx, r in enumerate(rels_raw):
            if not isinstance(r, dict):
                raise ValidationError(f"state.releases[{idx}] must be an object")
            require_exact_keys(
                r, frozenset({"package", "version"}), f"state.releases[{idx}]"
            )
            pkg = require_valid_package(r["package"], f"state.releases[{idx}].package")
            ver = require_valid_version(r["version"], f"state.releases[{idx}].version")
            pkg_rels = st.releases.setdefault(pkg, set())
            if ver in pkg_rels:
                raise ValidationError(f"duplicate release in state: {pkg}@{ver}")
            pkg_rels.add(ver)
            bisect.insort(
                st.sorted_releases.setdefault(pkg, []),
                (parse_version(ver), ver),
            )

        # Deployments
        deps_raw = data["deployments"]
        if not isinstance(deps_raw, list):
            raise ValidationError("state.deployments must be a list")
        for idx, d in enumerate(deps_raw):
            if not isinstance(d, dict):
                raise ValidationError(f"state.deployments[{idx}] must be an object")
            require_exact_keys(
                d,
                frozenset(
                    {
                        "deployment_id",
                        "team_id",
                        "criticality",
                        "windows",
                        "packages",
                        "last_scan_day",
                    }
                ),
                f"state.deployments[{idx}]",
            )
            did = require_valid_id(
                d["deployment_id"], f"state.deployments[{idx}].deployment_id"
            )
            if did in st.deployments:
                raise ValidationError(f"duplicate deployment_id in state: {did}")
            tid = require_valid_id(d["team_id"], f"state.deployments[{idx}].team_id")
            if tid not in st.teams:
                raise ValidationError(f"unknown team_id in deployment {did}")
            crit = require_strict_int(
                d["criticality"], f"state.deployments[{idx}].criticality", 1, 5
            )
            wins = validate_windows(d["windows"], f"state.deployments[{idx}].windows")
            lsd = d["last_scan_day"]
            if lsd is not None:
                lsd = require_strict_int(
                    lsd, f"state.deployments[{idx}].last_scan_day", 0, highest_day
                )
            pkgs_raw = d["packages"]
            if not isinstance(pkgs_raw, list):
                raise ValidationError(f"state.deployments[{idx}].packages must be a list")
            pkgs: dict[str, str] = {}
            for pidx, pitem in enumerate(pkgs_raw):
                if not isinstance(pitem, dict):
                    raise ValidationError(
                        f"state.deployments[{idx}].packages[{pidx}] must be an object"
                    )
                require_exact_keys(
                    pitem,
                    frozenset({"package", "version"}),
                    f"state.deployments[{idx}].packages[{pidx}]",
                )
                pkg = require_valid_package(
                    pitem["package"],
                    f"state.deployments[{idx}].packages[{pidx}].package",
                )
                ver = require_valid_version(
                    pitem["version"],
                    f"state.deployments[{idx}].packages[{pidx}].version",
                )
                if pkg in pkgs:
                    raise ValidationError(f"duplicate package {pkg} in deployment {did}")
                if ver not in st.releases.get(pkg, ()):
                    raise ValidationError(
                        f"unreleased package {pkg}@{ver} in deployment {did}"
                    )
                pkgs[pkg] = ver
            st.deployments[did] = Deployment(
                deployment_id=did,
                team_id=tid,
                criticality=crit,
                windows=wins,
                wmask=windows_bitmask(wins),
                packages=pkgs,
                last_scan_day=lsd,
            )

        # Advisories
        advs_raw = data["advisories"]
        if not isinstance(advs_raw, list):
            raise ValidationError("state.advisories must be a list")
        for idx, a in enumerate(advs_raw):
            if not isinstance(a, dict):
                raise ValidationError(f"state.advisories[{idx}] must be an object")
            require_exact_keys(
                a,
                frozenset(
                    {
                        "advisory_id",
                        "package",
                        "ranges",
                        "severity",
                        "likelihood",
                        "published_day",
                        "exploited_day",
                    }
                ),
                f"state.advisories[{idx}]",
            )
            aid = require_valid_id(
                a["advisory_id"], f"state.advisories[{idx}].advisory_id"
            )
            if aid in st.advisories:
                raise ValidationError(f"duplicate advisory_id in state: {aid}")
            pkg = require_valid_package(a["package"], f"state.advisories[{idx}].package")
            raw_ranges, parsed_ranges = validate_ranges(
                a["ranges"], f"state.advisories[{idx}].ranges"
            )
            sev = require_strict_int(
                a["severity"], f"state.advisories[{idx}].severity", 0, 100
            )
            lik = require_strict_int(
                a["likelihood"], f"state.advisories[{idx}].likelihood", 0, 1000
            )
            pday = require_strict_int(
                a["published_day"],
                f"state.advisories[{idx}].published_day",
                0,
                highest_day,
            )
            eday = a["exploited_day"]
            if eday is not None:
                eday = require_strict_int(
                    eday,
                    f"state.advisories[{idx}].exploited_day",
                    pday,
                    highest_day,
                )
            st.advisories[aid] = Advisory(
                advisory_id=aid,
                package=pkg,
                ranges=raw_ranges,
                parsed_ranges=parsed_ranges,
                severity=sev,
                likelihood=lik,
                published_day=pday,
                exploited_day=eday,
            )
            st.advisories_by_pkg.setdefault(pkg, []).append(aid)

        # Exposures (must match Rule 2 exactly)
        exps_raw = data["exposures"]
        if not isinstance(exps_raw, list):
            raise ValidationError("state.exposures must be a list")
        imported_keys: set[tuple[str, str]] = set()
        for idx, e in enumerate(exps_raw):
            if not isinstance(e, dict):
                raise ValidationError(f"state.exposures[{idx}] must be an object")
            require_exact_keys(
                e,
                frozenset(
                    {
                        "deployment_id",
                        "advisory_id",
                        "package",
                        "version",
                        "opened_day",
                        "fix_by",
                    }
                ),
                f"state.exposures[{idx}]",
            )
            did = require_valid_id(
                e["deployment_id"], f"state.exposures[{idx}].deployment_id"
            )
            aid = require_valid_id(
                e["advisory_id"], f"state.exposures[{idx}].advisory_id"
            )
            if (did, aid) in imported_keys:
                raise ValidationError(f"duplicate exposure ({did}, {aid}) in state")
            imported_keys.add((did, aid))
            dep = st.deployments.get(did)
            adv = st.advisories.get(aid)
            if dep is None or adv is None:
                raise ValidationError(f"exposure ({did}, {aid}) references unknown entity")
            pkg = require_valid_package(e["package"], f"state.exposures[{idx}].package")
            ver = require_valid_version(e["version"], f"state.exposures[{idx}].version")
            if pkg != adv.package or dep.packages.get(pkg) != ver:
                raise ValidationError(
                    f"exposure ({did}, {aid}) mismatches deployment package/version"
                )
            if not version_in_ranges(parse_version(ver), adv.parsed_ranges):
                raise ValidationError(
                    f"exposure ({did}, {aid}) version is not inside advisory ranges"
                )
            oday = require_strict_int(
                e["opened_day"], f"state.exposures[{idx}].opened_day", 0, highest_day
            )
            fb = require_strict_int(e["fix_by"], f"state.exposures[{idx}].fix_by", 0)
            if fb != compute_fix_by(oday, adv.severity):
                raise ValidationError(f"exposure ({did}, {aid}) has inconsistent fix_by")
            st.open_exposures.setdefault(did, {})[aid] = Exposure(
                deployment_id=did,
                advisory_id=aid,
                package=pkg,
                version=ver,
                opened_day=oday,
                fix_by=fb,
            )

        # Verify no missing Rule 2 exposures
        expected_keys: set[tuple[str, str]] = set()
        for did, dep in st.deployments.items():
            for pkg, ver in dep.packages.items():
                for aid in st.advisories_covering(pkg, ver):
                    expected_keys.add((did, aid))
        if imported_keys != expected_keys:
            raise ValidationError("state.exposures does not match Rule 2 exposures")

        # Plans
        plans_raw = data["plans"]
        if not isinstance(plans_raw, dict):
            raise ValidationError("state.plans must be an object")
        for day_key, p in plans_raw.items():
            if not isinstance(day_key, str) or not isinstance(p, dict):
                raise ValidationError("invalid plan entry in state.plans")
            require_exact_keys(
                p, frozenset({"day", "slots", "upgrades"}), f"state.plans[{day_key}]"
            )
            pday = require_strict_int(
                p["day"], f"state.plans[{day_key}].day", 0, highest_day
            )
            if str(pday) != day_key:
                raise ValidationError(f"plan key {day_key!r} does not match day {pday}")
            slots = require_strict_int(
                p["slots"], f"state.plans[{day_key}].slots", 0, 1000
            )
            ups_raw = p["upgrades"]
            if not isinstance(ups_raw, list) or len(ups_raw) > slots:
                raise ValidationError(f"invalid upgrades list in plan {day_key}")
            ups: list[dict[str, str]] = []
            for uidx, u in enumerate(ups_raw):
                if not isinstance(u, dict):
                    raise ValidationError(
                        f"state.plans[{day_key}].upgrades[{uidx}] must be an object"
                    )
                require_exact_keys(
                    u,
                    frozenset({"deployment_id", "package", "version"}),
                    f"state.plans[{day_key}].upgrades[{uidx}]",
                )
                ups.append(
                    {
                        "deployment_id": require_valid_id(
                            u["deployment_id"], "upgrade.deployment_id"
                        ),
                        "package": require_valid_package(u["package"], "upgrade.package"),
                        "version": require_valid_version(u["version"], "upgrade.version"),
                    }
                )
            st.plans[pday] = {"day": pday, "slots": slots, "upgrades": ups}

        # Idempotency
        idem_raw = data["idempotency"]
        if not isinstance(idem_raw, list):
            raise ValidationError("state.idempotency must be a list")
        valid_callers = set(st.caller_tokens.keys())
        for idx, item in enumerate(idem_raw):
            if not isinstance(item, dict):
                raise ValidationError(f"state.idempotency[{idx}] must be an object")
            require_exact_keys(
                item,
                frozenset(
                    {"caller_id", "key", "path", "req_canonical", "status", "resp_body"}
                ),
                f"state.idempotency[{idx}]",
            )
            cid = require_nonempty_str(
                item["caller_id"], f"state.idempotency[{idx}].caller_id"
            )
            if cid not in valid_callers:
                raise ValidationError(f"unknown caller_id in idempotency: {cid}")
            ikey = require_nonempty_str(item["key"], f"state.idempotency[{idx}].key")
            path = require_nonempty_str(item["path"], f"state.idempotency[{idx}].path")
            req_c = require_nonempty_str(
                item["req_canonical"], f"state.idempotency[{idx}].req_canonical"
            )
            status = require_strict_int(
                item["status"], f"state.idempotency[{idx}].status", 100, 599
            )
            if (cid, ikey) in st.idempotency:
                raise ValidationError(f"duplicate idempotency entry ({cid}, {ikey})")
            st.idempotency[(cid, ikey)] = IdempotencyRecord(
                path=path,
                req_canonical=req_c,
                status=status,
                resp_body=item["resp_body"],
            )

        return st

    @classmethod
    def from_export_envelope(cls, envelope: dict[str, Any]) -> ServiceState:
        require_exact_keys(
            envelope,
            frozenset({"format", "version", "checksum", "state"}),
            "export envelope",
        )
        if envelope["format"] != EXPORT_FORMAT:
            raise ValidationError("unrecognized export format")
        if not is_strict_int(envelope["version"]) or envelope["version"] != EXPORT_VERSION:
            raise ValidationError("unsupported export version")
        checksum = envelope["checksum"]
        if not isinstance(checksum, str) or len(checksum) != 64:
            raise ValidationError("invalid export checksum")
        state_obj = envelope["state"]
        if not isinstance(state_obj, dict):
            raise ValidationError("export state must be an object")
        expected = _compute_export_checksum(state_obj)
        if not hmac.compare_digest(checksum, expected):
            raise ValidationError("export checksum mismatch")
        return cls.from_state_dict(state_obj)
