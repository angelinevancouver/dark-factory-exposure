"""In-memory state, WAL replay, via graph, as_of history, and v3/v2/v1 export/import."""
from __future__ import annotations

import bisect
import hashlib
import hmac
from typing import Any

from app.models import (
    Advisory,
    CallerIdentity,
    ClosedExposure,
    Deployment,
    Exposure,
    IdempotencyRecord,
    ParsedRange,
    Team,
    compute_fix_by,
    compute_weight,
    is_strict_int,
    parse_range_dict,
    parse_version,
    plan_slot_cost,
    version_in_ranges,
    windows_bitmask,
)
from app.validation import (
    ValidationError,
    canonical_json,
    require_exact_keys,
    require_nonempty_str,
    require_strict_int,
    require_valid_ecosystem,
    require_valid_id,
    require_valid_package,
    require_valid_version,
    validate_ranges,
    validate_requires,
    validate_windows,
)

STAGE1_EXPORT_FORMAT = "exposure-stage-1-export"
STAGE1_EXPORT_VERSION = 1
STAGE1_EXPORT_CHECKSUM_PREFIX = "exposure-stage-1-export-v1:"

STAGE2_EXPORT_FORMAT = "exposure-stage-2-export"
STAGE2_EXPORT_VERSION = 2
STAGE2_EXPORT_CHECKSUM_PREFIX = "exposure-stage-2-export-v2:"

EXPORT_FORMAT = "exposure-stage-3-export"
EXPORT_VERSION = 3
EXPORT_CHECKSUM_PREFIX = "exposure-stage-3-export-v3:"


def _compute_checksum(prefix: str, state_dict: dict[str, Any]) -> str:
    payload = prefix + canonical_json(state_dict)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _compute_export_checksum(state_dict: dict[str, Any]) -> str:
    return _compute_checksum(EXPORT_CHECKSUM_PREFIX, state_dict)


class ServiceState:
    """Authoritative in-memory state for the Stage 3 Exposure service."""

    def __init__(self) -> None:
        self.initialized: bool = False
        self.highest_accepted_day: int = 0
        self.min_as_of: int = 0
        self.teams: dict[str, Team] = {}
        self.deployments: dict[str, Deployment] = {}
        self.active_tokens: dict[str, CallerIdentity] = {}
        self.caller_tokens: dict[str, str] = {}
        self.ever_used_tokens: set[str] = set()
        # (eco, pkg) -> {canonical_version_key: released_spelling}
        self.releases: dict[tuple[str, str], dict[tuple[Any, ...], str]] = {}
        # (eco, pkg) -> sorted list of (canonical_version_key, released_spelling)
        self.sorted_releases: dict[tuple[str, str], list[tuple[tuple[Any, ...], str]]] = {}
        # (eco, pkg) -> {canonical_version_key: raw caller requires list}
        self.release_requires_raw: dict[
            tuple[str, str], dict[tuple[Any, ...], list[dict[str, Any]]]
        ] = {}
        # (eco, pkg) -> {canonical_version_key: tuple[((eco, req_pkg), ParsedRange), ...]}
        self.release_requires: dict[
            tuple[str, str],
            dict[tuple[Any, ...], tuple[tuple[tuple[str, str], ParsedRange], ...]],
        ] = {}
        # (eco, pkg) -> set of canonical_version_key that have been yanked
        self.yanked: dict[tuple[str, str], set[tuple[Any, ...]]] = {}
        # deployment_id -> list of inclusive (from_day, until_day) freeze intervals
        self.freezes: dict[str, list[tuple[int, int]]] = {}
        self.advisories: dict[str, Advisory] = {}
        self.advisories_by_pkg: dict[tuple[str, str], list[str]] = {}
        self.open_exposures: dict[str, dict[str, Exposure]] = {}
        # deployment_id -> list of closed historical exposure intervals
        self.closed_exposures: dict[str, list[ClosedExposure]] = {}
        self.plans: dict[int, dict[str, Any]] = {}
        self.idempotency: dict[tuple[str, str], IdempotencyRecord] = {}
        # Derived cache (never persisted): (eco, pkg) -> {canonical_key: frozenset[advisory_id]}
        self._ver_advs_cache: dict[
            tuple[str, str], dict[tuple[Any, ...], frozenset[str]]
        ] = {}

    @classmethod
    def from_reset_data(cls, reset_data: dict[str, Any]) -> ServiceState:
        st = cls()
        st.initialized = True
        st.highest_accepted_day = 0
        st.min_as_of = 0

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

        for t in reset_data["teams"]:
            tid = t["team_id"]
            tok = t["token"]
            cid = f"team:{tid}"
            st.teams[tid] = Team(team_id=tid)
            st.active_tokens[tok] = CallerIdentity(caller_id=cid, role="team", team_id=tid)
            st.caller_tokens[cid] = tok
            st.ever_used_tokens.add(tok)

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
                settings_history=[(0, d["criticality"], list(wins))],
                scan_history=[(0, None, {})],
            )

        return st

    # ---- Derived queries & caches -----------------------------------------------------

    def is_frozen(self, deployment_id: str, day: int) -> bool:
        """Return True iff deployment_id is covered by any inclusive [from, until] freeze on day."""
        intervals = self.freezes.get(deployment_id)
        if not intervals:
            return False
        for start_day, until_day in intervals:
            if start_day <= day <= until_day:
                return True
        return False

    def advisories_covering(
        self,
        ecosystem: str,
        package: str,
        v_key: tuple[Any, ...],
    ) -> frozenset[str]:
        """Return frozenset of advisory_ids whose ranges contain (ecosystem, package, v_key)."""
        pkey = (ecosystem, package)
        pkg_cache = self._ver_advs_cache.get(pkey)
        if pkg_cache is not None:
            cached = pkg_cache.get(v_key)
            if cached is not None:
                return cached
        else:
            pkg_cache = {}
            self._ver_advs_cache[pkey] = pkg_cache

        aids = self.advisories_by_pkg.get(pkey)
        if not aids:
            res: frozenset[str] = frozenset()
        else:
            matched = [
                aid
                for aid in aids
                if version_in_ranges(v_key, self.advisories[aid].parsed_ranges)
            ]
            res = frozenset(matched)
        pkg_cache[v_key] = res
        return res

    def compute_via(
        self, packages: dict[tuple[str, str], str]
    ) -> dict[tuple[str, str], list[str]]:
        """Return sorted deduplicated top-level package names reaching each running (eco, pkg)."""
        if not packages:
            return {}
        edges: dict[tuple[str, str], list[tuple[str, str]]] = {}
        required: set[tuple[str, str]] = set()
        for pkey, ver in packages.items():
            eco = pkey[0]
            vk = parse_version(eco, ver)
            reqs = self.release_requires.get(pkey, {}).get(vk, ())
            targets = [rpk for rpk, _ in reqs if rpk in packages]
            edges[pkey] = targets
            required.update(targets)

        via: dict[tuple[str, str], set[str]] = {pk: set() for pk in packages}
        for top in sorted(packages.keys() - required):
            top_name = top[1]
            seen: set[tuple[str, str]] = set()
            stack: list[tuple[str, str]] = [top]
            while stack:
                cur = stack.pop()
                if cur not in seen:
                    seen.add(cur)
                    via[cur].add(top_name)
                    stack.extend(edges[cur])
        return {pk: sorted(names) for pk, names in via.items()}

    def exposures_at(
        self, deployment_id: str, target_day: int
    ) -> list[tuple[str, int, int]]:
        """Return [(advisory_id, opened_day, fix_by), ...] open on deployment_id at end of target_day."""
        out: list[tuple[str, int, int]] = []
        active = self.open_exposures.get(deployment_id)
        if active:
            for aid, exp in active.items():
                if exp.active_from <= target_day:
                    out.append((aid, exp.opened_day, exp.fix_by))
        if target_day < self.highest_accepted_day:
            closed = self.closed_exposures.get(deployment_id)
            if closed:
                for c in closed:
                    if c.active_from <= target_day < c.closed_day:
                        out.append((c.advisory_id, c.opened_day, c.fix_by))
        return out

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
            eco = rec["ecosystem"]
            pkg = rec["package"]
            ver = rec["version"]
            vk = parse_version(eco, ver)
            pkey = (eco, pkg)
            rels = self.releases.setdefault(pkey, {})
            if vk not in rels:
                rels[vk] = ver
                bisect.insort(self.sorted_releases.setdefault(pkey, []), (vk, ver))
                raw_reqs = [
                    {
                        "package": r["package"],
                        "range": {
                            "introduced": r["range"]["introduced"],
                            "fixed": r["range"]["fixed"],
                        },
                    }
                    for r in rec.get("requires", ())
                ]
                parsed_reqs = tuple(
                    ((eco, r["package"]), parse_range_dict(eco, r["range"]))
                    for r in raw_reqs
                )
                self.release_requires_raw.setdefault(pkey, {})[vk] = raw_reqs
                self.release_requires.setdefault(pkey, {})[vk] = parsed_reqs
        elif op == "yank":
            eco = rec["ecosystem"]
            pkg = rec["package"]
            ver = rec["version"]
            vk = parse_version(eco, ver)
            self.yanked.setdefault((eco, pkg), set()).add(vk)
        elif op == "freeze":
            did = rec["deployment_id"]
            self.freezes.setdefault(did, []).append((rec["from"], rec["until"]))
        elif op == "advisory":
            aid = rec["advisory_id"]
            eco = rec["ecosystem"]
            pkg = rec["package"]
            pkey = (eco, pkg)
            raw_ranges = [
                {"introduced": r["introduced"], "fixed": r["fixed"]}
                for r in rec["ranges"]
            ]
            parsed_ranges = tuple(parse_range_dict(eco, r) for r in raw_ranges)
            adv = Advisory(
                advisory_id=aid,
                ecosystem=eco,
                package=pkg,
                ranges=raw_ranges,
                parsed_ranges=parsed_ranges,
                severity=rec["severity"],
                likelihood=rec["likelihood"],
                published_day=day,
                exploited_day=None,
            )
            self.advisories[aid] = adv
            self.advisories_by_pkg.setdefault(pkey, []).append(aid)
            self._ver_advs_cache.pop(pkey, None)
            fb = compute_fix_by(day, adv.severity)
            for did, dep in self.deployments.items():
                running_ver = dep.packages.get(pkey)
                if running_ver is not None and version_in_ranges(
                    parse_version(eco, running_ver), parsed_ranges
                ):
                    self.open_exposures.setdefault(did, {})[aid] = Exposure(
                        deployment_id=did,
                        advisory_id=aid,
                        ecosystem=eco,
                        package=pkg,
                        version=running_ver,
                        opened_day=day,
                        fix_by=fb,
                        active_from=day,
                    )
        elif op == "exploited":
            aid = rec["advisory_id"]
            self.advisories[aid].exploited_day = day
        elif op == "scan":
            did = rec["deployment_id"]
            dep = self.deployments[did]
            new_pkgs: dict[tuple[str, str], str] = {
                (e, p): v for e, p, v in rec["packages"]
            }
            dep.packages = new_pkgs
            dep.last_scan_day = day
            snap_pkgs = dict(new_pkgs)
            if dep.scan_history and dep.scan_history[-1][0] == day:
                dep.scan_history[-1] = (day, day, snap_pkgs)
            else:
                dep.scan_history.append((day, day, snap_pkgs))

            prev_exps = self.open_exposures.get(did, {})
            next_exps: dict[str, Exposure] = {}
            for (eco, pkg), ver in new_pkgs.items():
                vk = parse_version(eco, ver)
                for aid in self.advisories_covering(eco, pkg, vk):
                    existing = prev_exps.get(aid)
                    if existing is not None:
                        next_exps[aid] = Exposure(
                            deployment_id=did,
                            advisory_id=aid,
                            ecosystem=eco,
                            package=pkg,
                            version=ver,
                            opened_day=existing.opened_day,
                            fix_by=existing.fix_by,
                            active_from=existing.active_from,
                        )
                    else:
                        adv = self.advisories[aid]
                        next_exps[aid] = Exposure(
                            deployment_id=did,
                            advisory_id=aid,
                            ecosystem=eco,
                            package=pkg,
                            version=ver,
                            opened_day=day,
                            fix_by=compute_fix_by(day, adv.severity),
                            active_from=day,
                        )
            for aid, old_exp in prev_exps.items():
                if aid not in next_exps and old_exp.active_from < day:
                    self.closed_exposures.setdefault(did, []).append(
                        ClosedExposure(
                            advisory_id=aid,
                            opened_day=old_exp.opened_day,
                            fix_by=old_exp.fix_by,
                            active_from=old_exp.active_from,
                            closed_day=day,
                        )
                    )
            if next_exps:
                self.open_exposures[did] = next_exps
            else:
                self.open_exposures.pop(did, None)
        elif op == "change":
            did = rec["deployment_id"]
            dep = self.deployments[did]
            if rec.get("criticality") is not None:
                dep.criticality = rec["criticality"]
            if rec.get("windows") is not None:
                wins = list(rec["windows"])
                dep.windows = wins
                dep.wmask = windows_bitmask(wins)
            entry = (day, dep.criticality, list(dep.windows))
            if dep.settings_history and dep.settings_history[-1][0] == day:
                dep.settings_history[-1] = entry
            else:
                dep.settings_history.append(entry)
        elif op == "token":
            role = rec["role"]
            tid = rec["team_id"]
            new_tok = rec["token"]
            if role is not None:
                cid = f"role:{role}"
                identity = CallerIdentity(caller_id=cid, role=role, team_id=None)
            else:
                cid = f"team:{tid}"
                identity = CallerIdentity(caller_id=cid, role="team", team_id=tid)
            old_tok = self.caller_tokens[cid]
            self.active_tokens.pop(old_tok, None)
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
                        "ecosystem": u["ecosystem"],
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
        ecosystem: str | None,
        limit: int,
        after: tuple[str, str] | None,
        as_of: int | None = None,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Return (exposures_page, has_more) sorted by (deployment_id, advisory_id) asc."""
        target_day = self.highest_accepted_day if as_of is None else as_of
        items: list[dict[str, Any]] = []

        if target_day == self.highest_accepted_day:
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

            for did in dep_ids:
                if after is not None and did < after[0]:
                    continue
                exp_map = self.open_exposures[did]
                via_map: dict[tuple[str, str], list[str]] | None = None
                for aid in sorted(exp_map):
                    if after is not None and (did, aid) <= after:
                        continue
                    exp = exp_map[aid]
                    if ecosystem is not None and exp.ecosystem != ecosystem:
                        continue
                    if len(items) == limit:
                        return items, True
                    if via_map is None:
                        via_map = self.compute_via(self.deployments[did].packages)
                    adv = self.advisories[aid]
                    items.append(
                        {
                            "deployment_id": exp.deployment_id,
                            "advisory_id": exp.advisory_id,
                            "ecosystem": exp.ecosystem,
                            "package": exp.package,
                            "version": exp.version,
                            "via": via_map[(exp.ecosystem, exp.package)],
                            "opened_day": exp.opened_day,
                            "fix_by": exp.fix_by,
                            "exploited": adv.exploited_day is not None
                            and adv.exploited_day <= target_day,
                            "overdue": target_day > exp.fix_by,
                        }
                    )
            return items, False

        # Historical read (target_day < highest_accepted_day): iterate self.deployments
        if deployment_id is not None:
            dep_ids = [deployment_id] if deployment_id in self.deployments else []
        elif caller.role == "team":
            dep_ids = sorted(
                did
                for did, dep in self.deployments.items()
                if dep.team_id == caller.team_id
            )
        else:
            dep_ids = sorted(self.deployments)

        for did in dep_ids:
            if after is not None and did < after[0]:
                continue
            entries = self.exposures_at(did, target_day)
            if not entries:
                continue
            entries.sort(key=lambda item: item[0])
            _, pkgs = self.deployments[did].scan_at(target_day)
            via_map = None
            for aid, opened_day, fix_by in entries:
                if after is not None and (did, aid) <= after:
                    continue
                adv = self.advisories[aid]
                if ecosystem is not None and adv.ecosystem != ecosystem:
                    continue
                if len(items) == limit:
                    return items, True
                if via_map is None:
                    via_map = self.compute_via(pkgs)
                pkey = (adv.ecosystem, adv.package)
                items.append(
                    {
                        "deployment_id": did,
                        "advisory_id": aid,
                        "ecosystem": adv.ecosystem,
                        "package": adv.package,
                        "version": pkgs[pkey],
                        "via": via_map[pkey],
                        "opened_day": opened_day,
                        "fix_by": fix_by,
                        "exploited": adv.exploited_day is not None
                        and adv.exploited_day <= target_day,
                        "overdue": target_day > fix_by,
                    }
                )
        return items, False

    def compute_summary(self, as_of: int | None = None) -> dict[str, int]:
        """Return exact integer fleet summary as of `as_of` (or highest_accepted_day)."""
        target_day = self.highest_accepted_day if as_of is None else as_of
        open_count = 0
        overdue_count = 0
        exploited_count = 0
        total_risk = 0

        if target_day == self.highest_accepted_day:
            for did, exp_map in self.open_exposures.items():
                crit = self.deployments[did].criticality
                for aid, exp in exp_map.items():
                    adv = self.advisories[aid]
                    open_count += 1
                    if target_day > exp.fix_by:
                        overdue_count += 1
                    if adv.exploited_day is not None and adv.exploited_day <= target_day:
                        exploited_count += 1
                    total_risk += compute_weight(
                        crit, adv.severity, adv.exploited_day, exp.fix_by, target_day
                    )
        else:
            for did, dep in self.deployments.items():
                entries = self.exposures_at(did, target_day)
                if not entries:
                    continue
                crit, _ = dep.settings_at(target_day)
                for aid, _opened_day, fix_by in entries:
                    adv = self.advisories[aid]
                    open_count += 1
                    if target_day > fix_by:
                        overdue_count += 1
                    if adv.exploited_day is not None and adv.exploited_day <= target_day:
                        exploited_count += 1
                    total_risk += compute_weight(
                        crit, adv.severity, adv.exploited_day, fix_by, target_day
                    )

        return {
            "day": target_day,
            "open_exposures": open_count,
            "overdue": overdue_count,
            "exploited_open": exploited_count,
            "risk": total_risk,
        }

    # ---- Serialization, Snapshot & Export / Import ------------------------------------

    def to_state_dict(self) -> dict[str, Any]:
        if not self.initialized:
            return {
                "initialized": False,
                "highest_accepted_day": 0,
                "min_as_of": 0,
                "teams": [],
                "deployments": [],
                "tokens": None,
                "ever_used_tokens": [],
                "releases": [],
                "yanks": [],
                "freezes": [],
                "advisories": [],
                "exposures": [],
                "closed_exposures": [],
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
        deps_list: list[dict[str, Any]] = []
        for did in sorted(self.deployments):
            dep = self.deployments[did]
            d_obj = dep.to_api_dict()
            d_obj["settings_history"] = [
                {"day": d, "criticality": c, "windows": list(w)}
                for d, c, w in dep.settings_history
            ]
            d_obj["scan_history"] = [
                {
                    "day": d,
                    "last_scan_day": lsd,
                    "packages": [
                        {
                            "ecosystem": eco,
                            "package": pkg,
                            "version": pkgs[(eco, pkg)],
                        }
                        for eco, pkg in sorted(pkgs)
                    ],
                }
                for d, lsd, pkgs in dep.scan_history
            ]
            deps_list.append(d_obj)

        releases_list: list[dict[str, Any]] = []
        for pkey in sorted(self.releases):
            eco, pkg = pkey
            req_map = self.release_requires_raw.get(pkey, {})
            for vk, ver in self.sorted_releases.get(pkey, ()):
                raw_reqs = req_map.get(vk, [])
                releases_list.append(
                    {
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                        "requires": [
                            {
                                "package": r["package"],
                                "range": {
                                    "introduced": r["range"]["introduced"],
                                    "fixed": r["range"]["fixed"],
                                },
                            }
                            for r in raw_reqs
                        ],
                    }
                )

        yanks_list: list[dict[str, str]] = []
        for pkey in sorted(self.yanked):
            eco, pkg = pkey
            rel_map = self.releases.get(pkey, {})
            for vk in sorted(self.yanked[pkey]):
                yanks_list.append(
                    {"ecosystem": eco, "package": pkg, "version": rel_map[vk]}
                )

        freeze_tuples: list[tuple[str, int, int]] = []
        for did, intervals in self.freezes.items():
            for f_day, u_day in intervals:
                freeze_tuples.append((did, f_day, u_day))
        freeze_tuples.sort()
        freezes_list = [
            {"deployment_id": did, "from": f_day, "until": u_day}
            for did, f_day, u_day in freeze_tuples
        ]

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
                        "ecosystem": exp.ecosystem,
                        "package": exp.package,
                        "version": exp.version,
                        "opened_day": exp.opened_day,
                        "fix_by": exp.fix_by,
                        "active_from": exp.active_from,
                    }
                )

        closed_tuples: list[tuple[str, str, int, int, int, int]] = []
        for did, clist in self.closed_exposures.items():
            for c in clist:
                closed_tuples.append(
                    (did, c.advisory_id, c.active_from, c.closed_day, c.opened_day, c.fix_by)
                )
        closed_tuples.sort()
        closed_exposures_list = [
            {
                "deployment_id": did,
                "advisory_id": aid,
                "opened_day": oday,
                "fix_by": fb,
                "active_from": afrom,
                "closed_day": cday,
            }
            for did, aid, afrom, cday, oday, fb in closed_tuples
        ]

        plans_dict = {
            str(day): self.plans[day] for day in sorted(self.plans)
        }

        idem_list = [
            {
                "caller_id": cid,
                "key": ikey,
                "path": rec.path,
                "req_canonical": rec.req_canonical,
                "status": rec.status,
                "resp_body": rec.resp_body,
            }
            for (cid, ikey), rec in sorted(self.idempotency.items())
        ]

        return {
            "initialized": True,
            "highest_accepted_day": self.highest_accepted_day,
            "min_as_of": self.min_as_of,
            "teams": teams_list,
            "deployments": deps_list,
            "tokens": tokens_obj,
            "ever_used_tokens": sorted(self.ever_used_tokens),
            "releases": releases_list,
            "yanks": yanks_list,
            "freezes": freezes_list,
            "advisories": advisories_list,
            "exposures": exposures_list,
            "closed_exposures": closed_exposures_list,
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
    def _load_teams_and_tokens(cls, st: ServiceState, data: dict[str, Any]) -> None:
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

        ever_raw = data["ever_used_tokens"]
        if not isinstance(ever_raw, list):
            raise ValidationError("state.ever_used_tokens must be a list")
        for idx, tok in enumerate(ever_raw):
            tok_s = require_nonempty_str(tok, f"state.ever_used_tokens[{idx}]")
            if tok_s in st.ever_used_tokens:
                raise ValidationError("duplicate entry in state.ever_used_tokens")
            st.ever_used_tokens.add(tok_s)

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

    @classmethod
    def _load_idempotency(cls, st: ServiceState, idem_raw: Any) -> None:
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

    @classmethod
    def _verify_rule2_exposures(
        cls, st: ServiceState, imported_keys: set[tuple[str, str]]
    ) -> None:
        expected_keys: set[tuple[str, str]] = set()
        for did, dep in st.deployments.items():
            for (eco, pkg), ver in dep.packages.items():
                vk = parse_version(eco, ver)
                for aid in st.advisories_covering(eco, pkg, vk):
                    expected_keys.add((did, aid))
        if imported_keys != expected_keys:
            raise ValidationError("state.exposures does not match Rule 2 exposures")

    @classmethod
    def _verify_interval_scan_coverage(
        cls,
        dep: Deployment,
        adv: Advisory,
        start: int,
        end: int,
        highest_day: int,
        label: str,
    ) -> None:
        pkey = (adv.ecosystem, adv.package)
        sh = dep.scan_history
        n = len(sh)
        for i, (eday, _lsd, epkgs) in enumerate(sh):
            nday = sh[i + 1][0] if i + 1 < n else highest_day + 1
            if eday < end and nday > start:
                ever = epkgs.get(pkey)
                if ever is None or not version_in_ranges(
                    parse_version(adv.ecosystem, ever), adv.parsed_ranges
                ):
                    raise ValidationError(
                        f"{label}: package {adv.ecosystem}/{adv.package} not vulnerable in scan_history[{i}]"
                    )

    @classmethod
    def _load_packages_list(
        cls,
        st: ServiceState,
        pkgs_raw: Any,
        ctx: str,
    ) -> dict[tuple[str, str], str]:
        if not isinstance(pkgs_raw, list):
            raise ValidationError(f"{ctx} must be a list")
        pkgs: dict[tuple[str, str], str] = {}
        for pidx, pitem in enumerate(pkgs_raw):
            if not isinstance(pitem, dict):
                raise ValidationError(f"{ctx}[{pidx}] must be an object")
            require_exact_keys(
                pitem,
                frozenset({"ecosystem", "package", "version"}),
                f"{ctx}[{pidx}]",
            )
            eco = require_valid_ecosystem(
                pitem["ecosystem"], f"{ctx}[{pidx}].ecosystem"
            )
            pkg = require_valid_package(pitem["package"], f"{ctx}[{pidx}].package")
            ver = require_valid_version(
                eco, pitem["version"], f"{ctx}[{pidx}].version"
            )
            pkey = (eco, pkg)
            if pkey in pkgs:
                raise ValidationError(f"duplicate package {eco}/{pkg} in {ctx}")
            vk = parse_version(eco, ver)
            if vk not in st.releases.get(pkey, {}):
                raise ValidationError(
                    f"unreleased package {eco}/{pkg}@{ver} in {ctx}"
                )
            pkgs[pkey] = ver
        return pkgs

    @classmethod
    def _load_plans_v2_v3(
        cls, st: ServiceState, plans_raw: Any, highest_day: int
    ) -> None:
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
            if not isinstance(ups_raw, list):
                raise ValidationError(f"invalid upgrades list in plan {day_key}")
            ups: list[dict[str, str]] = []
            seen_dep_pkg: set[tuple[str, str, str]] = set()
            for uidx, u in enumerate(ups_raw):
                if not isinstance(u, dict):
                    raise ValidationError(
                        f"state.plans[{day_key}].upgrades[{uidx}] must be an object"
                    )
                require_exact_keys(
                    u,
                    frozenset({"deployment_id", "ecosystem", "package", "version"}),
                    f"state.plans[{day_key}].upgrades[{uidx}]",
                )
                u_did = require_valid_id(u["deployment_id"], "upgrade.deployment_id")
                u_eco = require_valid_ecosystem(u["ecosystem"], "upgrade.ecosystem")
                u_pkg = require_valid_package(u["package"], "upgrade.package")
                u_ver = require_valid_version(u_eco, u["version"], "upgrade.version")
                dp_key = (u_did, u_eco, u_pkg)
                if dp_key in seen_dep_pkg:
                    raise ValidationError(
                        f"duplicate (deployment, ecosystem, package) in plan {day_key}"
                    )
                seen_dep_pkg.add(dp_key)
                ups.append(
                    {
                        "deployment_id": u_did,
                        "ecosystem": u_eco,
                        "package": u_pkg,
                        "version": u_ver,
                    }
                )
            if plan_slot_cost(ups) > slots:
                raise ValidationError(
                    f"plan {day_key} slot cost exceeds slots ({slots})"
                )
            st.plans[pday] = {"day": pday, "slots": slots, "upgrades": ups}

    @classmethod
    def from_state_dict(cls, data: Any) -> ServiceState:
        """Validate and deserialize a native Stage 3 state dictionary (exact 15 keys)."""
        if not isinstance(data, dict):
            raise ValidationError("state must be an object")
        require_exact_keys(
            data,
            frozenset(
                {
                    "initialized",
                    "highest_accepted_day",
                    "min_as_of",
                    "teams",
                    "deployments",
                    "tokens",
                    "ever_used_tokens",
                    "releases",
                    "yanks",
                    "freezes",
                    "advisories",
                    "exposures",
                    "closed_exposures",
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
        min_as_of = require_strict_int(
            data["min_as_of"], "state.min_as_of", 0, highest_day
        )

        if not initialized:
            if (
                highest_day != 0
                or min_as_of != 0
                or data["tokens"] is not None
                or data["teams"] != []
                or data["deployments"] != []
                or data["ever_used_tokens"] != []
                or data["releases"] != []
                or data["yanks"] != []
                or data["freezes"] != []
                or data["advisories"] != []
                or data["exposures"] != []
                or data["closed_exposures"] != []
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
        st.min_as_of = min_as_of

        cls._load_teams_and_tokens(st, data)

        # Releases (with requires)
        rels_raw = data["releases"]
        if not isinstance(rels_raw, list):
            raise ValidationError("state.releases must be a list")
        for idx, r in enumerate(rels_raw):
            if not isinstance(r, dict):
                raise ValidationError(f"state.releases[{idx}] must be an object")
            require_exact_keys(
                r,
                frozenset({"ecosystem", "package", "version", "requires"}),
                f"state.releases[{idx}]",
            )
            eco = require_valid_ecosystem(
                r["ecosystem"], f"state.releases[{idx}].ecosystem"
            )
            pkg = require_valid_package(r["package"], f"state.releases[{idx}].package")
            ver = require_valid_version(
                eco, r["version"], f"state.releases[{idx}].version"
            )
            raw_reqs, parsed_reqs = validate_requires(
                eco, pkg, r["requires"], f"state.releases[{idx}].requires"
            )
            pkey = (eco, pkg)
            vk = parse_version(eco, ver)
            rel_map = st.releases.setdefault(pkey, {})
            if vk in rel_map:
                raise ValidationError(
                    f"duplicate release in state: {eco}/{pkg}@{ver}"
                )
            rel_map[vk] = ver
            bisect.insort(st.sorted_releases.setdefault(pkey, []), (vk, ver))
            st.release_requires_raw.setdefault(pkey, {})[vk] = raw_reqs
            st.release_requires.setdefault(pkey, {})[vk] = parsed_reqs

        # Yanks
        yanks_raw = data["yanks"]
        if not isinstance(yanks_raw, list):
            raise ValidationError("state.yanks must be a list")
        for idx, y in enumerate(yanks_raw):
            if not isinstance(y, dict):
                raise ValidationError(f"state.yanks[{idx}] must be an object")
            require_exact_keys(
                y,
                frozenset({"ecosystem", "package", "version"}),
                f"state.yanks[{idx}]",
            )
            eco = require_valid_ecosystem(
                y["ecosystem"], f"state.yanks[{idx}].ecosystem"
            )
            pkg = require_valid_package(y["package"], f"state.yanks[{idx}].package")
            ver = require_valid_version(
                eco, y["version"], f"state.yanks[{idx}].version"
            )
            pkey = (eco, pkg)
            vk = parse_version(eco, ver)
            if vk not in st.releases.get(pkey, {}):
                raise ValidationError(
                    f"yanked version {eco}/{pkg}@{ver} is not in releases"
                )
            y_set = st.yanked.setdefault(pkey, set())
            if vk in y_set:
                raise ValidationError(f"duplicate yank in state: {eco}/{pkg}@{ver}")
            y_set.add(vk)

        # Deployments (with settings_history and scan_history)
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
                        "settings_history",
                        "scan_history",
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
            pkgs = cls._load_packages_list(
                st, d["packages"], f"state.deployments[{idx}].packages"
            )

            # settings_history
            sh_raw = d["settings_history"]
            if not isinstance(sh_raw, list) or not sh_raw:
                raise ValidationError(
                    f"state.deployments[{idx}].settings_history must be a non-empty list"
                )
            settings_hist: list[tuple[int, int, list[int]]] = []
            prev_sday = -1
            for sidx, sh_item in enumerate(sh_raw):
                if not isinstance(sh_item, dict):
                    raise ValidationError(
                        f"state.deployments[{idx}].settings_history[{sidx}] must be an object"
                    )
                require_exact_keys(
                    sh_item,
                    frozenset({"day", "criticality", "windows"}),
                    f"state.deployments[{idx}].settings_history[{sidx}]",
                )
                sday = require_strict_int(
                    sh_item["day"],
                    f"state.deployments[{idx}].settings_history[{sidx}].day",
                    min_as_of,
                    highest_day,
                )
                if sidx == 0 and sday != min_as_of:
                    raise ValidationError(
                        f"state.deployments[{idx}].settings_history[0].day must equal min_as_of"
                    )
                if sday <= prev_sday:
                    raise ValidationError(
                        f"state.deployments[{idx}].settings_history days must be strictly increasing"
                    )
                prev_sday = sday
                scrit = require_strict_int(
                    sh_item["criticality"],
                    f"state.deployments[{idx}].settings_history[{sidx}].criticality",
                    1,
                    5,
                )
                swins = validate_windows(
                    sh_item["windows"],
                    f"state.deployments[{idx}].settings_history[{sidx}].windows",
                )
                settings_hist.append((sday, scrit, swins))
            if settings_hist[-1][1] != crit or settings_hist[-1][2] != wins:
                raise ValidationError(
                    f"state.deployments[{idx}].settings_history[-1] mismatches live settings"
                )

            # scan_history
            sc_raw = d["scan_history"]
            if not isinstance(sc_raw, list) or not sc_raw:
                raise ValidationError(
                    f"state.deployments[{idx}].scan_history must be a non-empty list"
                )
            scan_hist: list[tuple[int, int | None, dict[tuple[str, str], str]]] = []
            prev_cday = -1
            prev_lsd: int | None = None
            for cidx, sc_item in enumerate(sc_raw):
                if not isinstance(sc_item, dict):
                    raise ValidationError(
                        f"state.deployments[{idx}].scan_history[{cidx}] must be an object"
                    )
                require_exact_keys(
                    sc_item,
                    frozenset({"day", "last_scan_day", "packages"}),
                    f"state.deployments[{idx}].scan_history[{cidx}]",
                )
                cday = require_strict_int(
                    sc_item["day"],
                    f"state.deployments[{idx}].scan_history[{cidx}].day",
                    min_as_of,
                    highest_day,
                )
                if cidx == 0 and cday != min_as_of:
                    raise ValidationError(
                        f"state.deployments[{idx}].scan_history[0].day must equal min_as_of"
                    )
                if cday <= prev_cday:
                    raise ValidationError(
                        f"state.deployments[{idx}].scan_history days must be strictly increasing"
                    )
                prev_cday = cday
                clsd = sc_item["last_scan_day"]
                cpkgs = cls._load_packages_list(
                    st,
                    sc_item["packages"],
                    f"state.deployments[{idx}].scan_history[{cidx}].packages",
                )
                if clsd is None:
                    if cidx != 0 or cpkgs:
                        raise ValidationError(
                            f"state.deployments[{idx}].scan_history[{cidx}] null last_scan_day invalid"
                        )
                else:
                    clsd = require_strict_int(
                        clsd,
                        f"state.deployments[{idx}].scan_history[{cidx}].last_scan_day",
                        0,
                        cday,
                    )
                    if cidx > 0 and clsd != cday:
                        raise ValidationError(
                            f"state.deployments[{idx}].scan_history[{cidx}].last_scan_day must equal day"
                        )
                    if prev_lsd is not None and clsd < prev_lsd:
                        raise ValidationError(
                            f"state.deployments[{idx}].scan_history last_scan_day must be non-decreasing"
                        )
                    prev_lsd = clsd
                scan_hist.append((cday, clsd, cpkgs))
            if scan_hist[-1][1] != lsd or scan_hist[-1][2] != pkgs:
                raise ValidationError(
                    f"state.deployments[{idx}].scan_history[-1] mismatches live scan state"
                )

            st.deployments[did] = Deployment(
                deployment_id=did,
                team_id=tid,
                criticality=crit,
                windows=wins,
                wmask=windows_bitmask(wins),
                packages=pkgs,
                last_scan_day=lsd,
                settings_history=settings_hist,
                scan_history=scan_hist,
            )

        # Freezes
        freezes_raw = data["freezes"]
        if not isinstance(freezes_raw, list):
            raise ValidationError("state.freezes must be a list")
        for idx, fr in enumerate(freezes_raw):
            if not isinstance(fr, dict):
                raise ValidationError(f"state.freezes[{idx}] must be an object")
            require_exact_keys(
                fr,
                frozenset({"deployment_id", "from", "until"}),
                f"state.freezes[{idx}]",
            )
            did = require_valid_id(
                fr["deployment_id"], f"state.freezes[{idx}].deployment_id"
            )
            if did not in st.deployments:
                raise ValidationError(f"unknown deployment_id in freeze: {did}")
            f_day = require_strict_int(fr["from"], f"state.freezes[{idx}].from", 0)
            u_day = require_strict_int(fr["until"], f"state.freezes[{idx}].until", f_day)
            st.freezes.setdefault(did, []).append((f_day, u_day))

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
                        "ecosystem",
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
            eco = require_valid_ecosystem(
                a["ecosystem"], f"state.advisories[{idx}].ecosystem"
            )
            pkg = require_valid_package(a["package"], f"state.advisories[{idx}].package")
            raw_ranges, parsed_ranges = validate_ranges(
                eco, a["ranges"], f"state.advisories[{idx}].ranges"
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
                    eday, f"state.advisories[{idx}].exploited_day", pday, highest_day
                )
            adv = Advisory(
                advisory_id=aid,
                ecosystem=eco,
                package=pkg,
                ranges=raw_ranges,
                parsed_ranges=parsed_ranges,
                severity=sev,
                likelihood=lik,
                published_day=pday,
                exploited_day=eday,
            )
            st.advisories[aid] = adv
            st.advisories_by_pkg.setdefault((eco, pkg), []).append(aid)

        # Open exposures (with active_from)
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
                        "ecosystem",
                        "package",
                        "version",
                        "opened_day",
                        "fix_by",
                        "active_from",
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
                raise ValidationError(
                    f"exposure ({did}, {aid}) references unknown entity"
                )
            eco = require_valid_ecosystem(
                e["ecosystem"], f"state.exposures[{idx}].ecosystem"
            )
            pkg = require_valid_package(
                e["package"], f"state.exposures[{idx}].package"
            )
            ver = require_valid_version(
                eco, e["version"], f"state.exposures[{idx}].version"
            )
            pkey = (eco, pkg)
            if pkey != (adv.ecosystem, adv.package) or dep.packages.get(pkey) != ver:
                raise ValidationError(
                    f"exposure ({did}, {aid}) mismatches deployment package/version"
                )
            if not version_in_ranges(parse_version(eco, ver), adv.parsed_ranges):
                raise ValidationError(
                    f"exposure ({did}, {aid}) version is not inside advisory ranges"
                )
            oday = require_strict_int(
                e["opened_day"],
                f"state.exposures[{idx}].opened_day",
                adv.published_day,
                highest_day,
            )
            afrom = require_strict_int(
                e["active_from"],
                f"state.exposures[{idx}].active_from",
                max(oday, min_as_of),
                highest_day,
            )
            fb = require_strict_int(e["fix_by"], f"state.exposures[{idx}].fix_by", 0)
            if fb != compute_fix_by(oday, adv.severity):
                raise ValidationError(f"exposure ({did}, {aid}) has inconsistent fix_by")
            cls._verify_interval_scan_coverage(
                dep, adv, afrom, highest_day + 1, highest_day, f"state.exposures[{idx}]"
            )
            st.open_exposures.setdefault(did, {})[aid] = Exposure(
                deployment_id=did,
                advisory_id=aid,
                ecosystem=eco,
                package=pkg,
                version=ver,
                opened_day=oday,
                fix_by=fb,
                active_from=afrom,
            )

        cls._verify_rule2_exposures(st, imported_keys)

        # Closed exposures
        closed_raw = data["closed_exposures"]
        if not isinstance(closed_raw, list):
            raise ValidationError("state.closed_exposures must be a list")
        closed_by_pair: dict[tuple[str, str], list[ClosedExposure]] = {}
        for idx, ce in enumerate(closed_raw):
            if not isinstance(ce, dict):
                raise ValidationError(f"state.closed_exposures[{idx}] must be an object")
            require_exact_keys(
                ce,
                frozenset(
                    {
                        "deployment_id",
                        "advisory_id",
                        "opened_day",
                        "fix_by",
                        "active_from",
                        "closed_day",
                    }
                ),
                f"state.closed_exposures[{idx}]",
            )
            did = require_valid_id(
                ce["deployment_id"], f"state.closed_exposures[{idx}].deployment_id"
            )
            aid = require_valid_id(
                ce["advisory_id"], f"state.closed_exposures[{idx}].advisory_id"
            )
            dep = st.deployments.get(did)
            adv = st.advisories.get(aid)
            if dep is None or adv is None:
                raise ValidationError(
                    f"closed_exposure ({did}, {aid}) references unknown entity"
                )
            oday = require_strict_int(
                ce["opened_day"],
                f"state.closed_exposures[{idx}].opened_day",
                adv.published_day,
                highest_day,
            )
            afrom = require_strict_int(
                ce["active_from"],
                f"state.closed_exposures[{idx}].active_from",
                max(oday, min_as_of),
                highest_day,
            )
            cday = require_strict_int(
                ce["closed_day"],
                f"state.closed_exposures[{idx}].closed_day",
                afrom + 1,
                highest_day,
            )
            fb = require_strict_int(
                ce["fix_by"], f"state.closed_exposures[{idx}].fix_by", 0
            )
            if fb != compute_fix_by(oday, adv.severity):
                raise ValidationError(
                    f"closed_exposure ({did}, {aid}) has inconsistent fix_by"
                )
            cls._verify_interval_scan_coverage(
                dep, adv, afrom, cday, highest_day, f"state.closed_exposures[{idx}]"
            )
            item = ClosedExposure(
                advisory_id=aid,
                opened_day=oday,
                fix_by=fb,
                active_from=afrom,
                closed_day=cday,
            )
            closed_by_pair.setdefault((did, aid), []).append(item)
            st.closed_exposures.setdefault(did, []).append(item)

        # Verify closed intervals per (did, aid) are strictly non-overlapping and precede active
        for (did, aid), clist in closed_by_pair.items():
            clist.sort(key=lambda c: (c.active_from, c.closed_day))
            for i in range(1, len(clist)):
                if clist[i - 1].closed_day > clist[i].active_from:
                    raise ValidationError(
                        f"overlapping closed_exposures for ({did}, {aid})"
                    )
            active = st.open_exposures.get(did, {}).get(aid)
            if active is not None and clist[-1].closed_day > active.active_from:
                raise ValidationError(
                    f"closed_exposure overlaps active exposure for ({did}, {aid})"
                )

        cls._load_plans_v2_v3(st, data["plans"], highest_day)
        cls._load_idempotency(st, data["idempotency"])
        return st

    @classmethod
    def from_stage2_state_dict(cls, data: Any) -> ServiceState:
        """Validate and migrate a frozen Stage 2 export state dictionary (exact 13 keys)."""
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
                    "yanks",
                    "freezes",
                    "advisories",
                    "exposures",
                    "plans",
                    "idempotency",
                }
            ),
            "stage-2 state",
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
                or data["yanks"] != []
                or data["freezes"] != []
                or data["advisories"] != []
                or data["exposures"] != []
                or data["plans"] != {}
                or data["idempotency"] != []
            ):
                raise ValidationError(
                    "uninitialized stage-2 state must have null tokens and empty collections"
                )
            return cls()

        st = cls()
        st.initialized = True
        st.highest_accepted_day = highest_day
        st.min_as_of = highest_day

        cls._load_teams_and_tokens(st, data)

        # Releases (Stage 2 has no requires -> empty requirements)
        rels_raw = data["releases"]
        if not isinstance(rels_raw, list):
            raise ValidationError("state.releases must be a list")
        for idx, r in enumerate(rels_raw):
            if not isinstance(r, dict):
                raise ValidationError(f"state.releases[{idx}] must be an object")
            require_exact_keys(
                r,
                frozenset({"ecosystem", "package", "version"}),
                f"state.releases[{idx}]",
            )
            eco = require_valid_ecosystem(
                r["ecosystem"], f"state.releases[{idx}].ecosystem"
            )
            pkg = require_valid_package(r["package"], f"state.releases[{idx}].package")
            ver = require_valid_version(
                eco, r["version"], f"state.releases[{idx}].version"
            )
            pkey = (eco, pkg)
            vk = parse_version(eco, ver)
            rel_map = st.releases.setdefault(pkey, {})
            if vk in rel_map:
                raise ValidationError(
                    f"duplicate release in state: {eco}/{pkg}@{ver}"
                )
            rel_map[vk] = ver
            bisect.insort(st.sorted_releases.setdefault(pkey, []), (vk, ver))
            st.release_requires_raw.setdefault(pkey, {})[vk] = []
            st.release_requires.setdefault(pkey, {})[vk] = ()

        # Yanks
        yanks_raw = data["yanks"]
        if not isinstance(yanks_raw, list):
            raise ValidationError("state.yanks must be a list")
        for idx, y in enumerate(yanks_raw):
            if not isinstance(y, dict):
                raise ValidationError(f"state.yanks[{idx}] must be an object")
            require_exact_keys(
                y,
                frozenset({"ecosystem", "package", "version"}),
                f"state.yanks[{idx}]",
            )
            eco = require_valid_ecosystem(
                y["ecosystem"], f"state.yanks[{idx}].ecosystem"
            )
            pkg = require_valid_package(y["package"], f"state.yanks[{idx}].package")
            ver = require_valid_version(
                eco, y["version"], f"state.yanks[{idx}].version"
            )
            pkey = (eco, pkg)
            vk = parse_version(eco, ver)
            if vk not in st.releases.get(pkey, {}):
                raise ValidationError(
                    f"yanked version {eco}/{pkg}@{ver} is not in releases"
                )
            y_set = st.yanked.setdefault(pkey, set())
            if vk in y_set:
                raise ValidationError(f"duplicate yank in state: {eco}/{pkg}@{ver}")
            y_set.add(vk)

        # Deployments (seed single-point history at highest_day, preserving actual last_scan_day)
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
            pkgs = cls._load_packages_list(
                st, d["packages"], f"state.deployments[{idx}].packages"
            )
            if lsd is None and pkgs:
                raise ValidationError(
                    f"deployment {did} has packages without last_scan_day"
                )
            st.deployments[did] = Deployment(
                deployment_id=did,
                team_id=tid,
                criticality=crit,
                windows=wins,
                wmask=windows_bitmask(wins),
                packages=pkgs,
                last_scan_day=lsd,
                settings_history=[(highest_day, crit, list(wins))],
                scan_history=[(highest_day, lsd, dict(pkgs))],
            )

        # Freezes
        freezes_raw = data["freezes"]
        if not isinstance(freezes_raw, list):
            raise ValidationError("state.freezes must be a list")
        for idx, fr in enumerate(freezes_raw):
            if not isinstance(fr, dict):
                raise ValidationError(f"state.freezes[{idx}] must be an object")
            require_exact_keys(
                fr,
                frozenset({"deployment_id", "from", "until"}),
                f"state.freezes[{idx}]",
            )
            did = require_valid_id(
                fr["deployment_id"], f"state.freezes[{idx}].deployment_id"
            )
            if did not in st.deployments:
                raise ValidationError(f"unknown deployment_id in freeze: {did}")
            f_day = require_strict_int(fr["from"], f"state.freezes[{idx}].from", 0)
            u_day = require_strict_int(fr["until"], f"state.freezes[{idx}].until", f_day)
            st.freezes.setdefault(did, []).append((f_day, u_day))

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
                        "ecosystem",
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
            eco = require_valid_ecosystem(
                a["ecosystem"], f"state.advisories[{idx}].ecosystem"
            )
            pkg = require_valid_package(a["package"], f"state.advisories[{idx}].package")
            raw_ranges, parsed_ranges = validate_ranges(
                eco, a["ranges"], f"state.advisories[{idx}].ranges"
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
                    eday, f"state.advisories[{idx}].exploited_day", pday, highest_day
                )
            adv = Advisory(
                advisory_id=aid,
                ecosystem=eco,
                package=pkg,
                ranges=raw_ranges,
                parsed_ranges=parsed_ranges,
                severity=sev,
                likelihood=lik,
                published_day=pday,
                exploited_day=eday,
            )
            st.advisories[aid] = adv
            st.advisories_by_pkg.setdefault((eco, pkg), []).append(aid)

        # Exposures -> active_from = highest_day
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
                        "ecosystem",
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
                raise ValidationError(
                    f"exposure ({did}, {aid}) references unknown entity"
                )
            eco = require_valid_ecosystem(
                e["ecosystem"], f"state.exposures[{idx}].ecosystem"
            )
            pkg = require_valid_package(
                e["package"], f"state.exposures[{idx}].package"
            )
            ver = require_valid_version(
                eco, e["version"], f"state.exposures[{idx}].version"
            )
            pkey = (eco, pkg)
            if pkey != (adv.ecosystem, adv.package) or dep.packages.get(pkey) != ver:
                raise ValidationError(
                    f"exposure ({did}, {aid}) mismatches deployment package/version"
                )
            if not version_in_ranges(parse_version(eco, ver), adv.parsed_ranges):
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
                ecosystem=eco,
                package=pkg,
                version=ver,
                opened_day=oday,
                fix_by=fb,
                active_from=highest_day,
            )

        cls._verify_rule2_exposures(st, imported_keys)
        cls._load_plans_v2_v3(st, data["plans"], highest_day)
        # Copy pre-export Stage 2 idempotency entries VERBATIM (no requires injection!)
        cls._load_idempotency(st, data["idempotency"])
        return st

    @classmethod
    def from_stage1_state_dict(cls, data: Any) -> ServiceState:
        """Validate and migrate a Stage 1 export state dictionary (exact 11 keys)."""
        if not isinstance(data, dict):
            raise ValidationError("stage-1 state must be an object")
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
            "stage-1 state",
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
                    "uninitialized stage-1 state must have null tokens and empty collections"
                )
            return cls()

        st = cls()
        st.initialized = True
        st.highest_accepted_day = highest_day
        st.min_as_of = highest_day

        cls._load_teams_and_tokens(st, data)

        # Releases -> ecosystem = "plain", requires = []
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
            ver = require_valid_version(
                "plain", r["version"], f"state.releases[{idx}].version"
            )
            pkey = ("plain", pkg)
            vk = parse_version("plain", ver)
            rel_map = st.releases.setdefault(pkey, {})
            if vk in rel_map:
                raise ValidationError(f"duplicate release in stage-1 state: {pkg}@{ver}")
            rel_map[vk] = ver
            bisect.insort(st.sorted_releases.setdefault(pkey, []), (vk, ver))
            st.release_requires_raw.setdefault(pkey, {})[vk] = []
            st.release_requires.setdefault(pkey, {})[vk] = ()

        # Deployments -> packages mapped to "plain"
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
                raise ValidationError(
                    f"state.deployments[{idx}].packages must be a list"
                )
            pkgs: dict[tuple[str, str], str] = {}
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
                    "plain",
                    pitem["version"],
                    f"state.deployments[{idx}].packages[{pidx}].version",
                )
                pkey = ("plain", pkg)
                if pkey in pkgs:
                    raise ValidationError(
                        f"duplicate package {pkg} in stage-1 deployment {did}"
                    )
                vk = parse_version("plain", ver)
                if vk not in st.releases.get(pkey, {}):
                    raise ValidationError(
                        f"unreleased package {pkg}@{ver} in stage-1 deployment {did}"
                    )
                pkgs[pkey] = ver
            st.deployments[did] = Deployment(
                deployment_id=did,
                team_id=tid,
                criticality=crit,
                windows=wins,
                wmask=windows_bitmask(wins),
                packages=pkgs,
                last_scan_day=lsd,
                settings_history=[(highest_day, crit, list(wins))],
                scan_history=[(highest_day, lsd, dict(pkgs))],
            )

        # Advisories -> ecosystem = "plain"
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
                "plain", a["ranges"], f"state.advisories[{idx}].ranges"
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
                    eday, f"state.advisories[{idx}].exploited_day", pday, highest_day
                )
            adv = Advisory(
                advisory_id=aid,
                ecosystem="plain",
                package=pkg,
                ranges=raw_ranges,
                parsed_ranges=parsed_ranges,
                severity=sev,
                likelihood=lik,
                published_day=pday,
                exploited_day=eday,
            )
            st.advisories[aid] = adv
            st.advisories_by_pkg.setdefault(("plain", pkg), []).append(aid)

        # Exposures -> ecosystem = "plain", active_from = highest_day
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
                raise ValidationError(
                    f"exposure ({did}, {aid}) references unknown entity"
                )
            pkg = require_valid_package(
                e["package"], f"state.exposures[{idx}].package"
            )
            ver = require_valid_version(
                "plain", e["version"], f"state.exposures[{idx}].version"
            )
            pkey = ("plain", pkg)
            if pkg != adv.package or dep.packages.get(pkey) != ver:
                raise ValidationError(
                    f"exposure ({did}, {aid}) mismatches deployment package/version"
                )
            if not version_in_ranges(parse_version("plain", ver), adv.parsed_ranges):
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
                ecosystem="plain",
                package=pkg,
                version=ver,
                opened_day=oday,
                fix_by=fb,
                active_from=highest_day,
            )

        cls._verify_rule2_exposures(st, imported_keys)

        # Plans -> upgrades mapped to "plain"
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
            seen_dep_pkg: set[tuple[str, str]] = set()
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
                u_did = require_valid_id(u["deployment_id"], "upgrade.deployment_id")
                u_pkg = require_valid_package(u["package"], "upgrade.package")
                u_ver = require_valid_version("plain", u["version"], "upgrade.version")
                if (u_did, u_pkg) in seen_dep_pkg:
                    raise ValidationError(
                        f"duplicate (deployment, package) in stage-1 plan {day_key}"
                    )
                seen_dep_pkg.add((u_did, u_pkg))
                ups.append(
                    {
                        "deployment_id": u_did,
                        "ecosystem": "plain",
                        "package": u_pkg,
                        "version": u_ver,
                    }
                )
            st.plans[pday] = {"day": pday, "slots": slots, "upgrades": ups}

        cls._load_idempotency(st, data["idempotency"])
        return st

    @classmethod
    def from_export_envelope(cls, envelope: dict[str, Any]) -> ServiceState:
        require_exact_keys(
            envelope,
            frozenset({"format", "version", "checksum", "state"}),
            "export envelope",
        )
        fmt = envelope["format"]
        ver = envelope["version"]
        checksum = envelope["checksum"]
        if not isinstance(checksum, str) or len(checksum) != 64:
            raise ValidationError("invalid export checksum")
        state_obj = envelope["state"]
        if not isinstance(state_obj, dict):
            raise ValidationError("export state must be an object")

        if fmt == EXPORT_FORMAT and is_strict_int(ver) and ver == EXPORT_VERSION:
            expected = _compute_checksum(EXPORT_CHECKSUM_PREFIX, state_obj)
            if not hmac.compare_digest(checksum, expected):
                raise ValidationError("export checksum mismatch")
            return cls.from_state_dict(state_obj)

        if (
            fmt == STAGE2_EXPORT_FORMAT
            and is_strict_int(ver)
            and ver == STAGE2_EXPORT_VERSION
        ):
            expected = _compute_checksum(STAGE2_EXPORT_CHECKSUM_PREFIX, state_obj)
            if not hmac.compare_digest(checksum, expected):
                raise ValidationError("stage-2 export checksum mismatch")
            return cls.from_stage2_state_dict(state_obj)

        if (
            fmt == STAGE1_EXPORT_FORMAT
            and is_strict_int(ver)
            and ver == STAGE1_EXPORT_VERSION
        ):
            expected = _compute_checksum(STAGE1_EXPORT_CHECKSUM_PREFIX, state_obj)
            if not hmac.compare_digest(checksum, expected):
                raise ValidationError("stage-1 export checksum mismatch")
            return cls.from_stage1_state_dict(state_obj)

        raise ValidationError("unrecognized export format or version")
