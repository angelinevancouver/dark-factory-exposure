"""Exposure state, event replay, and compatible snapshot and export loading."""
from __future__ import annotations

import bisect
import hashlib
import hmac
import re
from dataclasses import replace
from typing import Any

from app.models import (
    Advisory,
    CallerIdentity,
    ClosedExposure,
    Deployment,
    Exposure,
    ExposureInterval,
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

STAGE3_EXPORT_FORMAT = "exposure-stage-3-export"
STAGE3_EXPORT_CHECKSUM_PREFIX = "exposure-stage-3-export-v3:"

EXPORT_FORMAT = "exposure-stage-4-export"
EXPORT_VERSION = 4
EXPORT_CHECKSUM_PREFIX = "exposure-stage-4-export-v4:"


def _compute_checksum(prefix: str, state_dict: dict[str, Any]) -> str:
    payload = prefix + canonical_json(state_dict)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _compute_export_checksum(state_dict: dict[str, Any]) -> str:
    return _compute_checksum(EXPORT_CHECKSUM_PREFIX, state_dict)


class ServiceState:
    """Authoritative in-memory state for the Stage 4 Exposure service."""

    def __init__(self) -> None:
        self.initialized: bool = False
        self.highest_accepted_day: int = 0
        self.min_as_of: int = 0
        self.min_known = self.min_scan_day = self.base_day = 0
        self.next_seq = 1
        self.day_watermarks: list[tuple[int, int]] = []
        self.event_days: list[int] = []
        self.acceptances: dict[tuple[str, str], list[tuple[int, int, int]]] = {}
        self._bitemp_cache: dict[tuple[str, int], list[ExposureInterval]] = {}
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
                settings_history=[(0, 0, d["criticality"], list(wins))],
                base_scan_history=[(0, None, {})],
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
                if self.advisories[aid].withdrawn_day is None
                and version_in_ranges(v_key, self.advisories[aid].parsed_ranges)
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

    def _advance_clock(self, day: int) -> int:
        self._bitemp_cache.clear()
        seq = self.next_seq
        self.next_seq += 1
        self.event_days.append(day)
        if day > self.highest_accepted_day:
            self.day_watermarks.append((day, seq))
            self.highest_accepted_day = day
        return seq

    def cutoff_seq(self, known: int) -> int:
        index = bisect.bisect_right(self.day_watermarks, known, key=lambda mark: mark[0])
        return self.day_watermarks[index][1] if index < len(self.day_watermarks) else self.next_seq

    def accepted_until(
        self, did: str, aid: str, day: int, cutoff: int | None = None
    ) -> int | None:
        return max(
            (until for start, until, seq in self.acceptances.get((did, aid), ())
             if start <= day <= until and (cutoff is None or seq < cutoff)),
            default=None,
        )

    @staticmethod
    def _transition(
        intervals: list[ExposureInterval], held: dict[str, ExposureInterval],
        aid: str, day: int, covered: bool,
    ) -> None:
        if covered and aid not in held:
            interval = ExposureInterval(aid, day, day)
            held[aid] = interval
            intervals.append(interval)
        elif not covered and aid in held:
            interval = held.pop(aid)
            if interval.active_from == day:
                intervals.remove(interval)
            else:
                interval.closed_day = day

    def _rebuild_deployment(
        self, did: str, cutoff: int | None = None,
    ) -> tuple[list[ExposureInterval], dict[str, ExposureInterval]]:
        dep = self.deployments[did]
        _, _, running = dep.base_scan_history[-1]
        intervals = [replace(interval) for interval in dep.base_closed]
        held = {interval.advisory_id: replace(interval) for interval in dep.base_open}
        intervals.extend(held.values())
        scans = [(day, seq, pkgs) for day, seq, pkgs in dep.scans if cutoff is None or seq < cutoff]
        packages = set(running)
        for _, _, scanned in scans:
            packages.update(scanned)
        moments = [(day, seq, pkgs, None) for day, seq, pkgs in scans]
        for pkey in packages:
            for aid in self.advisories_by_pkg.get(pkey, ()):
                adv = self.advisories[aid]
                for day, seq, _, _ in adv.revisions:
                    if seq and (cutoff is None or seq < cutoff):
                        moments.append((day, seq, None, aid))
                if adv.withdrawn_seq is not None and (cutoff is None or adv.withdrawn_seq < cutoff):
                    moments.append((adv.withdrawn_day, adv.withdrawn_seq, None, aid))
        for day, seq, scanned, aid in sorted(moments, key=lambda event: event[:2]):
            if scanned is None:
                checks = (aid,)
            else:
                changed = {pkey for pkey, version in scanned.items() if running.get(pkey) != version}
                changed.update(running.keys() - scanned.keys())
                checks = {aid for pkey in changed for aid in self.advisories_by_pkg.get(pkey, ())}
                running = scanned
            for aid in checks:
                adv = self.advisories[aid]
                version = running.get((adv.ecosystem, adv.package))
                covered = version is not None and version_in_ranges(
                    parse_version(adv.ecosystem, version), adv.covering_at((day, seq), cutoff)
                )
                self._transition(intervals, held, aid, day, covered)
        return intervals, held

    def _intervals_for(self, did: str, day: int, cutoff: int | None) -> list[ExposureInterval]:
        dep = self.deployments[did]
        if cutoff is None or not any(
            seq >= cutoff and scan_day <= day for scan_day, seq, _ in dep.scans
        ):
            return dep.current_intervals
        key = (did, cutoff)
        if key not in self._bitemp_cache:
            self._bitemp_cache[key], _ = self._rebuild_deployment(did, cutoff)
        return self._bitemp_cache[key]

    def _materialize_exposure(self, dep: Deployment, interval: ExposureInterval) -> Exposure:
        adv = self.advisories[interval.advisory_id]
        return Exposure(
            dep.deployment_id, adv.advisory_id, adv.ecosystem, adv.package,
            dep.packages[(adv.ecosystem, adv.package)], interval.opened_day,
            compute_fix_by(interval.opened_day, adv.severity), interval.active_from,
        )

    def _sync_exposures(self, dep: Deployment) -> None:
        did = dep.deployment_id
        if dep.active_intervals:
            self.open_exposures[did] = {
                aid: self._materialize_exposure(dep, interval)
                for aid, interval in dep.active_intervals.items()
            }
        else:
            self.open_exposures.pop(did, None)

    def _update_advisory_exposures(self, adv: Advisory, day: int) -> None:
        pkey = (adv.ecosystem, adv.package)
        aid = adv.advisory_id
        for did, dep in self.deployments.items():
            version = dep.packages.get(pkey)
            if version is None:
                continue
            covered = adv.withdrawn_day is None and version_in_ranges(
                parse_version(adv.ecosystem, version), adv.parsed_ranges,
            )
            self._transition(dep.current_intervals, dep.active_intervals, aid, day, covered)
            if covered:
                self.open_exposures.setdefault(did, {})[aid] = self._materialize_exposure(dep, dep.active_intervals[aid])
            elif did in self.open_exposures:
                self.open_exposures[did].pop(aid, None)
                if not self.open_exposures[did]:
                    self.open_exposures.pop(did)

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
        was_late = day < self.highest_accepted_day
        seq = self._advance_clock(day)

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
            adv.revisions.append((day, seq, parsed_ranges, adv.severity))
            adv.raw_revisions.append(raw_ranges)
            self._update_advisory_exposures(adv, day)
        elif op in ("amendment", "withdrawal"):
            adv = self.advisories[rec["advisory_id"]]
            if op == "amendment":
                if rec["ranges"] is not None:
                    adv.ranges = rec["ranges"]
                    adv.parsed_ranges = tuple(parse_range_dict(adv.ecosystem, item) for item in adv.ranges)
                if rec["severity"] is not None:
                    adv.severity = rec["severity"]
                adv.amended_day = day
                adv.revisions.append((day, seq, adv.parsed_ranges, adv.severity))
                adv.raw_revisions.append(adv.ranges)
            else:
                adv.withdrawn_day = day
                adv.withdrawn_seq = seq
            self._ver_advs_cache.pop((adv.ecosystem, adv.package), None)
            self._update_advisory_exposures(adv, day)
        elif op == "exploited":
            adv = self.advisories[rec["advisory_id"]]
            adv.exploited_day = rec.get("since", day)
            adv.exploited_known_seq = seq
        elif op == "acceptance":
            pair = (rec["deployment_id"], rec["advisory_id"])
            self.acceptances.setdefault(pair, []).append((day, rec["until"], seq))
        elif op == "scan":
            did = rec["deployment_id"]
            dep = self.deployments[did]
            new_pkgs = {(eco, pkg): version for eco, pkg, version in rec["packages"]}
            dep.scans.append((day, seq, new_pkgs))
            if was_late:
                dep.last_scan_day, dep.packages = dep.scan_at(self.highest_accepted_day)
                dep.current_intervals, dep.active_intervals = self._rebuild_deployment(did)
            else:
                dep.packages = new_pkgs
                dep.last_scan_day = day
                covered = {
                    aid for (eco, pkg), version in new_pkgs.items()
                    for aid in self.advisories_covering(eco, pkg, parse_version(eco, version))
                }
                for aid in dep.active_intervals.keys() - covered:
                    self._transition(dep.current_intervals, dep.active_intervals, aid, day, False)
                for aid in covered - dep.active_intervals.keys():
                    self._transition(dep.current_intervals, dep.active_intervals, aid, day, True)
            self._sync_exposures(dep)
        elif op == "change":
            dep = self.deployments[rec["deployment_id"]]
            if rec.get("criticality") is not None:
                dep.criticality = rec["criticality"]
            if rec.get("windows") is not None:
                dep.windows = list(rec["windows"])
                dep.wmask = windows_bitmask(dep.windows)
            dep.settings_history.append((day, seq, dep.criticality, list(dep.windows)))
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

    def _exposures_at(self, did: str, day: int, cutoff: int | None):
        for iv in self._intervals_for(did, day, cutoff):
            if iv.active_from <= day and (iv.closed_day is None or day < iv.closed_day):
                yield iv.advisory_id, iv.opened_day

    def list_exposures(
        self, caller: CallerIdentity, deployment_id: str | None, ecosystem: str | None,
        limit: int, after: tuple[str, str] | None, as_of: int | None = None,
        known: int | None = None,
    ) -> tuple[list[dict[str, Any]], bool]:
        day = self.highest_accepted_day if as_of is None else as_of
        cutoff = self.cutoff_seq(known) if known is not None else None
        source = self.open_exposures if as_of is None else self.deployments
        dep_ids = [deployment_id] if deployment_id is not None else sorted(source)
        items = []
        for did in dep_ids:
            dep = self.deployments[did]
            if (after is not None and did < after[0]) or (
                caller.role == "team" and dep.team_id != caller.team_id
            ):
                continue
            if as_of is None:
                pairs = ((aid, exp.opened_day) for aid, exp in self.open_exposures.get(did, {}).items())
            else:
                pairs = self._exposures_at(did, day, cutoff)
            via = None
            for aid, opened_day in sorted(pairs):
                if after is not None and (did, aid) <= after:
                    continue
                adv = self.advisories[aid]
                if ecosystem is not None and adv.ecosystem != ecosystem:
                    continue
                if len(items) == limit:
                    return items, True
                if via is None:
                    pkgs = dep.packages if as_of is None else dep.scan_at(day, cutoff)[1]
                    via = self.compute_via(pkgs)
                pkey = (adv.ecosystem, adv.package)
                fix_by = compute_fix_by(opened_day, adv.severity_at(day, cutoff))
                accepted = self.accepted_until(did, aid, day, cutoff)
                items.append({
                    "deployment_id": did, "advisory_id": aid,
                    "ecosystem": adv.ecosystem, "package": adv.package,
                    "version": pkgs[pkey], "via": via[pkey],
                    "opened_day": opened_day, "fix_by": fix_by,
                    "exploited": adv.exploited_at(day, cutoff),
                    "overdue": day > fix_by and accepted is None,
                    "accepted_until": accepted,
                })
        return items, False

    def compute_summary(self, as_of: int | None = None, known: int | None = None) -> dict[str, int]:
        day = self.highest_accepted_day if as_of is None else as_of
        cutoff = self.cutoff_seq(known) if known is not None else None
        result = {"day": day, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
        source = self.open_exposures if as_of is None else self.deployments
        for did in source:
            dep = self.deployments[did]
            if as_of is None:
                crit = dep.criticality
                pairs = ((aid, exp.opened_day) for aid, exp in self.open_exposures[did].items())
            else:
                crit, _ = dep.settings_at(day, cutoff)
                pairs = self._exposures_at(did, day, cutoff)
            for aid, opened_day in pairs:
                adv = self.advisories[aid]
                exploited = adv.exploited_at(day, cutoff)
                result["open_exposures"] += 1
                result["exploited_open"] += exploited
                if self.accepted_until(did, aid, day, cutoff) is None:
                    severity = adv.severity_at(day, cutoff)
                    fix_by = compute_fix_by(opened_day, severity)
                    result["overdue"] += day > fix_by
                    result["risk"] += compute_weight(
                        crit, severity, adv.exploited_day if exploited else None, fix_by, day,
                    )
        return result

    # ---- Serialization, Snapshot & Export / Import ------------------------------------

    def _clock_state(self) -> dict[str, Any]:
        return {
            "min_known": self.min_known,
            "min_scan_day": self.min_scan_day,
            "base_day": self.base_day,
            "next_seq": self.next_seq,
            "day_watermarks": [{"day": day, "seq": seq} for day, seq in self.day_watermarks],
            "event_days": list(self.event_days),
        }

    @staticmethod
    def _packages_list(packages: dict[tuple[str, str], str]) -> list[dict[str, str]]:
        return [
            {"ecosystem": eco, "package": pkg, "version": packages[(eco, pkg)]}
            for eco, pkg in sorted(packages)
        ]

    @staticmethod
    def _interval_dict(interval: ExposureInterval) -> dict[str, Any]:
        return {
            "advisory_id": interval.advisory_id,
            "opened_day": interval.opened_day,
            "active_from": interval.active_from,
        }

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
                "acceptances": [],
                **self._clock_state(),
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
                {"day": day, "seq": seq, "criticality": crit, "windows": list(wins)}
                for day, seq, crit, wins in dep.settings_history
            ]
            d_obj["base_scan_history"] = [
                {"day": day, "last_scan_day": lsd, "packages": self._packages_list(pkgs)}
                for day, lsd, pkgs in dep.base_scan_history
            ]
            d_obj["scans"] = [
                {"day": day, "seq": seq, "packages": self._packages_list(pkgs)}
                for day, seq, pkgs in dep.scans
            ]
            d_obj["base_open"] = [self._interval_dict(iv) for iv in dep.base_open]
            d_obj["base_closed"] = [
                {**self._interval_dict(iv), "closed_day": iv.closed_day} for iv in dep.base_closed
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

        advisories_list = []
        for aid in sorted(self.advisories):
            adv = self.advisories[aid]
            advisories_list.append({
                **adv.to_api_dict(),
                "exploited_known_seq": adv.exploited_known_seq,
                "withdrawn_seq": adv.withdrawn_seq,
                "revisions": [
                    {"day": day, "seq": seq, "ranges": raw, "severity": severity}
                    for (day, seq, _, severity), raw in zip(adv.revisions, adv.raw_revisions, strict=True)
                ],
            })

        acceptances_list = [
            {"deployment_id": did, "advisory_id": aid, "from": start, "until": until, "seq": seq}
            for (did, aid), items in sorted(self.acceptances.items())
            for start, until, seq in items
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
            "acceptances": acceptances_list,
            **self._clock_state(),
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
        sh = dep.base_scan_history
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
    def from_stage3_state_dict(cls, data: Any) -> ServiceState:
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
                settings_history=[(day, 0, crit, wins) for day, crit, wins in settings_hist],
                base_scan_history=scan_hist,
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
                settings_history=[(highest_day, 0, crit, list(wins))],
                base_scan_history=[(highest_day, lsd, dict(pkgs))],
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
                settings_history=[(highest_day, 0, crit, list(wins))],
                base_scan_history=[(highest_day, lsd, dict(pkgs))],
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

    def _anchor_legacy_state(self) -> ServiceState:
        self.base_day = self.min_known = self.min_scan_day = self.highest_accepted_day
        for adv in self.advisories.values():
            adv.revisions = [(adv.published_day, 0, adv.parsed_ranges, adv.severity)]
            adv.raw_revisions = [adv.ranges]
            if adv.exploited_day is not None:
                adv.exploited_known_seq = 0
        for did, dep in self.deployments.items():
            dep.base_open = [
                ExposureInterval(aid, exp.opened_day, exp.active_from)
                for aid, exp in sorted(self.open_exposures.get(did, {}).items())
            ]
            dep.base_closed = [
                ExposureInterval(iv.advisory_id, iv.opened_day, iv.active_from, iv.closed_day)
                for iv in sorted(
                    self.closed_exposures.get(did, ()),
                    key=lambda iv: (iv.advisory_id, iv.active_from, iv.closed_day),
                )
            ]
            dep.current_intervals, dep.active_intervals = self._rebuild_deployment(did)
        self._verify_baseline_history()
        self.closed_exposures.clear()
        return self

    def _verify_baseline_history(self) -> None:
        """Require complete end-of-day coverage after the legacy interval checks."""
        end = self.base_day + 1
        for did, dep in self.deployments.items():
            expected: dict[str, int] = {}
            history = dep.base_scan_history
            for index, (start, _, packages) in enumerate(history):
                stop = history[index + 1][0] if index + 1 < len(history) else end
                for (eco, pkg), version in packages.items():
                    for aid in self.advisories_covering(eco, pkg, parse_version(eco, version)):
                        covered_from = max(start, self.advisories[aid].published_day)
                        if covered_from < stop:
                            expected[aid] = expected.get(aid, 0) + stop - covered_from

            # The legacy validator already proves that the recorded intervals
            # are disjoint and covered, so equal day counts prove completeness.
            # Adjacent intervals can retain a distinct same-day reopening.
            recorded: dict[str, int] = {}
            for interval in (*dep.base_closed, *dep.base_open):
                stop = end if interval.closed_day is None else interval.closed_day
                aid = interval.advisory_id
                recorded[aid] = recorded.get(aid, 0) + stop - interval.active_from
            if recorded != expected:
                raise ValidationError(f"incomplete baseline exposure history for deployment {did}")

    @classmethod
    def from_state_dict(cls, data: Any) -> ServiceState:
        # Load the immutable anchor through the same validator as genuine v3 exports.
        # Only the original sequence-zero publication ranges belong in that projection.
        empty = cls().to_state_dict()
        if not isinstance(data, dict):
            raise ValidationError("state must be an object")
        require_exact_keys(data, frozenset(empty), "state")
        if type(data["initialized"]) is not bool:
            raise ValidationError("state.initialized must be a boolean")
        highest = require_strict_int(data["highest_accepted_day"], "highest_accepted_day", 0)
        base = require_strict_int(data["base_day"], "base_day", 0, highest)
        min_as_of = require_strict_int(data["min_as_of"], "min_as_of", 0, base)
        require_strict_int(data["min_known"], "min_known", base, base)
        require_strict_int(data["min_scan_day"], "min_scan_day", base, base)
        next_seq = require_strict_int(data["next_seq"], "next_seq", 1)
        if not data["initialized"]:
            if data != empty or next_seq != 1:
                raise ValidationError("uninitialized state must be empty")
            return cls()

        def objects(items: Any, fields: str, label: str, *, nonempty: bool = False):
            if not isinstance(items, list) or (nonempty and not items):
                raise ValidationError(f"{label} must be a {'nonempty ' if nonempty else ''}list")
            for item in items:
                if not isinstance(item, dict):
                    raise ValidationError(f"{label} entries must be objects")
                require_exact_keys(item, frozenset(fields.split()), label)
                yield item

        event_days = data["event_days"]
        if not isinstance(event_days, list) or len(event_days) != next_seq - 1:
            raise ValidationError("event_days must contain one entry per accepted request")
        marks = []
        late_seqs = set()
        running_max = base
        for seq, value in enumerate(event_days, 1):
            day = require_strict_int(value, "event day", base, highest)
            if day < running_max - 14:
                raise ValidationError("event outside late scan window")
            if day < running_max:
                late_seqs.add(seq)
            elif day > running_max:
                marks.append((day, seq))
                running_max = day
        supplied_marks = [
            (require_strict_int(item["day"], "watermark day", base, highest),
             require_strict_int(item["seq"], "watermark seq", 1, next_seq - 1))
            for item in objects(data["day_watermarks"], "day seq", "day_watermarks")
        ]
        if supplied_marks != marks or running_max != highest:
            raise ValidationError("watermarks do not match first crossings in event_days")

        seen_seqs = set()

        def validate_event(seq: int, day: int, *, scan: bool = False) -> None:
            if not scan and seq in late_seqs:
                raise ValidationError("only scans can precede the highest accepted day")
            if seq in seen_seqs or event_days[seq - 1] != day:
                raise ValidationError("event sequence is duplicated or does not match its request day")
            seen_seqs.add(seq)

        advisory_fields = (
            "advisory_id ecosystem package ranges severity likelihood published_day exploited_day "
            "amended_day withdrawn_day exploited_known_seq withdrawn_seq revisions"
        )
        advisories: dict[str, Advisory] = {}
        base_advisories = {}
        for obj in objects(data["advisories"], advisory_fields, "advisories"):
            aid = require_valid_id(obj["advisory_id"], "advisory_id")
            if aid in advisories:
                raise ValidationError("duplicate advisory")
            eco = require_valid_ecosystem(obj["ecosystem"], "ecosystem")
            pkg = require_valid_package(obj["package"], "package")
            published = require_strict_int(obj["published_day"], "published_day", 0, highest)
            likelihood = require_strict_int(obj["likelihood"], "likelihood", 0, 1000)
            ranges, parsed = validate_ranges(eco, obj["ranges"], "ranges")
            severity = require_strict_int(obj["severity"], "severity", 0, 100)
            adv = Advisory(aid, eco, pkg, ranges, parsed, severity, likelihood, published)
            advisories[aid] = adv

            prev_day, prev_seq = published, -1
            for ix, item in enumerate(objects(
                obj["revisions"], "day seq ranges severity", "revisions", nonempty=True,
            )):
                day = require_strict_int(item["day"], "revision day", prev_day if ix else published, highest if ix else published)
                seq = require_strict_int(item["seq"], "revision seq", prev_seq + 1, next_seq - 1)
                if (seq == 0 and day > base) or (seq != 0 and day < base):
                    raise ValidationError("revision conflicts with baseline")
                raw, parsed_revision = validate_ranges(eco, item["ranges"], "revision ranges")
                sev = require_strict_int(item["severity"], "revision severity", 0, 100)
                if seq:
                    validate_event(seq, day)
                adv.revisions.append((day, seq, parsed_revision, sev))
                adv.raw_revisions.append(raw)
                prev_day, prev_seq = day, seq
            if adv.raw_revisions[-1] != ranges or adv.revisions[-1][3] != severity:
                raise ValidationError("last revision does not match current advisory")
            if len(adv.revisions) > 1:
                adv.amended_day = require_strict_int(obj["amended_day"], "amended_day", prev_day, prev_day)
            elif obj["amended_day"] is not None:
                raise ValidationError("amended_day requires a revision")
            if obj["withdrawn_day"] is not None:
                adv.withdrawn_day = require_strict_int(obj["withdrawn_day"], "withdrawn_day", max(base, prev_day), highest)
                adv.withdrawn_seq = require_strict_int(obj["withdrawn_seq"], "withdrawn_seq", prev_seq + 1, next_seq - 1)
                validate_event(adv.withdrawn_seq, adv.withdrawn_day)
            elif obj["withdrawn_seq"] is not None:
                raise ValidationError("withdrawn_seq requires withdrawn_day")
            pub_seq = adv.revisions[0][1]
            if obj["exploited_day"] is not None:
                adv.exploited_day = require_strict_int(obj["exploited_day"], "exploited_day", published, highest)
                adv.exploited_known_seq = require_strict_int(
                    obj["exploited_known_seq"], "exploited_known_seq", pub_seq + 1 if pub_seq else 0,
                    (adv.withdrawn_seq or next_seq) - 1,
                )
                seq = adv.exploited_known_seq
                if seq:
                    recorded = event_days[seq - 1]
                    if recorded < adv.exploited_day:
                        raise ValidationError("exploit flag predates exploited day")
                    validate_event(seq, recorded)
                elif adv.exploited_day > base:
                    raise ValidationError("baseline exploit flag is later than baseline")
            elif obj["exploited_known_seq"] is not None:
                raise ValidationError("exploited_known_seq requires exploited_day")
            if not pub_seq:
                legacy = {
                    "advisory_id": aid, "ecosystem": eco, "package": pkg, "likelihood": likelihood,
                    "published_day": published, "ranges": adv.raw_revisions[0], "severity": adv.revisions[0][3],
                    "exploited_day": adv.exploited_day if adv.exploited_known_seq == 0 else None,
                }
                base_advisories[aid] = legacy

        deployment_fields = (
            "deployment_id team_id criticality windows packages last_scan_day settings_history "
            "base_scan_history scans base_open base_closed"
        )
        legacy_deps, legacy_open, legacy_closed = [], [], []
        deployments = {}
        for obj in objects(data["deployments"], deployment_fields, "deployments"):
            did = require_valid_id(obj["deployment_id"], "deployment_id")
            deployments[did] = obj
            history = list(objects(obj["base_scan_history"], "day last_scan_day packages", "base_scan_history", nonempty=True))
            scan = history[-1]
            packages = {
                (require_valid_ecosystem(item["ecosystem"], "ecosystem"),
                 require_valid_package(item["package"], "package")): item["version"]
                for item in objects(scan["packages"], "ecosystem package version", "baseline packages")
            }
            settings = list(objects(obj["settings_history"], "day seq criticality windows", "settings_history", nonempty=True))
            base_settings = []
            for item in settings:
                seq = require_strict_int(item["seq"], "settings seq", 0, next_seq - 1)
                if seq == 0:
                    base_settings.append({field: value for field, value in item.items() if field != "seq"})
            if not base_settings:
                raise ValidationError("missing baseline deployment settings")
            legacy_deps.append({
                "deployment_id": did, "team_id": obj["team_id"], "packages": scan["packages"],
                "last_scan_day": scan["last_scan_day"], "scan_history": history,
                "settings_history": base_settings, "windows": base_settings[-1]["windows"],
                "criticality": base_settings[-1]["criticality"],
            })
            for group, closed in (("base_open", False), ("base_closed", True)):
                fields = "advisory_id opened_day active_from" + (" closed_day" if closed else "")
                for interval in objects(obj[group], fields, group):
                    aid = require_valid_id(interval["advisory_id"], "interval advisory_id")
                    if aid not in base_advisories:
                        raise ValidationError("baseline interval requires sequence-zero publication")
                    adv = base_advisories[aid]
                    opened = require_strict_int(interval["opened_day"], "opened_day", 0, base)
                    legacy_iv = {**interval, "deployment_id": did, "fix_by": compute_fix_by(opened, adv["severity"])}
                    if closed:
                        legacy_closed.append(legacy_iv)
                    else:
                        pkey = (adv["ecosystem"], adv["package"])
                        legacy_open.append({
                            **legacy_iv, "ecosystem": pkey[0], "package": pkey[1],
                            "version": packages.get(pkey),
                        })

        baseline = {
            field: data[field] for field in (
                "initialized", "min_as_of", "teams", "tokens", "ever_used_tokens",
                "releases", "yanks", "freezes", "idempotency",
            )
        }
        baseline.update({
            "highest_accepted_day": base, "deployments": legacy_deps, "advisories": list(base_advisories.values()),
            "exposures": legacy_open, "closed_exposures": legacy_closed, "plans": {},
        })
        st = cls.from_stage3_state_dict(baseline)._anchor_legacy_state()
        st.highest_accepted_day = highest
        st.next_seq, st.day_watermarks, st.event_days = next_seq, marks, list(event_days)
        st.advisories = advisories
        st._ver_advs_cache.clear()
        st.advisories_by_pkg.clear()
        for aid, adv in advisories.items():
            st.advisories_by_pkg.setdefault((adv.ecosystem, adv.package), []).append(aid)
        cls._load_plans_v2_v3(st, data["plans"], highest)

        for did, dep in st.deployments.items():
            obj = deployments[did]
            settings = []
            prev_moment = (-1, -1)
            for item in obj["settings_history"]:
                seq = item["seq"]
                day = require_strict_int(item["day"], "settings day", base if seq else min_as_of, highest if seq else base)
                if (day, seq) <= prev_moment:
                    raise ValidationError("settings history is out of order")
                if seq:
                    validate_event(seq, day)
                crit = require_strict_int(item["criticality"], "criticality", 1, 5)
                wins = validate_windows(item["windows"], "windows")
                settings.append((day, seq, crit, wins))
                prev_moment = (day, seq)
            crit = require_strict_int(obj["criticality"], "criticality", 1, 5)
            wins = validate_windows(obj["windows"], "windows")
            if settings[-1][2:] != (crit, wins):
                raise ValidationError("settings history does not match deployment")
            dep.settings_history = settings
            dep.criticality, dep.windows, dep.wmask = crit, wins, windows_bitmask(wins)

            prev_seq = 0
            for item in objects(obj["scans"], "day seq packages", "scans"):
                day = require_strict_int(item["day"], "scan day", base, highest)
                seq = require_strict_int(item["seq"], "scan seq", prev_seq + 1, next_seq - 1)
                validate_event(seq, day, scan=True)
                dep.scans.append((day, seq, cls._load_packages_list(st, item["packages"], "scan packages")))
                prev_seq = seq
            dep.last_scan_day, dep.packages = dep.scan_at(highest)
            current_day = obj["last_scan_day"]
            if current_day is not None:
                current_day = require_strict_int(current_day, "last_scan_day", 0, highest)
            if dep.last_scan_day != current_day or dep.packages != cls._load_packages_list(st, obj["packages"], "current packages"):
                raise ValidationError("scan history does not match deployment")
            dep.current_intervals, dep.active_intervals = st._rebuild_deployment(did)
            st._sync_exposures(dep)

        for item in objects(data["acceptances"], "deployment_id advisory_id from until seq", "acceptances"):
            did = require_valid_id(item["deployment_id"], "deployment_id")
            aid = require_valid_id(item["advisory_id"], "advisory_id")
            if did not in st.deployments or aid not in st.advisories:
                raise ValidationError("acceptance references unknown deployment or advisory")
            day = require_strict_int(item["from"], "acceptance from", base, highest)
            until = require_strict_int(item["until"], "acceptance until", day)
            seq = require_strict_int(item["seq"], "acceptance seq", 1, next_seq - 1)
            validate_event(seq, day)
            st.acceptances.setdefault((did, aid), []).append((day, until, seq))
        return st

    @classmethod
    def from_export_envelope(cls, envelope: dict[str, Any]) -> ServiceState:
        require_exact_keys(envelope, frozenset({"format", "version", "checksum", "state"}), "export envelope")
        fmt, ver, checksum = envelope["format"], envelope["version"], envelope["checksum"]
        if not isinstance(checksum, str) or re.fullmatch(r"[0-9a-f]{64}", checksum) is None:
            raise ValidationError("invalid export checksum")
        state_obj = envelope["state"]
        if not isinstance(state_obj, dict):
            raise ValidationError("export state must be an object")

        formats = (
            (EXPORT_FORMAT, EXPORT_VERSION, EXPORT_CHECKSUM_PREFIX, cls.from_state_dict),
            (STAGE3_EXPORT_FORMAT, 3, STAGE3_EXPORT_CHECKSUM_PREFIX, cls.from_stage3_state_dict),
            (STAGE2_EXPORT_FORMAT, STAGE2_EXPORT_VERSION, STAGE2_EXPORT_CHECKSUM_PREFIX, cls.from_stage2_state_dict),
            (STAGE1_EXPORT_FORMAT, STAGE1_EXPORT_VERSION, STAGE1_EXPORT_CHECKSUM_PREFIX, cls.from_stage1_state_dict),
        )
        for name, version, prefix, load in formats:
            if fmt == name and is_strict_int(ver) and ver == version:
                if not hmac.compare_digest(checksum, _compute_checksum(prefix, state_obj)):
                    raise ValidationError("export checksum mismatch")
                state = load(state_obj)
                return state if ver == EXPORT_VERSION else state._anchor_legacy_state()
        raise ValidationError("unrecognized export format or version")
