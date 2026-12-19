"""Stage 3 dependency-aware slot-sharing patch planner (Rules 3 & 4)."""
from __future__ import annotations

import bisect
import itertools
import math
from dataclasses import dataclass
from typing import Any

from app.models import (
    Advisory,
    Deployment,
    ParsedRange,
    compute_fix_by,
    parse_version,
    version_in_range,
)
from app.state import ServiceState

_SMITH_DISCOUNTS = (1.0, 0.80, 0.64, 0.512, 0.4096, 0.32768, 0.262144)

# Type aliases for clarity
VKey = tuple[Any, ...]
PKey = tuple[str, str]
SKey = tuple[str, str, VKey]
RelItem = tuple[VKey, str, int, frozenset[str], tuple[tuple[PKey, ParsedRange], ...]]


def _range_sort_key(pr: ParsedRange) -> tuple[bool, Any, bool, Any]:
    return (
        pr.introduced is not None,
        pr.introduced if pr.introduced is not None else (),
        pr.fixed is not None,
        pr.fixed if pr.fixed is not None else (),
    )


def _msig_sort_key(msig: frozenset[SKey]) -> tuple[SKey, ...]:
    return tuple(sorted(msig))


@dataclass(slots=True)
class _BundleCand:
    moves: dict[PKey, tuple[VKey, str]]
    sig: frozenset[SKey]
    plain_cost: int
    net: float
    moves_key: tuple[tuple[PKey, VKey], ...]


def compute_plan(state: ServiceState, day: int, slots: int) -> list[dict[str, str]]:
    """Compute a deterministic, Rule 3 & Rule 4 legal Stage 3 patch plan for `day`."""
    if slots <= 0:
        return []

    dow_bit = 1 << (day % 7)
    is_frozen = state.is_frozen
    eligible: list[tuple[Deployment, int]] = []
    for did in sorted(state.deployments):
        dep = state.deployments[did]
        if (dep.wmask & dow_bit) and not is_frozen(did, day):
            gap = 180
            for g in range(1, 181):
                t = day + g
                if (dep.wmask & (1 << (t % 7))) and not is_frozen(did, t):
                    gap = g
                    break
            eligible.append((dep, gap))

    if not eligible:
        return []

    # Per-call memoization of expected exploitation multiplier E_exp(advisory_id, t)
    e_exp_cache: dict[tuple[str, int], float] = {}

    def e_exp(adv: Advisory, t: int) -> float:
        if adv.exploited_day is not None and adv.exploited_day <= day:
            return 10.0
        lik = adv.likelihood
        if lik == 0:
            return 1.0
        key = (adv.advisory_id, t)
        cached = e_exp_cache.get(key)
        if cached is not None:
            return cached
        q = lik / 1000.0
        s_d = math.exp(-max(0, day - adv.published_day) / 10.0)
        s_t = math.exp(-max(0, t - adv.published_day) / 10.0)
        denom = (1.0 - q) + q * s_d
        if denom > 0.0:
            p = q * (s_d - s_t) / denom
            if p < 0.0:
                p = 0.0
            elif p > 1.0:
                p = 1.0
        else:
            p = 0.0
        val = 1.0 + 9.0 * p
        e_exp_cache[key] = val
        return val

    def expected_cost(
        crit: int,
        adv: Advisory,
        fb: int,
        start_day: int,
        horizon: int,
    ) -> float:
        base_cs = crit * adv.severity
        if base_cs == 0:
            return 0.0
        total = 0.0
        for t in range(start_day, start_day + horizon):
            mult = 5.0 if t > fb else 1.0
            total += base_cs * e_exp(adv, t) * mult
        return total

    def exposure_score(crit: int, adv: Advisory, fb: int, gap: int) -> float:
        base_cs = crit * adv.severity
        if base_cs == 0:
            return 0.0
        gap_sum = 0.0
        smith_sum = 0.0
        limit_k = gap if gap > 7 else 7
        for k in range(limit_k):
            t = day + k
            c_k = base_cs * e_exp(adv, t) * (5.0 if t > fb else 1.0)
            if k < gap:
                gap_sum += c_k
            if k < 7:
                smith_sum += _SMITH_DISCOUNTS[k] * c_k
        return gap_sum + 5.0 * smith_sum

    # Recent plan outcomes are inferred only from scans already accepted.
    outcomes: dict[tuple[str, int], dict[str, bool]] = {}
    pending: dict[tuple[str, PKey], list[int]] = {}
    running_versions: dict[tuple[str, PKey], VKey | None] = {}
    for pday in range(max(0, day - 14), day):
        for upgrade in state.plans.get(pday, {}).get("upgrades", ()):
            did = upgrade["deployment_id"]
            dep = state.deployments.get(did)
            if dep is None:
                continue
            eco, pkg = upgrade["ecosystem"], upgrade["package"]
            pkey = (eco, pkg)
            pair = (did, pkey)
            if pair not in running_versions:
                running = dep.packages.get(pkey)
                running_versions[pair] = parse_version(eco, running) if running is not None else None
            current = running_versions[pair]
            confirmed = current is None or current >= parse_version(eco, upgrade["version"])
            if pday >= day - 4:
                team_day = outcomes.setdefault((dep.team_id, pday), {})
                team_day[did] = team_day.get(did, False) or confirmed
            if not confirmed and (dep.last_scan_day is None or dep.last_scan_day < pday):
                pending.setdefault(pair, []).append(pday)

    team_rel: dict[str, float] = {}
    for tid in sorted({dep.team_id for dep, _ in eligible}):
        count, span = 0, 0
        for pday in range(day - 1, max(0, day - 4) - 1, -1):
            team_day = outcomes.get((tid, pday), {})
            if any(team_day.values()):
                break
            if team_day:
                count += len(team_day)
                span = day - pday
        if count:
            prior_down = 0.25 if span <= 3 else 0.05
            lik_healthy = 0.18 ** min(count, 8)
            post_down = prior_down / (prior_down + (1.0 - prior_down) * lik_healthy)
            team_rel[tid] = (1.0 - post_down) * 0.90 + post_down * 0.08
        else:
            team_rel[tid] = 0.90

    dep_pkg_mult: dict[tuple[str, PKey], float] = {}
    for did, pkey in sorted(pending):
        rel = team_rel.get(state.deployments[did].team_id)
        if rel is None or rel < 0.50:
            continue
        attempts = pending[(did, pkey)]
        delta = day - attempts[0]
        still_pending = 0.90 * 0.08 * ((14.0 - delta) / 14.0)
        all_failed = 0.10 ** len(attempts)
        dep_pkg_mult[(did, pkey)] = max(0.05, all_failed / (all_failed + still_pending))

    def score_multiplier(dep: Deployment, pkey: PKey) -> float:
        return team_rel[dep.team_id] * dep_pkg_mult.get((dep.deployment_id, pkey), 1.0)

    # Fleet counts for proactive scoring
    fleet_count: dict[PKey, int] = {}
    for dep in state.deployments.values():
        for pkey in dep.packages:
            fleet_count[pkey] = fleet_count.get(pkey, 0) + 1

    advisories = state.advisories
    advisories_by_pkg = state.advisories_by_pkg
    sorted_releases = state.sorted_releases
    yanked_map = state.yanked
    open_exposures = state.open_exposures
    rel_requires_map = state.release_requires

    # Collect active packages installed on eligible deployments
    active_pkeys: set[PKey] = set()
    for dep, _ in eligible:
        active_pkeys.update(dep.packages.keys())

    # Precompute non-yanked releases & lookup tables for active packages
    non_yanked_rels: dict[PKey, list[RelItem]] = {}
    rel_info_by_vk: dict[PKey, dict[VKey, RelItem]] = {}
    rel_keys_by_pkg: dict[PKey, list[VKey]] = {}
    newest_clean_by_pkg: dict[PKey, RelItem | None] = {}

    for pkey in sorted(active_pkeys):
        rel_list = sorted_releases.get(pkey)
        if not rel_list:
            continue
        eco, pkg = pkey
        y_set = yanked_map.get(pkey, ())
        pkg_req_map = rel_requires_map.get(pkey, {})
        rel_keys_by_pkg[pkey] = [vk for vk, _ in rel_list]
        items: list[RelItem] = []
        by_vk: dict[VKey, RelItem] = {}
        newest_clean: RelItem | None = None
        for orig_idx, (vk, vstr) in enumerate(rel_list):
            if vk in y_set:
                continue
            v_advs = state.advisories_covering(eco, pkg, vk)
            reqs = pkg_req_map.get(vk, ())
            item: RelItem = (vk, vstr, orig_idx, v_advs, reqs)
            items.append(item)
            by_vk[vk] = item
            if not v_advs:
                newest_clean = item
        non_yanked_rels[pkey] = items
        rel_info_by_vk[pkey] = by_vk
        newest_clean_by_pkg[pkey] = newest_clean

    def pro_score(
        dep: Deployment,
        gap: int,
        pkey: PKey,
        cur_idx: int,
        target_idx: int,
    ) -> float:
        rel_keys = rel_keys_by_pkg[pkey]
        n = len(rel_keys)
        eff_gap = gap if gap < 14 else 14
        win_factor = 0.5 * (7.0 / len(dep.windows)) + 0.5 * eff_gap
        p_save = ((cur_idx + 1) * (target_idx - cur_idx)) / (n * (n + 1) / 2.0)
        adv_cnt = len(advisories_by_pkg.get(pkey, ()))
        return (
            dep.criticality
            * win_factor
            * (fleet_count.get(pkey, 0) + 1.5 * adv_cnt)
            * p_save
            * score_multiplier(dep, pkey)
        )

    # Step 1b: Per-deployment running maps, incoming requirements, and open exposure scores
    dep_by_id: dict[str, Deployment] = {}
    gap_by_id: dict[str, int] = {}
    rvks: dict[str, dict[PKey, VKey]] = {}
    r_orig_idx: dict[str, dict[PKey, int]] = {}
    running_reqs: dict[str, dict[PKey, tuple[tuple[PKey, ParsedRange], ...]]] = {}
    running_inc: dict[str, dict[PKey, list[tuple[PKey, ParsedRange]]]] = {}
    open_by_dep_pkg: dict[str, dict[PKey, dict[str, float]]] = {}
    open_aids_by_dep_pkg: dict[str, dict[PKey, frozenset[str]]] = {}
    open_ecos_by_dep: dict[str, list[str]] = {}

    fleet_cur_ranges_sets: dict[PKey, set[ParsedRange]] = {}

    for dep, gap in eligible:
        did = dep.deployment_id
        dep_by_id[did] = dep
        gap_by_id[did] = gap
        dep_rvks: dict[PKey, VKey] = {}
        dep_ridx: dict[PKey, int] = {}
        dep_rreqs: dict[PKey, tuple[tuple[PKey, ParsedRange], ...]] = {}
        dep_rinc: dict[PKey, list[tuple[PKey, ParsedRange]]] = {}

        for pkey in sorted(dep.packages):
            eco, _pkg = pkey
            vk = parse_version(eco, dep.packages[pkey])
            dep_rvks[pkey] = vk
            rkeys = rel_keys_by_pkg.get(pkey)
            if rkeys is not None:
                dep_ridx[pkey] = bisect.bisect_left(rkeys, vk)
            reqs = rel_requires_map.get(pkey, {}).get(vk, ())
            dep_rreqs[pkey] = reqs
            for rpk, pr in reqs:
                dep_rinc.setdefault(rpk, []).append((pkey, pr))
                fleet_cur_ranges_sets.setdefault(rpk, set()).add(pr)

        rvks[did] = dep_rvks
        r_orig_idx[did] = dep_ridx
        running_reqs[did] = dep_rreqs
        running_inc[did] = dep_rinc

        dep_exps = open_exposures.get(did)
        if dep_exps:
            crit = dep.criticality
            pkg_scores: dict[PKey, dict[str, float]] = {}
            ecos_set: set[str] = set()
            for aid in sorted(dep_exps):
                if state.accepted_until(did, aid, day) is not None:
                    continue
                exp = dep_exps[aid]
                pkey = (exp.ecosystem, exp.package)
                ecos_set.add(exp.ecosystem)
                pkg_scores.setdefault(pkey, {})[aid] = exposure_score(
                    crit, advisories[aid], compute_fix_by(exp.opened_day, advisories[aid].severity), gap
                ) * score_multiplier(dep, pkey)
            open_by_dep_pkg[did] = pkg_scores
            open_aids_by_dep_pkg[did] = {
                pk: frozenset(sc.keys()) for pk, sc in pkg_scores.items()
            }
            open_ecos_by_dep[did] = sorted(ecos_set)
        else:
            open_by_dep_pkg[did] = {}
            open_aids_by_dep_pkg[did] = {}
            open_ecos_by_dep[did] = []

    # Add newest 3 non-yanked releases per active package to fleet_cur_ranges
    for pkey in sorted(non_yanked_rels):
        for item in non_yanked_rels[pkey][-3:]:
            for rpk, pr in item[4]:
                fleet_cur_ranges_sets.setdefault(rpk, set()).add(pr)

    fleet_cur_ranges: dict[PKey, tuple[ParsedRange, ...]] = {
        pk: tuple(sorted(prs, key=_range_sort_key))
        for pk, prs in fleet_cur_ranges_sets.items()
    }

    # Precompute sharp fleet-wide pkg_ver_profile[pkey][vk] = (v_advs, reqs, inc_mask)
    pkg_ver_profile: dict[
        PKey,
        dict[
            VKey,
            tuple[frozenset[str], tuple[tuple[PKey, ParsedRange], ...], int],
        ],
    ] = {}
    for pkey, items in non_yanked_rels.items():
        inc_list = fleet_cur_ranges.get(pkey, ())
        prof_map: dict[
            VKey, tuple[frozenset[str], tuple[tuple[PKey, ParsedRange], ...], int]
        ] = {}
        for vk, _vstr, _orig_idx, v_advs, reqs in items:
            mask = 0
            for bit_i, pr in enumerate(inc_list):
                if version_in_range(vk, pr):
                    mask |= 1 << bit_i
            prof_map[vk] = (v_advs, reqs, mask)
        pkg_ver_profile[pkey] = prof_map

    # Step 2: 2-pass exact static feasibility filter & per-deployment Rule-3 equivalence classes
    dep_feasible: dict[str, dict[PKey, list[RelItem]]] = {}
    eq_classes: dict[str, dict[PKey, list[list[RelItem]]]] = {}
    eq_class_idx: dict[str, dict[PKey, dict[VKey, int]]] = {}

    for dep, _ in eligible:
        did = dep.deployment_id
        dep_rvks = rvks[did]
        feas: dict[PKey, list[RelItem]] = {}

        # Pass 0: newer non-yanked releases whose required packages are all installed on `did`
        for pkey in sorted(dep_rvks):
            cur_vk = dep_rvks[pkey]
            rels = non_yanked_rels.get(pkey)
            if not rels:
                feas[pkey] = []
                continue
            cand: list[RelItem] = []
            for item in rels:
                if item[0] <= cur_vk:
                    continue
                if all(rpk in dep_rvks for rpk, _ in item[4]):
                    cand.append(item)
            feas[pkey] = cand

        # 2-pass exact fixed-point filter (provably lossless for Rule 3)
        for _ in range(2):
            changed = False
            for pkey in sorted(dep_rvks):
                cur_list = feas[pkey]
                if not cur_list:
                    continue
                kept: list[RelItem] = []
                for item in cur_list:
                    ok = True
                    for rpk, pr in item[4]:
                        if version_in_range(dep_rvks[rpk], pr):
                            continue
                        if not any(version_in_range(ri[0], pr) for ri in feas[rpk]):
                            ok = False
                            break
                    if ok:
                        kept.append(item)
                if len(kept) != len(cur_list):
                    feas[pkey] = kept
                    changed = True
            if not changed:
                break

        dep_feasible[did] = feas

        # Collect distinct incoming ranges targeting each running pk on `did`
        inc_sets: dict[PKey, set[ParsedRange]] = {}
        dep_rreqs = running_reqs[did]
        for holder in sorted(dep_rvks):
            for rpk, pr in dep_rreqs[holder]:
                if rpk in dep_rvks:
                    inc_sets.setdefault(rpk, set()).add(pr)
            for item in feas[holder]:
                for rpk, pr in item[4]:
                    inc_sets.setdefault(rpk, set()).add(pr)

        dep_eq: dict[PKey, list[list[RelItem]]] = {}
        dep_eq_idx: dict[PKey, dict[VKey, int]] = {}
        for pkey in sorted(dep_rvks):
            f_items = feas[pkey]
            if not f_items:
                dep_eq[pkey] = []
                dep_eq_idx[pkey] = {}
                continue
            inc_prs = tuple(sorted(inc_sets.get(pkey, ()), key=_range_sort_key))
            groups: dict[
                tuple[tuple[tuple[PKey, ParsedRange], ...], int], list[RelItem]
            ] = {}
            for item in f_items:
                vk = item[0]
                mask = 0
                for bit_i, pr in enumerate(inc_prs):
                    if version_in_range(vk, pr):
                        mask |= 1 << bit_i
                gkey = (item[4], mask)
                groups.setdefault(gkey, []).append(item)
            classes_list = list(groups.values())
            dep_eq[pkey] = classes_list
            idx_map: dict[VKey, int] = {}
            for cidx, clist in enumerate(classes_list):
                for item in clist:
                    idx_map[item[0]] = cidx
            dep_eq_idx[pkey] = idx_map

        eq_classes[did] = dep_eq
        eq_class_idx[did] = dep_eq_idx

    # Exact Rule-3 checks on `did`
    def first_broken(
        did: str, combined: dict[PKey, tuple[VKey, str]]
    ) -> tuple[PKey, PKey, ParsedRange] | None:
        dep_rvks = rvks[did]
        dep_rinc = running_inc[did]
        for pk, (vk, _vstr) in combined.items():
            reqs = rel_requires_map.get(pk, {}).get(vk, ())
            for rpk, pr in reqs:
                evk = combined[rpk][0] if rpk in combined else dep_rvks.get(rpk)
                if evk is None or not version_in_range(evk, pr):
                    return pk, rpk, pr
        for rpk, (vk, _vstr) in combined.items():
            for holder, pr in dep_rinc.get(rpk, ()):
                if holder not in combined and not version_in_range(vk, pr):
                    return holder, rpk, pr
        return None

    def all_broken(
        did: str, combined: dict[PKey, tuple[VKey, str]]
    ) -> list[tuple[PKey, PKey, ParsedRange]]:
        dep_rvks = rvks[did]
        dep_rinc = running_inc[did]
        probs: list[tuple[PKey, PKey, ParsedRange]] = []
        seen_p: set[tuple[PKey, PKey, ParsedRange]] = set()
        for pk in sorted(combined):
            vk = combined[pk][0]
            reqs = rel_requires_map.get(pk, {}).get(vk, ())
            for rpk, pr in reqs:
                evk = combined[rpk][0] if rpk in combined else dep_rvks.get(rpk)
                if evk is None or not version_in_range(evk, pr):
                    p = (pk, rpk, pr)
                    if p not in seen_p:
                        seen_p.add(p)
                        probs.append(p)
        for rpk in sorted(combined):
            vk = combined[rpk][0]
            for holder, pr in dep_rinc.get(rpk, ()):
                if holder not in combined and not version_in_range(vk, pr):
                    p = (holder, rpk, pr)
                    if p not in seen_p:
                        seen_p.add(p)
                        probs.append(p)
        return probs

    # Mutable plan state
    fixed_moves: dict[str, dict[PKey, tuple[VKey, str]]] = {
        dep.deployment_id: {} for dep, _ in eligible
    }
    used_shared: set[SKey] = set()
    used_slots = 0

    def marginal_cost_bundle(chosen: dict[PKey, tuple[VKey, str]]) -> int:
        cost = 0
        for (eco, pkg), (vk, _vstr) in chosen.items():
            if eco == "plain" or (eco, pkg, vk) not in used_shared:
                cost += 1
        return cost

    def bundle_net(did: str, moves: dict[PKey, tuple[VKey, str]]) -> float:
        dep = dep_by_id[did]
        crit = dep.criticality
        gap = gap_by_id[did]
        reg_horizon = gap if gap >= 14 else 14
        dep_open = open_by_dep_pkg[did]
        dep_open_aids = open_aids_by_dep_pkg[did]
        saved = 0.0
        reg_penalty = 0.0
        tie = 0.0
        for pk in sorted(moves):
            vk = moves[pk][0]
            _, _, orig_idx, v_advs, _ = rel_info_by_vk[pk][vk]
            pkg_scores = dep_open.get(pk)
            if pkg_scores is not None:
                open_aids = dep_open_aids[pk]
                for aid in sorted(open_aids - v_advs):
                    saved += pkg_scores[aid]
                newly = sorted(v_advs - open_aids)
            else:
                newly = sorted(v_advs)
            for naid in newly:
                if naid in open_exposures.get(did, {}) or state.accepted_until(did, naid, day) is not None:
                    continue
                nadv = advisories[naid]
                reg_penalty += expected_cost(
                    crit,
                    nadv,
                    compute_fix_by(day, nadv.severity),
                    day,
                    reg_horizon,
                ) * score_multiplier(dep, pk)
            tie += (orig_idx + 1) * 1e-4
        return saved - reg_penalty + tie

    def _class_reps(
        pk: PKey, classes: list[list[RelItem]]
    ) -> list[tuple[int, int, int, RelItem]]:
        eco, pkg = pk
        is_non_plain = eco != "plain"
        reps: list[tuple[int, int, int, RelItem]] = []
        for clist in classes:
            best_sh: tuple[int, int, RelItem] | None = None
            best_any: tuple[int, int, RelItem] | None = None
            for item in clist:
                vk, _vstr, orig_idx, v_advs, _reqs = item
                clean_flag = 0 if not v_advs else 1
                rank = (clean_flag, -orig_idx)
                if best_any is None or rank < (best_any[0], best_any[1]):
                    best_any = (clean_flag, -orig_idx, item)
                if is_non_plain and (eco, pkg, vk) in used_shared:
                    if best_sh is None or rank < (best_sh[0], best_sh[1]):
                        best_sh = (clean_flag, -orig_idx, item)
            if best_sh is not None:
                reps.append((0, best_sh[0], best_sh[1], best_sh[2]))
                if best_any is not None and best_any[2][0] != best_sh[2][0]:
                    reps.append((1, best_any[0], best_any[1], best_any[2]))
            elif best_any is not None:
                reps.append((1, best_any[0], best_any[1], best_any[2]))
        return reps

    # Step 3: Fail-first MRV + unit-propagation bundle solver
    def find_repair_bundle(
        did: str,
        seed_pk: PKey,
        seed_vk: VKey,
        seed_vstr: str,
        max_rem_slots: int,
        exact_all: bool = False,
        node_limit: int = 80,
    ) -> dict[PKey, tuple[VKey, str]] | None:
        fm = fixed_moves[did]
        init_chosen: dict[PKey, tuple[VKey, str]] = {seed_pk: (seed_vk, seed_vstr)}
        if marginal_cost_bundle(init_chosen) > max_rem_slots:
            return None
        comb0 = {**fm, **init_chosen} if fm else init_chosen
        if first_broken(did, comb0) is None:
            return init_chosen

        dep_rvks = rvks[did]
        dep_eq = eq_classes[did]
        seen: set[frozenset[tuple[PKey, VKey]]] = set()
        nodes = 0

        def _incoming_ok(
            cand_pk: PKey,
            cand_vk: VKey,
            combined: dict[PKey, tuple[VKey, str]],
        ) -> bool:
            for h2, (hvk2, _) in combined.items():
                for r2, pr2 in rel_requires_map.get(h2, {}).get(hvk2, ()):
                    if r2 == cand_pk and not version_in_range(cand_vk, pr2):
                        return False
            return True

        def dfs(
            chosen: dict[PKey, tuple[VKey, str]],
        ) -> dict[PKey, tuple[VKey, str]] | None:
            nonlocal nodes
            nodes += 1
            if not exact_all and nodes > node_limit:
                return None
            skey = frozenset((k, v[0]) for k, v in chosen.items())
            if skey in seen or marginal_cost_bundle(chosen) > max_rem_slots:
                return None
            seen.add(skey)
            combined = {**fm, **chosen} if fm else chosen
            probs = all_broken(did, combined)
            if not probs:
                return chosen

            best_opts: list[tuple[int, int, int, PKey, VKey, str]] | None = None
            for holder, req_pk, pr in probs:
                opts: list[tuple[int, int, int, PKey, VKey, str]] = []
                if req_pk not in combined and req_pk in dep_rvks:
                    for in_sh, clean, neg_idx, item in _class_reps(
                        req_pk, dep_eq.get(req_pk, ())
                    ):
                        vk, vstr, _oidx, _vadvs, reqs = item
                        if (
                            version_in_range(vk, pr)
                            and not any(
                                r2 in combined
                                and not version_in_range(combined[r2][0], pr2)
                                for r2, pr2 in reqs
                            )
                            and _incoming_ok(req_pk, vk, combined)
                        ):
                            opts.append((in_sh, clean, neg_idx, req_pk, vk, vstr))
                if holder not in combined:
                    for in_sh, clean, neg_idx, item in _class_reps(
                        holder, dep_eq.get(holder, ())
                    ):
                        vk, vstr, _oidx, _vadvs, reqs = item
                        if (
                            not any(
                                r2 in combined
                                and not version_in_range(combined[r2][0], pr2)
                                for r2, pr2 in reqs
                            )
                            and _incoming_ok(holder, vk, combined)
                        ):
                            opts.append((in_sh, clean, neg_idx, holder, vk, vstr))
                if not opts:
                    return None
                if best_opts is None or len(opts) < len(best_opts):
                    best_opts = opts
                    if len(best_opts) == 1:
                        break
            assert best_opts is not None
            best_opts.sort()
            for _, _, _, pk, vk, vstr in best_opts:
                res = dfs({**chosen, pk: (vk, vstr)})
                if res is not None:
                    return res
            return None

        return dfs(init_chosen)

    # Step 4: Ecosystem-partitioned shared-slot bundle generation
    dep_bundles: dict[str, dict[str, list[_BundleCand]]] = {}
    active_bundle_dids: set[str] = set()

    def _make_bundle(did: str, moves: dict[PKey, tuple[VKey, str]]) -> _BundleCand:
        sig_items: list[SKey] = []
        plain_cost = 0
        for (eco, pkg), (vk, _vstr) in moves.items():
            if eco == "plain":
                plain_cost += 1
            else:
                sig_items.append((eco, pkg, vk))
        return _BundleCand(
            moves=moves,
            sig=frozenset(sig_items),
            plain_cost=plain_cost,
            net=bundle_net(did, moves),
            moves_key=tuple(sorted((k, v[0]) for k, v in moves.items())),
        )

    def rebuild_dep_bundles(did: str, only_eco: str | None = None) -> None:
        ecos = [only_eco] if only_eco is not None else open_ecos_by_dep[did]
        if not ecos:
            return
        fm = fixed_moves[did]
        rem = slots - used_slots
        max_b_slots = rem if rem < 6 else 6
        dep_open_aids = open_aids_by_dep_pkg[did]
        dep_feas = dep_feasible[did]
        dep_eq_i = eq_class_idx[did]
        buckets = dep_bundles.setdefault(did, {})

        for eco in ecos:
            cands_by_key: dict[Any, _BundleCand] = {}
            is_plain = eco == "plain"

            for pk in sorted(dep_open_aids):
                if pk[0] != eco or pk in fm:
                    continue
                open_aids = dep_open_aids[pk]
                feas_items = dep_feas.get(pk)
                if not feas_items:
                    continue

                direct_by_prof: dict[Any, RelItem] = {}
                direct_shared_by_advs: dict[frozenset[str], RelItem] = {}
                repair_by_grp: dict[tuple[frozenset[str], int], RelItem] = {}
                repair_shared_by_grp: dict[tuple[frozenset[str], int], RelItem] = {}
                prof_map = pkg_ver_profile[pk]
                cidx_map = dep_eq_i[pk]

                for item in feas_items:
                    vk, vstr, _orig_idx, v_advs, _reqs = item
                    if not (open_aids - v_advs):
                        continue
                    comb1 = {**fm, pk: (vk, vstr)} if fm else {pk: (vk, vstr)}
                    if first_broken(did, comb1) is None:
                        prof = prof_map[vk]
                        direct_by_prof[prof] = item
                        if not is_plain and (eco, pk[1], vk) in used_shared:
                            direct_shared_by_advs[v_advs] = item
                    else:
                        grp = (v_advs, cidx_map[vk])
                        repair_by_grp[grp] = item
                        if not is_plain and (eco, pk[1], vk) in used_shared:
                            repair_shared_by_grp[grp] = item

                # Direct 1-package closers (0 DFS calls)
                direct_seen_vks: set[VKey] = set()
                for item in itertools.chain(
                    direct_shared_by_advs.values(), direct_by_prof.values()
                ):
                    vk, vstr = item[0], item[1]
                    if vk in direct_seen_vks:
                        continue
                    direct_seen_vks.add(vk)
                    b = _make_bundle(did, {pk: (vk, vstr)})
                    if b.net > 0.0:
                        dedup_key: Any = (
                            frozenset(b.moves.keys()) if is_plain else b.sig
                        )
                        prev = cands_by_key.get(dedup_key)
                        if prev is None or b.net > prev.net:
                            cands_by_key[dedup_key] = b

                # Multi-package repair closers
                repair_seen_vks: set[VKey] = set()
                for item in itertools.chain(
                    repair_shared_by_grp.values(), repair_by_grp.values()
                ):
                    vk, vstr = item[0], item[1]
                    if vk in repair_seen_vks:
                        continue
                    repair_seen_vks.add(vk)
                    res = find_repair_bundle(
                        did, pk, vk, vstr, max_b_slots, exact_all=False, node_limit=80
                    )
                    if res is None:
                        continue
                    b = _make_bundle(did, res)
                    if b.net > 0.0:
                        dedup_key = (
                            frozenset(b.moves.keys()) if is_plain else b.sig
                        )
                        prev = cands_by_key.get(dedup_key)
                        if prev is None or b.net > prev.net:
                            cands_by_key[dedup_key] = b

            if cands_by_key:
                buckets[eco] = sorted(
                    cands_by_key.values(), key=lambda x: (-x.net, x.moves_key)
                )
            else:
                buckets.pop(eco, None)

        if buckets:
            active_bundle_dids.add(did)
        else:
            active_bundle_dids.discard(did)

    for dep, _ in eligible:
        did = dep.deployment_id
        if open_ecos_by_dep[did]:
            rebuild_dep_bundles(did)

    # Phase 1a helper: 0-slot free harvest of positive-net non-plain bundles
    def run_phase_1a() -> None:
        while active_bundle_dids:
            best_key: tuple[float, str, str, tuple[tuple[PKey, VKey], ...]] | None = None
            best_choice: tuple[str, str, _BundleCand] | None = None
            for did in sorted(active_bundle_dids):
                fm = fixed_moves[did]
                buckets = dep_bundles.get(did)
                if not buckets:
                    continue
                for eco in sorted(buckets):
                    if eco == "plain":
                        continue
                    for b in buckets[eco]:
                        if b.sig <= used_shared:
                            if any(k in fm for k in b.moves):
                                continue
                            comb = {**fm, **b.moves} if fm else b.moves
                            if first_broken(did, comb) is not None:
                                continue
                            ckey = (-b.net, did, eco, b.moves_key)
                            if best_key is None or ckey < best_key:
                                best_key = ckey
                                best_choice = (did, eco, b)
            if best_choice is None:
                break
            did, eco, b = best_choice
            fixed_moves[did].update(b.moves)
            rebuild_dep_bundles(did, only_eco=eco)

    # Iterative Phase 1a / Phase 1b selection loop
    while used_slots < slots and active_bundle_dids:
        run_phase_1a()
        if used_slots >= slots or not active_bundle_dids:
            break

        rem = slots - used_slots
        # Action tuple: (val, cost, tie_key, is_plain, payload)
        actions: list[tuple[float, int, tuple[Any, ...], bool, Any]] = []
        by_msig: dict[frozenset[SKey], dict[str, _BundleCand]] = {}

        for did in sorted(active_bundle_dids):
            fm = fixed_moves[did]
            buckets = dep_bundles.get(did)
            if not buckets:
                continue
            for eco in sorted(buckets):
                if eco == "plain":
                    for b in buckets["plain"]:
                        if 1 <= b.plain_cost <= rem:
                            if any(k in fm for k in b.moves):
                                continue
                            comb = {**fm, **b.moves} if fm else b.moves
                            if first_broken(did, comb) is not None:
                                continue
                            actions.append(
                                (
                                    b.net,
                                    b.plain_cost,
                                    ("plain", did, b.moves_key),
                                    True,
                                    (did, b),
                                )
                            )
                else:
                    best_for_dep_msig: dict[frozenset[SKey], _BundleCand] = {}
                    for b in buckets[eco]:
                        msig = b.sig - used_shared
                        mc = len(msig)
                        if mc < 1 or mc > rem:
                            continue
                        if any(k in fm for k in b.moves):
                            continue
                        comb = {**fm, **b.moves} if fm else b.moves
                        if first_broken(did, comb) is not None:
                            continue
                        prev = best_for_dep_msig.get(msig)
                        if prev is None or b.net > prev.net:
                            best_for_dep_msig[msig] = b
                    for msig, b in best_for_dep_msig.items():
                        by_msig.setdefault(msig, {})[did] = b

        # Exact subset-closure shared-slot aggregation
        for msig in sorted(by_msig, key=_msig_sort_key):
            members_best: dict[str, _BundleCand] = dict(by_msig[msig])
            k_len = len(msig)
            if k_len >= 2:
                msig_sorted = tuple(sorted(msig))
                for r in range(1, k_len):
                    for sub in itertools.combinations(msig_sorted, r):
                        sub_map = by_msig.get(frozenset(sub))
                        if sub_map is not None:
                            for d2, b2 in sub_map.items():
                                prev = members_best.get(d2)
                                if prev is None or b2.net > prev.net:
                                    members_best[d2] = b2
            total_val = 0.0
            for d2 in sorted(members_best):
                total_val += members_best[d2].net
            actions.append(
                (
                    total_val,
                    k_len,
                    ("shared", _msig_sort_key(msig)),
                    False,
                    (msig, members_best),
                )
            )

        if not actions:
            break

        # Select best density vs best total value with 1-step greedy knapsack lookahead
        best_dens = min(actions, key=lambda a: (-(a[0] / a[1]), -a[0], a[2]))
        best_tot = min(actions, key=lambda a: (-a[0], a[1], a[2]))

        if best_tot[2] != best_dens[2]:
            ranked_dens = sorted(actions, key=lambda a: (-(a[0] / a[1]), -a[0], a[2]))

            def _greedy_rem(
                cap: int,
                chosen_act: tuple[float, int, tuple[Any, ...], bool, Any],
            ) -> float:
                if cap <= 0:
                    return 0.0
                c_tie = chosen_act[2]
                c_is_plain = chosen_act[3]
                c_dids = (
                    {chosen_act[4][0]}
                    if c_is_plain
                    else set(chosen_act[4][1].keys())
                )
                c_msig = frozenset() if c_is_plain else chosen_act[4][0]
                est = 0.0
                used_dids: set[str] = set(c_dids)
                for val, cost, tie, is_p, payload in ranked_dens:
                    if tie == c_tie or cost > cap:
                        continue
                    if is_p:
                        if payload[0] in used_dids:
                            continue
                        est += val
                        cap -= cost
                        used_dids.add(payload[0])
                    else:
                        a_msig, a_mems = payload
                        if a_msig & c_msig:
                            continue
                        sub_v = 0.0
                        sub_dids: list[str] = []
                        for d2 in sorted(a_mems):
                            if d2 not in used_dids:
                                sub_v += a_mems[d2].net
                                sub_dids.append(d2)
                        if sub_v <= 0.0:
                            continue
                        est += sub_v
                        cap -= cost
                        used_dids.update(sub_dids)
                    if cap <= 0:
                        break
                return est

            est_dens = best_dens[0] + _greedy_rem(rem - best_dens[1], best_dens)
            est_tot = best_tot[0] + _greedy_rem(rem - best_tot[1], best_tot)
            chosen_act = best_tot if est_tot > est_dens else best_dens
        else:
            chosen_act = best_dens

        _, _cost, _tie, is_plain_act, payload = chosen_act
        if is_plain_act:
            did, b = payload
            fixed_moves[did].update(b.moves)
            used_slots += b.plain_cost
            rebuild_dep_bundles(did, only_eco="plain")
        else:
            msig, members_best = payload
            eco = next(iter(msig))[0]
            affected_dids: list[str] = []
            for d2, b2 in sorted(
                members_best.items(), key=lambda kv: (-kv[1].net, kv[0])
            ):
                fm2 = fixed_moves[d2]
                if any(k in fm2 for k in b2.moves):
                    continue
                comb2 = {**fm2, **b2.moves} if fm2 else b2.moves
                if first_broken(d2, comb2) is not None:
                    continue
                fm2.update(b2.moves)
                for pk2, (vk2, _vstr2) in sorted(b2.moves.items()):
                    skey = (pk2[0], pk2[1], vk2)
                    if skey not in used_shared:
                        used_shared.add(skey)
                        used_slots += 1
                affected_dids.append(d2)
            if not affected_dids:
                break
            for d2 in affected_dids:
                rebuild_dep_bundles(d2, only_eco=eco)

    # Post-loop 0-slot Phase 1a harvest (even when used_slots == slots)
    run_phase_1a()

    # Step 5: Phase 1c — Exact Rule-4 completeness sweep (guarantees Rule 4 never violated)
    phase1c_added_ecos: set[str] = set()
    while used_slots < slots:
        rem = slots - used_slots
        best_1c_key: tuple[float, int, str, PKey, tuple[tuple[PKey, VKey], ...]] | None = None
        best_1c: tuple[str, dict[PKey, tuple[VKey, str]]] | None = None

        for dep, _ in eligible:
            did = dep.deployment_id
            dep_open_aids = open_aids_by_dep_pkg[did]
            if not dep_open_aids:
                continue
            fm = fixed_moves[did]
            dep_eq = eq_classes[did]
            for pk in sorted(dep_open_aids):
                if pk in fm:
                    continue
                open_aids = dep_open_aids[pk]
                eco, pkg = pk
                is_non_plain = eco != "plain"
                for clist in dep_eq.get(pk, ()):
                    best_sh: tuple[int, int, RelItem] | None = None
                    best_any: tuple[int, int, RelItem] | None = None
                    for item in clist:
                        vk, _vstr, orig_idx, v_advs, _reqs = item
                        if not (open_aids - v_advs):
                            continue
                        clean_flag = 0 if not v_advs else 1
                        rank = (clean_flag, -orig_idx)
                        if best_any is None or rank < (best_any[0], best_any[1]):
                            best_any = (clean_flag, -orig_idx, item)
                        if is_non_plain and (eco, pkg, vk) in used_shared:
                            if best_sh is None or rank < (best_sh[0], best_sh[1]):
                                best_sh = (clean_flag, -orig_idx, item)
                    seeds: list[RelItem] = []
                    if best_sh is not None:
                        seeds.append(best_sh[2])
                    if best_any is not None and (
                        best_sh is None or best_any[2][0] != best_sh[2][0]
                    ):
                        seeds.append(best_any[2])
                    for item in seeds:
                        vk, vstr = item[0], item[1]
                        res = find_repair_bundle(
                            did, pk, vk, vstr, rem, exact_all=True
                        )
                        if res is None:
                            continue
                        net = bundle_net(did, res)
                        mc = marginal_cost_bundle(res)
                        mkey = tuple(sorted((k, v[0]) for k, v in res.items()))
                        ckey = (-net, mc, did, pk, mkey)
                        if best_1c_key is None or ckey < best_1c_key:
                            best_1c_key = ckey
                            best_1c = (did, res)

        if best_1c is None:
            break

        b_did, b_moves = best_1c
        fixed_moves[b_did].update(b_moves)
        for pk, (vk, _vstr) in sorted(b_moves.items()):
            if pk[0] == "plain":
                used_slots += 1
            else:
                skey = (pk[0], pk[1], vk)
                if skey not in used_shared:
                    used_shared.add(skey)
                    used_slots += 1
                    phase1c_added_ecos.add(pk[0])

    if phase1c_added_ecos:
        for dep, _ in eligible:
            did = dep.deployment_id
            for eco in open_ecos_by_dep[did]:
                if eco in phase1c_added_ecos:
                    rebuild_dep_bundles(did, only_eco=eco)
        run_phase_1a()

    # Phase 2a: Zero-slot clean proactive piggybacking onto already-used shared slots
    clean_shared: list[tuple[str, str, int, VKey, str]] = []
    for eco, pkg, vk in sorted(used_shared):
        pkey = (eco, pkg)
        info = rel_info_by_vk.get(pkey, {}).get(vk)
        if info is not None and not info[3]:
            clean_shared.append((eco, pkg, -info[2], vk, info[1]))
    clean_shared.sort()

    for eco, pkg, _neg_idx, vk, vstr in clean_shared:
        pkey = (eco, pkg)
        for dep, _ in eligible:
            did = dep.deployment_id
            dep_rvks = rvks[did]
            if pkey not in dep_rvks:
                continue
            fm = fixed_moves[did]
            if pkey in fm:
                continue
            if vk <= dep_rvks[pkey]:
                continue
            comb = {**fm, pkey: (vk, vstr)} if fm else {pkey: (vk, vstr)}
            if first_broken(did, comb) is None:
                fm[pkey] = (vk, vstr)

    # Phase 2b: Spare-slot proactive upgrades (only when used_slots < slots)
    if used_slots < slots:
        pro_units: list[
            tuple[float, str, str, str, VKey | None, str, list[str]]
        ] = []
        non_plain_pro: dict[PKey, list[tuple[str, float]]] = {}

        for dep, gap in eligible:
            did = dep.deployment_id
            fm = fixed_moves[did]
            dep_open = open_by_dep_pkg[did]
            dep_rvks = rvks[did]
            dep_ridx = r_orig_idx[did]

            for pkey in sorted(dep_rvks):
                if pkey in fm or pkey in dep_open:
                    continue
                nc = newest_clean_by_pkg.get(pkey)
                if nc is None:
                    continue
                nvk, nvstr, nidx, _nvadvs, _nreqs = nc
                if nvk <= dep_rvks[pkey]:
                    continue
                comb = {**fm, pkey: (nvk, nvstr)} if fm else {pkey: (nvk, nvstr)}
                if first_broken(did, comb) is not None:
                    continue
                ps = pro_score(dep, gap, pkey, dep_ridx[pkey], nidx)
                eco, pkg = pkey
                if eco == "plain":
                    pro_units.append((-ps, "plain", pkg, did, None, nvstr, [did]))
                else:
                    if (eco, pkg, nvk) not in used_shared:
                        non_plain_pro.setdefault(pkey, []).append((did, ps))

        for pkey in sorted(non_plain_pro):
            nc = newest_clean_by_pkg[pkey]
            assert nc is not None
            nvk, nvstr, _nidx, _nvadvs, _nreqs = nc
            eco, pkg = pkey
            mems = non_plain_pro[pkey]
            total_ps = sum(ps for _, ps in mems)
            pro_units.append(
                (-total_ps, eco, pkg, "", nvk, nvstr, [d for d, _ in mems])
            )

        pro_units.sort()
        for _neg_ps, eco, pkg, _did_tie, nvk, nvstr, members in pro_units:
            if used_slots >= slots:
                break
            pkey = (eco, pkg)
            if eco == "plain":
                did = members[0]
                fm = fixed_moves[did]
                if pkey in fm:
                    continue
                nc_vk = newest_clean_by_pkg[pkey][0]  # type: ignore[index]
                comb = {**fm, pkey: (nc_vk, nvstr)} if fm else {pkey: (nc_vk, nvstr)}
                if first_broken(did, comb) is not None:
                    continue
                fm[pkey] = (nc_vk, nvstr)
                used_slots += 1
            else:
                assert nvk is not None
                committed_any = False
                for did in members:
                    fm = fixed_moves[did]
                    if pkey in fm:
                        continue
                    comb = {**fm, pkey: (nvk, nvstr)} if fm else {pkey: (nvk, nvstr)}
                    if first_broken(did, comb) is not None:
                        continue
                    fm[pkey] = (nvk, nvstr)
                    committed_any = True
                if committed_any:
                    skey = (eco, pkg, nvk)
                    if skey not in used_shared:
                        used_shared.add(skey)
                        used_slots += 1

    # Step 6: Deterministic sorted output
    upgrades: list[dict[str, str]] = []
    for did in sorted(fixed_moves):
        fm = fixed_moves[did]
        for (eco, pkg) in sorted(fm):
            upgrades.append(
                {
                    "deployment_id": did,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": fm[(eco, pkg)][1],
                }
            )
    return upgrades
