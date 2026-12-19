"""Stage 2 patch planner: Freeze-Aware Window-Gap + Smith's Rule + Exact Dominant-Release Slot-Sharing."""
from __future__ import annotations

import bisect
import math
from dataclasses import dataclass
from typing import Any

from app.models import Advisory, Deployment, compute_fix_by, parse_version
from app.state import ServiceState

_SMITH_DISCOUNTS = (1.0, 0.80, 0.64, 0.512, 0.4096, 0.32768, 0.262144)


@dataclass(slots=True)
class _PkgDepInfo:
    dep_id: str
    dep: Deployment
    gap: int
    cur_vk: tuple[Any, ...]
    cur_idx: int
    open_aids: frozenset[str]
    exp_scores: dict[str, float]


def compute_plan(state: ServiceState, day: int, slots: int) -> list[dict[str, str]]:
    """Compute a Rule 3 & Rule 4 legal Stage 2 patch plan for `day` with slot cost <= `slots`."""
    if slots <= 0:
        return []

    dow_bit = 1 << (day % 7)
    is_frozen = state.is_frozen
    eligible: list[tuple[Deployment, int]] = []
    for dep in state.deployments.values():
        did = dep.deployment_id
        if (dep.wmask & dow_bit) and not is_frozen(did, day):
            # Freeze-aware effective gap to next non-frozen in-window day (1..28)
            gap = 28
            for g in range(1, 29):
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
        if adv.exploited_day is not None:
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

    # Fleet counts for proactive scoring
    fleet_count: dict[tuple[str, str], int] = {}
    for dep in state.deployments.values():
        for pkey in dep.packages:
            fleet_count[pkey] = fleet_count.get(pkey, 0) + 1

    advisories = state.advisories
    advisories_by_pkg = state.advisories_by_pkg
    sorted_releases = state.sorted_releases
    yanked_map = state.yanked
    open_exposures = state.open_exposures

    # Collect active packages installed on eligible deployments
    active_pkeys: set[tuple[str, str]] = set()
    for dep, _ in eligible:
        active_pkeys.update(dep.packages.keys())

    # Step 2: Exact dominant-release pruning per active (eco, pkg)
    dom_by_pkg: dict[tuple[str, str], list[tuple[tuple[Any, ...], str, int, frozenset[str]]]] = {}
    newest_clean_by_pkg: dict[tuple[str, str], tuple[tuple[Any, ...], str, int] | None] = {}
    rel_keys_by_pkg: dict[tuple[str, str], list[tuple[Any, ...]]] = {}

    for pkey in active_pkeys:
        rel_list = sorted_releases.get(pkey)
        if not rel_list:
            continue
        eco, pkg = pkey
        y_set = yanked_map.get(pkey, ())
        rel_keys_by_pkg[pkey] = [vk for vk, _ in rel_list]
        by_advs: dict[frozenset[str], tuple[tuple[Any, ...], str, int, frozenset[str]]] = {}
        newest_clean: tuple[tuple[Any, ...], str, int] | None = None
        for orig_idx, (vk, vstr) in enumerate(rel_list):
            if vk in y_set:
                continue
            v_advs = state.advisories_covering(eco, pkg, vk)
            by_advs[v_advs] = (vk, vstr, orig_idx, v_advs)
            if not v_advs:
                newest_clean = (vk, vstr, orig_idx)
        dom_list = list(by_advs.values())
        dom_list.sort(key=lambda item: item[2])
        dom_by_pkg[pkey] = dom_list
        newest_clean_by_pkg[pkey] = newest_clean

    def pro_score(
        dep: Deployment,
        gap: int,
        pkey: tuple[str, str],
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
        )

    # Step 3: Candidate generation — plain singletons & non-plain shared-slot package groups
    plain_closing: list[tuple[float, str, str, str]] = []
    plain_proactive: list[tuple[float, str, str, str]] = []
    non_plain_deps: dict[tuple[str, str], list[_PkgDepInfo]] = {}

    for dep, gap in eligible:
        did = dep.deployment_id
        dep_exps = open_exposures.get(did)
        by_pkey_exps: dict[tuple[str, str], dict[str, Any]] = {}
        if dep_exps:
            for aid, exp in dep_exps.items():
                by_pkey_exps.setdefault((exp.ecosystem, exp.package), {})[aid] = exp

        crit = dep.criticality
        reg_horizon = gap if gap >= 14 else 14

        for pkey, running_ver in dep.packages.items():
            dom_list = dom_by_pkg.get(pkey)
            if not dom_list:
                continue
            eco, pkg = pkey
            cur_vk = parse_version(eco, running_ver)
            # Bisect strictly on order_key alone (never on spelling!)
            cur_idx = bisect.bisect_left(rel_keys_by_pkg[pkey], cur_vk)
            pkg_exps = by_pkey_exps.get(pkey)

            if eco == "plain":
                if pkg_exps:
                    open_aids = frozenset(pkg_exps.keys())
                    exp_scores = {
                        aid: exposure_score(crit, advisories[aid], exp.fix_by, gap)
                        for aid, exp in pkg_exps.items()
                    }
                    best_key: tuple[float, int, str] | None = None
                    best_ver: str | None = None
                    for vk, vstr, orig_idx, v_advs in dom_list:
                        if vk <= cur_vk:
                            continue
                        closed = open_aids - v_advs
                        if not closed:
                            continue
                        saved = 0.0
                        for aid in closed:
                            saved += exp_scores[aid]
                        newly_opened = v_advs - open_aids
                        reg_penalty = 0.0
                        if newly_opened:
                            for naid in newly_opened:
                                nadv = advisories[naid]
                                reg_penalty += expected_cost(
                                    crit,
                                    nadv,
                                    compute_fix_by(day, nadv.severity),
                                    day,
                                    reg_horizon,
                                )
                        net = saved - reg_penalty + (orig_idx + 1) * 1e-4
                        cand_key = (net, orig_idx, vstr)
                        if best_key is None or cand_key > best_key:
                            best_key = cand_key
                            best_ver = vstr
                    if best_key is not None and best_ver is not None:
                        plain_closing.append((-best_key[0], did, pkg, best_ver))
                else:
                    nc = newest_clean_by_pkg.get(pkey)
                    if nc is not None and nc[0] > cur_vk:
                        ps = pro_score(dep, gap, pkey, cur_idx, nc[2])
                        plain_proactive.append((-ps, did, pkg, nc[1]))
            else:
                if pkg_exps:
                    open_aids = frozenset(pkg_exps.keys())
                    exp_scores = {
                        aid: exposure_score(crit, advisories[aid], exp.fix_by, gap)
                        for aid, exp in pkg_exps.items()
                    }
                else:
                    open_aids = frozenset()
                    exp_scores = {}
                non_plain_deps.setdefault(pkey, []).append(
                    _PkgDepInfo(
                        dep_id=did,
                        dep=dep,
                        gap=gap,
                        cur_vk=cur_vk,
                        cur_idx=cur_idx,
                        open_aids=open_aids,
                        exp_scores=exp_scores,
                    )
                )

    def best_non_plain_closing_batch(
        pkey: tuple[str, str],
        upgraded_dids: set[str],
    ) -> tuple[tuple[float, int, str], tuple[Any, ...], str, list[str]] | None:
        infos = non_plain_deps.get(pkey)
        if not infos:
            return None
        rem_exposed: list[_PkgDepInfo] = []
        rem_unexposed: list[_PkgDepInfo] = []
        for info in infos:
            if info.dep_id in upgraded_dids:
                continue
            if info.open_aids:
                rem_exposed.append(info)
            else:
                rem_unexposed.append(info)
        if not rem_exposed:
            return None

        min_exposed_vk = min(info.cur_vk for info in rem_exposed)
        dom_list = dom_by_pkg[pkey]
        best_batch: tuple[tuple[float, int, str], tuple[Any, ...], str, list[str]] | None = None

        for vk, vstr, orig_idx, v_advs in dom_list:
            if vk <= min_exposed_vk:
                continue
            pos_dids: list[str] = []
            pos_score = 0.0
            best_neg: tuple[float, str] | None = None

            for info in rem_exposed:
                if vk <= info.cur_vk:
                    continue
                closed = info.open_aids - v_advs
                if not closed:
                    continue
                saved = 0.0
                for aid in closed:
                    saved += info.exp_scores[aid]
                newly_opened = v_advs - info.open_aids
                reg_penalty = 0.0
                if newly_opened:
                    crit = info.dep.criticality
                    reg_horizon = info.gap if info.gap >= 14 else 14
                    for naid in newly_opened:
                        nadv = advisories[naid]
                        reg_penalty += expected_cost(
                            crit,
                            nadv,
                            compute_fix_by(day, nadv.severity),
                            day,
                            reg_horizon,
                        )
                net = saved - reg_penalty + (orig_idx + 1) * 1e-4
                if net > 0.0:
                    pos_dids.append(info.dep_id)
                    pos_score += net
                else:
                    cand_neg = (net, info.dep_id)
                    if best_neg is None or cand_neg > best_neg:
                        best_neg = cand_neg

            if pos_dids:
                members = pos_dids
                total_score = pos_score
                # Free zero-slot proactive piggybacking on clean releases
                if not v_advs and rem_unexposed:
                    piggy = 0.0
                    for uinfo in rem_unexposed:
                        if vk > uinfo.cur_vk:
                            members.append(uinfo.dep_id)
                            piggy += pro_score(
                                uinfo.dep, uinfo.gap, pkey, uinfo.cur_idx, orig_idx
                            )
                    total_score += 0.05 * piggy
            elif best_neg is not None:
                # Rule-4 safeguard: emit best single closing upgrade even when net <= 0
                members = [best_neg[1]]
                total_score = best_neg[0]
            else:
                continue

            rank_key = (total_score, orig_idx, vstr)
            if best_batch is None or rank_key > best_batch[0]:
                best_batch = (rank_key, vk, vstr, members)

        return best_batch

    # Step 4: Exact-slot greedy selection
    plain_closing.sort()
    plain_idx = 0
    n_plain_closing = len(plain_closing)

    upgraded_by_pkg: dict[tuple[str, str], set[str]] = {}
    non_plain_best: dict[
        tuple[str, str],
        tuple[tuple[float, int, str], tuple[Any, ...], str, list[str]],
    ] = {}
    for pkey in non_plain_deps:
        batch = best_non_plain_closing_batch(pkey, set())
        if batch is not None:
            non_plain_best[pkey] = batch

    upgrades: list[dict[str, str]] = []
    used_slots = 0
    used_shared: set[tuple[str, str, tuple[Any, ...]]] = set()

    # Phase 1: Closing slots (guarantees Rule 4)
    while used_slots < slots:
        best_choice_key: tuple[float, str, str, str] | None = None
        best_is_plain = False
        best_pkey: tuple[str, str] | None = None

        if plain_idx < n_plain_closing:
            neg_score, did, pkg, _ = plain_closing[plain_idx]
            best_choice_key = (neg_score, "plain", pkg, did)
            best_is_plain = True

        for pkey, batch in non_plain_best.items():
            eco, pkg = pkey
            cand_choice_key = (-batch[0][0], eco, pkg, "")
            if best_choice_key is None or cand_choice_key < best_choice_key:
                best_choice_key = cand_choice_key
                best_is_plain = False
                best_pkey = pkey

        if best_choice_key is None:
            break

        if best_is_plain:
            _, did, pkg, vstr = plain_closing[plain_idx]
            plain_idx += 1
            upgrades.append(
                {
                    "deployment_id": did,
                    "ecosystem": "plain",
                    "package": pkg,
                    "version": vstr,
                }
            )
            used_slots += 1
        else:
            assert best_pkey is not None
            eco, pkg = best_pkey
            _, vk, vstr, members = non_plain_best[best_pkey]
            for did in members:
                upgrades.append(
                    {
                        "deployment_id": did,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": vstr,
                    }
                )
            upg_set = upgraded_by_pkg.setdefault(best_pkey, set())
            upg_set.update(members)
            skey = (eco, pkg, vk)
            if skey not in used_shared:
                used_shared.add(skey)
                used_slots += 1
            nxt = best_non_plain_closing_batch(best_pkey, upg_set)
            if nxt is None:
                del non_plain_best[best_pkey]
            else:
                non_plain_best[best_pkey] = nxt

    # Phase 2: Proactive spare slots (only runs when zero closing candidates remain)
    if used_slots < slots:
        proactive_units: list[
            tuple[float, str, str, str, tuple[Any, ...] | None, str, list[str]]
        ] = []
        for neg_ps, did, pkg, vstr in plain_proactive:
            proactive_units.append((neg_ps, "plain", pkg, did, None, vstr, [did]))

        for pkey, infos in non_plain_deps.items():
            nc = newest_clean_by_pkg.get(pkey)
            if nc is None:
                continue
            nvk, nvstr, nidx = nc
            eco, pkg = pkey
            upg_set = upgraded_by_pkg.get(pkey, ())
            members: list[str] = []
            total_ps = 0.0
            for info in infos:
                if info.open_aids or info.dep_id in upg_set:
                    continue
                if nvk > info.cur_vk:
                    members.append(info.dep_id)
                    total_ps += pro_score(info.dep, info.gap, pkey, info.cur_idx, nidx)
            if members:
                proactive_units.append((-total_ps, eco, pkg, "", nvk, nvstr, members))

        proactive_units.sort()
        for _, eco, pkg, _, nvk, nvstr, members in proactive_units:
            if used_slots >= slots:
                break
            if eco == "plain":
                upgrades.append(
                    {
                        "deployment_id": members[0],
                        "ecosystem": "plain",
                        "package": pkg,
                        "version": nvstr,
                    }
                )
                used_slots += 1
            else:
                assert nvk is not None
                for did in members:
                    upgrades.append(
                        {
                            "deployment_id": did,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": nvstr,
                        }
                    )
                skey = (eco, pkg, nvk)
                if skey not in used_shared:
                    used_shared.add(skey)
                    used_slots += 1

    return upgrades
