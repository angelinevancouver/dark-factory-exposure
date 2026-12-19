"""Exposure-optimal Stage 1 patch planner (Rules 3 & 4 compliant)."""
from __future__ import annotations

import bisect
import math
from typing import Any

from app.models import Advisory, Deployment, compute_fix_by, parse_version
from app.state import ServiceState

_SMITH_DISCOUNTS = (1.0, 0.80, 0.64, 0.512, 0.4096, 0.32768, 0.262144)


def compute_plan(state: ServiceState, day: int, slots: int) -> list[dict[str, str]]:
    """Compute a Rule 3 & Rule 4 legal patch plan for `day` with at most `slots` upgrades."""
    if slots <= 0:
        return []

    dow_bit = 1 << (day % 7)
    in_window: list[tuple[Deployment, int]] = []
    for dep in state.deployments.values():
        if dep.wmask & dow_bit:
            gap = 7
            for g in range(1, 8):
                if dep.wmask & (1 << ((day + g) % 7)):
                    gap = g
                    break
            in_window.append((dep, gap))

    if not in_window:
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
        for k in range(7):
            t = day + k
            c_k = base_cs * e_exp(adv, t) * (5.0 if t > fb else 1.0)
            if k < gap:
                gap_sum += c_k
            smith_sum += _SMITH_DISCOUNTS[k] * c_k
        return gap_sum + 5.0 * smith_sum

    # Step 2: Closing candidates — every in-window (dep_id, pkg) with any closable exposure
    closing_candidates: list[tuple[float, str, str, str]] = []
    advisories = state.advisories
    sorted_releases = state.sorted_releases
    open_exposures = state.open_exposures

    for dep, gap in in_window:
        dep_exps = open_exposures.get(dep.deployment_id)
        if not dep_exps:
            continue
        by_pkg: dict[str, dict[str, Any]] = {}
        for aid, exp in dep_exps.items():
            by_pkg.setdefault(exp.package, {})[aid] = exp

        crit = dep.criticality
        reg_horizon = gap if gap >= 14 else 14

        for pkg, pkg_exps in by_pkg.items():
            running_ver = dep.packages.get(pkg)
            if running_ver is None:
                continue
            rel_list = sorted_releases.get(pkg)
            if not rel_list:
                continue
            cur_tuple = parse_version(running_ver)
            start_idx = bisect.bisect_right(rel_list, (cur_tuple, running_ver))
            n_rels = len(rel_list)
            if start_idx >= n_rels:
                continue

            open_aids = frozenset(pkg_exps.keys())
            exp_scores = {
                aid: exposure_score(crit, advisories[aid], exp.fix_by, gap)
                for aid, exp in pkg_exps.items()
            }

            best_key: tuple[float, int, str] | None = None
            best_ver: str | None = None

            for rel_idx in range(start_idx, n_rels):
                v_str = rel_list[rel_idx][1]
                v_advs = state.advisories_covering(pkg, v_str)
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
                net_score = saved - reg_penalty + (rel_idx + 1) * 1e-4
                cand_key = (net_score, rel_idx, v_str)
                if best_key is None or cand_key > best_key:
                    best_key = cand_key
                    best_ver = v_str

            if best_key is not None and best_ver is not None:
                closing_candidates.append(
                    (-best_key[0], dep.deployment_id, pkg, best_ver)
                )

    closing_candidates.sort()
    chosen = closing_candidates[:slots]

    # Step 3: Rule-4-compliant proactive upgrades on spare slots
    if len(chosen) < slots:
        fleet_count: dict[str, int] = {}
        for dep in state.deployments.values():
            for pkg in dep.packages:
                fleet_count[pkg] = fleet_count.get(pkg, 0) + 1

        proactive_candidates: list[tuple[float, str, str, str]] = []
        advisories_by_pkg = state.advisories_by_pkg

        for dep, gap in in_window:
            dep_exps = open_exposures.get(dep.deployment_id)
            exposed_pkgs = (
                {exp.package for exp in dep_exps.values()} if dep_exps else set()
            )
            win_factor = 0.5 * (7.0 / len(dep.windows)) + 0.5 * gap
            crit = dep.criticality

            for pkg, running_ver in dep.packages.items():
                if pkg in exposed_pkgs:
                    continue
                rel_list = sorted_releases.get(pkg)
                if not rel_list:
                    continue
                n = len(rel_list)
                cur_idx = bisect.bisect_left(
                    rel_list, (parse_version(running_ver), running_ver)
                )
                if cur_idx >= n - 1:
                    continue
                # Find newest clean release (zero known covering advisories)
                for target_idx in range(n - 1, cur_idx, -1):
                    v_clean = rel_list[target_idx][1]
                    if len(state.advisories_covering(pkg, v_clean)) == 0:
                        p_save = ((cur_idx + 1) * (target_idx - cur_idx)) / (
                            n * (n + 1) / 2.0
                        )
                        adv_cnt = len(advisories_by_pkg.get(pkg, ()))
                        pro_score = (
                            crit
                            * win_factor
                            * (fleet_count.get(pkg, 0) + 1.5 * adv_cnt)
                            * p_save
                        )
                        proactive_candidates.append(
                            (-pro_score, dep.deployment_id, pkg, v_clean)
                        )
                        break

        proactive_candidates.sort()
        remaining = slots - len(chosen)
        chosen.extend(proactive_candidates[:remaining])

    return [
        {"deployment_id": dep_id, "package": pkg, "version": ver}
        for _, dep_id, pkg, ver in chosen
    ]
