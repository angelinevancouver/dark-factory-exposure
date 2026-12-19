# Exposure — Stage 4 Implementation Plan

Stage 4 extends the frozen Stage 3 service at `fc11583c06f5c7b5cffa74dc06ecab6a1cd52a5a` into a new `stage-4/` directory in the `exposure-stage-4` worktree. Every Stage 1 (§1–§13), Stage 2 (ecosystems, versions, yanks, freezes, slot sharing, operations dashboard), and Stage 3 (`requires`, `via`, Rules 3 & 4, `as_of`) requirement continues to apply, plus Stage 4's six additions:

1. **Advisory Amendments & Withdrawals** (`POST /advisories/{advisory_id}/amendments`, `POST /advisories/{advisory_id}/withdrawal`): advisories mutate `ranges` and/or `severity` over time or are withdrawn; all advisory responses always include current `ranges`, current `severity`, `amended_day` (or `null`), and `withdrawn_day` (or `null`). Dynamic Rule 5 recomputes `fix_by` from `opened_day` and the advisory's `severity` on the day read.
2. **Late Exploit Flags** (`POST /advisories/{advisory_id}/exploited` with optional `since`): records `exploited_day = since` (or `day` when omitted) with `0 <= since <= day` (`422`) and `since >= published_day` (`409 before_publication`), plus the moment sequence `exploited_known_seq` when the flag was accepted.
3. **Moment-Ordered Bitemporal History & Late Scans** (`POST /deployments/{deployment_id}/scans` up to 14 days behind `highest_accepted_day`, clamped by `min_scan_day` after upgrade): late scans rewrite the historical window they cover up to any later scan of that deployment; `last_scan_day` is always `max(scan.day)` across that deployment's scans.
4. **Reading What Was Known** (`known` query parameter on `GET /exposures` and `GET /summary`, paired with `as_of`): replays the state of day `as_of` as known at the end of day `known` (strictly all requests accepted before the first accepted request with `day > known`).
5. **Accepted Risk** (`POST /acceptances`): teams (own deployments) or `ops` accept an open exposure from `day` through `until` (`>= day`); exposure records always carry `accepted_until` (max covering `until` or `null`), and while accepted an exposure has `overdue: false`, `weight: 0`, and is ignored by Rule 4 (while remaining open and counting toward `open_exposures` and `exploited_open`).
6. **Failure- & Late-Scan-Aware Dependency Planner + Stage 3 → Stage 4 Live Upgrade**: upgrades the Stage 3 planner for accepted-risk exclusion, dynamic `fix_by`/withdrawn handling, zero-lookahead Bayesian team-reliability estimation, and Bayesian pending-late-scan retry discounting; extends `POST /_test/import` to accept Stage 3 (`v3`), Stage 2 (`v2`), Stage 1 (`v1`), and native Stage 4 (`v4`) exports with verbatim pre-export idempotency replay and exact `min_known`/`min_scan_day` enforcement.

Scope boundary: strictly Stages 1–4 only. Do **not** add any unrequested endpoints, query parameters, or features beyond `stage-1.md`, `stage-2.md`, `stage-3.md`, and `stage-4.md`.

---

## 1. Architecture & Module Delta (`stage-3/` → `stage-4/`)

**D4 (directed, R4):** Commit the plan and implementation on `exposure-stage-4` in `<workspace>/dark-factory/band-work/exposure-stage-4`. The official harness gates use the owner's `<workspace>/dark-factory/band-work/result` path under §7.2. Delivery Manager supplied this routing in #23 comment `2a12b4d3-f611-4cdf-9dcc-f54d6ac3520c`.

Unchanged runtime stack: Python 3.12 (`python:3.12-slim`), Starlette `0.46.2`, Uvicorn `0.34.2` (`--workers 1`), single in-memory authoritative `ServiceState` guarded by one `asyncio.Lock` for mutating writes (lock-free atomic reads on the event loop), CRC32-framed `fsync` WAL + atomic generation snapshots (`DATA_DIR`, default `/data`), zero external runtime dependencies, zero outbound network calls.

### File-by-File Change Map (`stage-4/`)

| File | Action | Stage 4 Changes |
|---|---|---|
| `stage-4/app/models.py` | Modify | Extend `Advisory` with `amended_day: int \| None`, `withdrawn_day: int \| None`, `withdrawn_seq: int \| None`, `exploited_known_seq: int \| None`, `revisions: list[tuple[int, int, tuple[ParsedRange, ...], int]]`, `to_api_dict()` (always emitting `amended_day` & `withdrawn_day`), `covering_at(at, cutoff)`, and `severity_at(day, cutoff)`. Add `ExposureInterval(advisory_id, opened_day, active_from, closed_day)`. Extend `Deployment` with moment-ordered `settings_history: list[tuple[int, int, int, list[int]]]`, `base_scan_history`, `scans: list[tuple[int, int, dict[PKey, str]]]`, `base_open`, `base_closed`, `current_intervals`, `settings_at(day, cutoff)`, `packages_at(day, cutoff)`, `last_scan_day_at(day, cutoff)`, and `to_api_dict_at(as_of)`. |
| `stage-4/app/validation.py` | Modify | Add `validate_amendment_body(eco, body)` (explicit `"ranges" in body` / `"severity" in body` checks, at least one present, rejects `null`), `validate_withdrawal_body(body)` (exact keys `{"day"}`), `validate_acceptance_body(body)` (exact keys `{"deployment_id", "advisory_id", "until", "day"}`, `until >= day`), `validate_known_query(known_values, as_of, min_known, max_day)` (after `as_of`; requires `as_of is not None`; `max(as_of, min_known) <= known <= max_day`). Extend `validate_exploited_body(body)` to accept optional `"since"` (explicit `"since" in body`, `0 <= since <= day`) returning `(day, effective_since)`. Extend `validate_exposures_query(...)` to validate `known` strictly after `as_of`. |
| `stage-4/app/state.py` | Modify | Add bitemporal event clock (`next_seq: int`, `day_watermarks: list[tuple[int, int]]`, `event_days: list[int]`, `cutoff_seq(known)`), upgrade floor fields (`min_as_of`, `min_known`, `min_scan_day`, `base_day`), `acceptances: dict[tuple[str, str], list[tuple[int, int, int]]]`, `accepted_until(did, aid, day, cutoff)`, and `_bitemp_cache: dict[tuple[str, int], list[ExposureInterval]]` (cleared on any mutating WAL record). Update `advisories_covering` to exclude withdrawn advisories. Add exact `_rebuild_deployment(did, cutoff)` and fast-path `_intervals_for(did, target_day, cutoff)`. Handle WAL ops `amendment`, `withdrawal`, `acceptance`, late `scan`, and `exploited` with `since`. Update `list_exposures(..., as_of, known)` (adds `accepted_until`, dynamic `fix_by`, bitemporal `exploited`, `overdue = target_day > fix_by and accepted_until is None`) and `compute_summary(as_of, known)`. Bump export to `exposure-stage-4-export` v4 (exact 20 keys) and retain strict v4 + frozen Stage 3 v3 + Stage 2 v2 + Stage 1 v1 `from_export_envelope`. |
| `stage-4/app/planner.py` | Modify | Surgical Stage 4 upgrade of frozen Stage 3 planner: (1) exclude exposures accepted on `day`, (2) dynamic `fix_by` and withdrawn exclusion, (3) zero-lookahead Bayesian team operational reliability (`team_rel[tid]`), and (4) Bayesian pending-late-scan retry discount (`dep_pkg_mult[(did, pkey)]`), keeping Stage 3's exact Rule-3 equivalence classes, MRV bundle solver, subset-closure shared-slot batching with 1-step knapsack lookahead, exact Rule-4 Phase 1c sweep, Phase 2a/2b proactive upgrades, and bit-exact cross-process determinism. |
| `stage-4/app/main.py` | Modify | Add routes `POST /advisories/{advisory_id}/amendments`, `POST /advisories/{advisory_id}/withdrawal`, and `POST /acceptances`. Update `POST /advisories/{advisory_id}/exploited` (`since`, `withdrawn`, `before_publication`), `POST /deployments/{deployment_id}/scans` (14-day late-scan window clamped by `min_scan_day`; **return current `dep.to_api_dict()` after commit** rather than echoing the late scan's `day`/`packages`), `GET /exposures` (`known` after `as_of`), `GET /summary` (`known` after `as_of`), and `GET /deployments/{deployment_id}` (`as_of` only, moment-ordered). |
| `stage-4/app/storage.py` | Unchanged | Generation-based Snapshot + CRC32 WAL already delegates serialization to `state.to_state_dict()` / `ServiceState.from_state_dict()` and replay to `state.apply_wal_record(rec)`. Zero structural changes required. |
| `stage-4/app/dashboard.py` | Unchanged | Self-contained Stage 2 operations dashboard remains 100% compatible (`accepted_until` on `/exposures` is strictly additive; `overdue` already accounts for acceptance; zero outbound network calls). |
| `stage-4/Dockerfile` & `requirements.txt` | Copy | Identical to frozen Stage 3 (`python:3.12-slim`, `starlette==0.46.2`, `uvicorn[standard]==0.34.2`). |
| `stage-4/RUN.md` | Update | Copy-paste `docker build -t exposure-stage-4 .`, `docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-4`, `curl -sf http://localhost:8080/health`, and dashboard URL. |

---

## 2. Amendments, Withdrawals & Late Exploit Flags

### 2.1 Advisory Representation (`app/models.py`)

Every advisory response produced by Stage 4 (`POST /advisories`, `GET /advisories/{advisory_id}`, `POST /advisories/{advisory_id}/exploited`, `POST /advisories/{advisory_id}/amendments`, `POST /advisories/{advisory_id}/withdrawal`) uses `Advisory.to_api_dict()`:

```python
{
    "advisory_id": self.advisory_id,
    "ecosystem": self.ecosystem,
    "package": self.package,
    "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in self.ranges],
    "severity": self.severity,
    "likelihood": self.likelihood,
    "published_day": self.published_day,
    "exploited_day": self.exploited_day,
    "amended_day": self.amended_day,      # int | None (last amendment day; withdrawal does NOT change this)
    "withdrawn_day": self.withdrawn_day,  # int | None
}
```

- Pre-export cached idempotency responses imported from Stage 3/2/1 remain untouched byte-for-byte in `state.idempotency`, so replaying a pre-export `POST /advisories` or `POST /exploited` key repeats the exact pre-export response (without `amended_day`/`withdrawn_day`).
- Internally, each `Advisory` stores:
  - `revisions: list[tuple[int, int, tuple[ParsedRange, ...], int]]` — `(day, seq, parsed_ranges, severity)` in commit order (`revisions[0]` is publication; each amendment appends a new tuple).
  - `raw_revisions: list[list[dict[str, str | None]]]` (aligned with `revisions`) for exact export round-tripping of original version strings.
  - `withdrawn_day: int | None` and `withdrawn_seq: int | None` (withdrawal moment is `(withdrawn_day, withdrawn_seq)`).
  - `exploited_day: int | None` and `exploited_known_seq: int | None` (`0` if already exploited in an imported Stage 3/2/1 export; `seq` of the accepted `/exploited` call if flagged in Stage 4; `None` iff `exploited_day is None`).
- **Moment helpers on `Advisory`:**
  - `covering_at(at: tuple[int, int], cutoff: int | None = None) -> tuple[tuple[ParsedRange, ...], int] | None`:
    - If `withdrawn_day is not None` and `(cutoff is None or withdrawn_seq < cutoff)` and `(withdrawn_day, withdrawn_seq) <= at`: return `None`.
    - Return the last `(pranges, sev)` in `revisions` with `(cutoff is None or r_seq < cutoff)` and `(r_day, r_seq) <= at`, or `None` if none (before publication).
  - `severity_at(day: int, cutoff: int | None = None) -> int`:
    - Return `r_sev` of the last revision with `(cutoff is None or r_seq < cutoff)` and `r_day <= day` (falling back to `revisions[0][3]`). Note: for any open exposure at `day`, the advisory was published on or before `day`, so at least `revisions[0]` matches.
- **CRITICAL cache invariant:** `ServiceState.advisories_covering(eco, pkg, vk)` MUST skip any advisory where `adv.withdrawn_day is not None`, and both `amendment` (when `ranges` is present) and `withdrawal` MUST invalidate `self._ver_advs_cache.pop((adv.ecosystem, adv.package), None)`.

### 2.2 Exact Validation & §4 Check Order for Advisory Mutations (`app/validation.py`, `app/main.py`)

| Endpoint | Exact §4 Check Order | Validation & Refusal Details |
|---|---|---|
| `POST /advisories/{advisory_id}/amendments` | `401` → `403` (`feed`) → **`404 not_found`** (path `advisory_id`) → **`422`** (`Idempotency-Key`, strict JSON object, `validate_amendment_body(adv.ecosystem, parsed)`) → `§12` idempotency on raw `req_canonical` → `409 stale_time` (`day < highest_accepted_day`, cached) → `409 withdrawn` (`adv.withdrawn_day is not None`, cached) → `200 {"advisory": ...}` | Path `404` MUST precede body `422` (also required to know `adv.ecosystem` for validating `ranges`). Allowed keys: required `{"day"}`, optional `{"ranges", "severity"}`; reject unknown/duplicate keys. Check `"ranges" in body` and `"severity" in body` explicitly: if neither is present → `422`; if `"ranges" in body`, must pass `validate_ranges(adv.ecosystem, body["ranges"], "ranges")` (`null` or `[]` or `>10` or bad version/range → `422`); if `"severity" in body`, must pass `require_strict_int(body["severity"], "severity", 0, 100)` (`null`/bool/out-of-range → `422`); `day = require_strict_int(body["day"], "day", 0)`. Multiple amendments (including same-day or identical values) are valid. |
| `POST /advisories/{advisory_id}/withdrawal` | `401` → `403` (`feed`) → **`404 not_found`** (path `advisory_id`) → **`422`** (`Idempotency-Key`, strict JSON object, exact keys `{"day"}`, `day >= 0`) → `§12` idempotency → `409 stale_time` (cached) → `409 withdrawn` (cached) → `200 {"advisory": ...}` | Sets `withdrawn_day = day`, `withdrawn_seq = seq`, leaves `amended_day` unchanged, invalidates `_ver_advs_cache[pkey]`, closes all open exposures of `advisory_id` on `day`. |
| `POST /advisories/{advisory_id}/exploited` | `401` → `403` (`feed`) → **`404 not_found`** (path `advisory_id`) → **`422`** (`Idempotency-Key`, strict JSON object, `validate_exploited_body(parsed)`) → `§12` idempotency on **raw `req_canonical` BEFORE defaulting `since`** → `409 stale_time` (cached) → `409 withdrawn` (cached) → `409 already_exploited` (cached) → `409 before_publication` (`effective_since < adv.published_day`, cached) → `200 {"advisory": ...}` | Required `{"day"}`, optional `{"since"}`. Check `if "since" in body:` explicitly (`"since": null`, negative, `> day`, bool → `422`); when absent, `effective_since = day`. Because `req_canonical` is computed on the raw JSON before defaulting `since`, `{"day": 10}` and `{"day": 10, "since": 10}` with the same `Idempotency-Key` return `409 idempotency_key_reuse`. Ordering `withdrawn` before `already_exploited` and `before_publication` matches `stage-4.md`: *"Amending, withdrawing or flagging (§7) a withdrawn advisory is `409 withdrawn`."* |

---

## 3. Bitemporal Event Log, Moment Ordering, Late Scans & `as_of`/`known`

### 3.1 Event Clock, Watermarks & `cutoff_seq(known)` (`app/state.py`)

Every accepted mutating WAL record (`release`, `yank`, `freeze`, `advisory`, `amendment`, `withdrawal`, `exploited`, `scan`, `change`, `acceptance`, `plan`, `token`) — **never** `idempotency_only` refusals — receives a strictly monotonic sequence number inside `apply_wal_record`:

```python
def _advance_clock(self, day: int) -> int:
    self._bitemp_cache.clear()
    seq = self.next_seq
    self.next_seq += 1
    self.event_days.append(day)
    if day > self.highest_accepted_day:
        self.day_watermarks.append((day, seq))
        self.highest_accepted_day = day
    return seq
```

- **Moment ordering:** Every state-changing event carries moment `(event_day, seq)`. Events are totally ordered by `(day, seq)`.
- **`day_watermarks`:** Strictly increasing in both `day` and `seq`. Entry `(d, s)` records the exact `seq = s` of the **first** accepted request whose `day` jumped above the prior `highest_accepted_day` to `d`.
- **D2 (recommended, R2):** Persist `event_days`, one request day per assigned sequence in acceptance order (`event_days[seq - 1]`). This is the evidence used to validate the watermarks on load. Some operations advance the clock even though their materialized state lacks their sequence, such as plans and tokens (`stage-3/app/state.py:409–432`). The full day sequence covers those operations after compaction without retaining request bodies, extra WAL fields or credentials.
- **`cutoff_seq(known)`:** Binary-search `day_watermarks` for the first `(d, s)` with `d > known`:
  - If found, return `s`; otherwise return `self.next_seq`.
  - **Exactness proof against `stage-4.md` and `world_4.py`:** A request was accepted *"before the service first accepted a request with a `day` greater than `known`"* if and only if its sequence number satisfies `event.seq < cutoff_seq(known)`. Notice that if `highest_accepted_day` jumped directly from `5` to `8` at `seq = 42`, then for `known = 5, 6, 7`, `cutoff_seq(known) == 42` — matching `world_4.py`'s `for known in range(self.accepted, body["day"])` snapshot loop identically!

### 3.2 Late Scans (`POST /deployments/{deployment_id}/scans`)

- **Stale-time floor:**
  ```python
  earliest_allowed = max(0, ctx.state.highest_accepted_day - 14, ctx.state.min_scan_day)
  if day < earliest_allowed:
      return await _record_refusal(..., 409, "stale_time", ...)
  ```
  - After `/_test/reset`, `min_scan_day = 0`, allowing `day >= max(0, highest_accepted_day - 14)`.
  - After importing a Stage 3/2/1 export at `highest_day`, `min_scan_day = highest_day`, so any scan dated `< highest_day` returns `409 stale_time` per `stage-4.md` ("Upgrades").
- **Clock & Storage:**
  - `was_late = day < self.highest_accepted_day` (captured **before** `_advance_clock(day)`).
  - Late scans call `_advance_clock(day)` to get a fresh `seq` without lowering `highest_accepted_day` or modifying `day_watermarks`.
  - **D5 (settled, R5):** Append `(day, seq, dict(pkgs))` to `dep.scans`, retaining all same-day scans. At `known=d` both scans dated `d` are visible if both were accepted before the first accepted request dated `> d`. If that request falls between their arrivals, only the first scan is visible at `known=d`. An `as_of=d` read without `known` sees the later scan in both cases (`spec/stage-4.md:48–52,65–78`).
  - Recompute `dep.packages` from the `max((s_day, s_seq))` entry across `dep.base_scan_history` (with `seq = 0`) and `dep.scans`, and `dep.last_scan_day` from `max` non-`None` day across `base_scan_history` and `dep.scans`.
- **CRITICAL `200 OK` Response Fix (vs. Frozen Stage 3):**
  - Frozen Stage 3 constructed the `POST /scans` `200` response directly from the incoming request's `day` and `packages`! In Stage 4, when a late scan arrives for a deployment that already has a newer scan, the deployment's current `packages` and `last_scan_day` MUST reflect the **newest** scan (`dep.to_api_dict()` after applying the scan), NOT the late scan's older `packages` and `day`!
  - Exact post-commit computation under `ctx.write_lock` (before `_commit_wal_record`, so both the `200` HTTP response and its cached idempotency replay return the exact post-commit deployment state):
    ```python
    cur_best = (
        max((s_day, s_seq) for s_day, s_seq, _ in dep.scans)
        if dep.scans
        else (dep.base_scan_history[-1][0], 0)
    )
    after_pkgs = pkgs if (day, ctx.state.next_seq) > cur_best else dep.packages
    after_lsd = day if dep.last_scan_day is None else max(dep.last_scan_day, day)
    ```

### 3.3 Unified Baseline Anchor, Live Materialization & Bitemporal Replay (`app/state.py`)

To serve both current-day and historical `(as_of, known)` queries in single-digit milliseconds while supporting Stage 3/2/1 upgrades cleanly:

1. **Per-Deployment Baseline Anchor at `(base_day, 0)`:**
   - After `/_test/reset`: `base_day = 0`, `base_scan_history = [(0, None, {})]`, `base_open = []`, `base_closed = []`, `settings_history = [(0, 0, crit, list(wins))]`, `scans = []`.
   - After Stage 3/2/1 import at `highest_day`: `base_day = highest_day`, `base_scan_history = imported scan_history` (each anchored at `seq = 0`), `base_open = [(aid, exp.opened_day, exp.active_from) ...]`, `base_closed = [(aid, c.opened_day, c.active_from, c.closed_day) ...]`, `settings_history = [(d, 0, c, list(w)) for d, c, w in imported settings_history]`, `scans = []`.
   - Every post-reset/post-import event has `seq >= 1` and `day >= base_day`.
   - **D1 (settled, R1):** The baseline represents sequence `0`, including on `base_day`. Its scan history and exposure intervals are the seed for replay. A scan, amendment or withdrawal accepted in Stage 4 at `base_day` has positive sequence and can change that day's result during replay. Keep the baseline seed intact through export, import and snapshot compaction. The moment and upgrade rules are in `spec/stage-4.md:48–63,103–110`.

2. **Exact Per-Deployment Moment Replay (`_rebuild_deployment(did, cutoff=None)`):**
   - Initializes from `dep`'s baseline at `(base_day, 0)`:
     - `base_lsd, base_pkgs = dep.base_scan_history[-1][1], dep.base_scan_history[-1][2]`
     - `running = None if base_lsd is None else dict(base_pkgs)`
     - `intervals = [ExposureInterval(aid, od, af, cd) for aid, od, af, cd in dep.base_closed]`
     - `held = {}`: for `(aid, od, af)` in `dep.base_open`, create `iv = ExposureInterval(aid, od, af, None)`, append to `intervals`, set `held[aid] = iv`.
   - Collects all post-baseline moments with `seq >= 1` (and `seq < cutoff` if `cutoff is not None`):
     - Every `(s_day, s_seq, s_pkgs, None)` in `dep.scans`.
     - Let `ran_pkeys = set(base_pkgs.keys()) | {pk for _, _, p in filtered_scans for pk in p} | {(adv.ecosystem, adv.package) for aid in held}`.
     - For every `pkey in ran_pkeys` and `aid in self.advisories_by_pkg.get(pkey, ())`:
       - Every revision `(r_day, r_seq, _, _)` of `adv` with `r_seq >= 1` (and `r_seq < cutoff`).
       - `(adv.withdrawn_day, adv.withdrawn_seq)` if `adv.withdrawn_seq is not None` and `adv.withdrawn_seq >= 1` (and `< cutoff`).
   - Sorts moments by `(day, seq)` and replays exposure transitions identically to `stage-4.md` & `world_4.py`:
     - On scan moment: let `prev = running`, `running = s_pkgs`. If `prev is None`, `changed_pkeys = set(running.keys())`; else `changed_pkeys = {pk for pk, v in running.items() if prev.get(pk) != v} | (prev.keys() - running.keys())` (a package whose version did not change at a scan moment cannot change coverage!). Set `check = {aid for pk in changed_pkeys for aid in advisories_by_pkg.get(pk, ())}`.
     - On advisory moment (`aid`): if `running is None: continue`, else `check = (aid,)`.
     - For each `ch in check`: evaluate `adv.covering_at((day, seq), cutoff)` against `running.get(pkey)`.
       - If not covered and `ch in held`: set `held[ch].closed_day = day`, `del held[ch]`.
       - If covered and `ch not in held`: open `ExposureInterval(ch, opened_day=day, active_from=day, closed_day=None)`, add to `held` and `intervals`.
   - Prunes zero-day empty intervals (`iv.closed_day is not None and iv.active_from == iv.closed_day`) and returns `(intervals, held)`.
   - Notice: **zero `compute_via` calls** occur during `_rebuild_deployment`, and the `changed_pkeys` diff makes full-fleet v4 load/rebuild 2–5× faster (~0.4–1.0 s even at `largest()` scale, well under the 10 s import budget)!

3. **Fast Incremental Live Maintenance + Provably Exact Bitemporal Fast-Path:**
   - **Normal (non-late) scans, advisory publish, amendment, and withdrawal** update `dep.current_intervals` and `self.open_exposures[did]` incrementally in $O(k)$ (pruning any closed interval with `active_from == closed_day`). On `amendment`, whenever `severity` is updated (whether alone OR together with `ranges`!), refresh `exp.fix_by = compute_fix_by(exp.opened_day, adv.severity)` on every remaining open exposure of `aid`.
   - **Late scans (`was_late == True`)** call `_rebuild_deployment(did, cutoff=None)` for that single deployment (~0.5 ms) and update `dep.current_intervals` and `self.open_exposures[did]`.
   - **Bitemporal read `_intervals_for(did, target_day, cutoff)`:**
     - **Theorem:** Because every non-scan mutating op enforces `day >= highest_accepted_day`, any event with `seq >= cutoff_seq(known)` MUST have `day > known >= target_day`, **except** (a) a late `POST /scans` with `s_seq >= cutoff and s_day <= target_day`, or (b) a late `POST /exploited` (`since <= target_day`, handled directly by `exploited_known_seq < cutoff`).
     - Therefore, if `cutoff is None` OR `not any(s_seq >= cutoff and s_day <= target_day for s_day, s_seq, _ in dep.scans)`, `dep.current_intervals` filtered by `iv.active_from <= target_day and (iv.closed_day is None or iv.closed_day > target_day)` is **100% mathematically identical** to full replay at `cutoff`!
     - Only deployments with a late scan dated `<= target_day` received at `seq >= cutoff` execute `_rebuild_deployment(did, cutoff)`, cached in `self._bitemp_cache[(did, cutoff)]` so paginated `GET /exposures` + `GET /summary` + multiple `as_of` values at the same `known` hit $O(1)$!

4. **Exact Bitemporal Read Formulas at `(target_day, cutoff)`:**
   - **Outer deployment loop (CRITICAL):** Restrict the `self.open_exposures` outer-loop fast path strictly to `as_of is None` (current day, no `known`). Whenever `as_of is not None`, iterate candidate deployments from `self.deployments` (filtered by `deployment_id`/`team_id`, sorted by `did` for `list_exposures`) so deployments with 0 current exposures but historical exposures at `as_of` are never skipped!
   - **`packages` & `last_scan_day` helpers on `Deployment`:**
     ```python
     def packages_at(self, target_day: int, cutoff: int | None = None) -> dict[tuple[str, str], str]:
         b_day, _b_lsd, b_pkgs = _find_history_entry(self.base_scan_history, target_day)
         best_moment, best_pkgs = (b_day, 0), b_pkgs
         for s_day, s_seq, s_pkgs in self.scans:
             if s_day <= target_day and (cutoff is None or s_seq < cutoff):
                 if (s_day, s_seq) > best_moment:
                     best_moment, best_pkgs = (s_day, s_seq), s_pkgs
         return best_pkgs

     def last_scan_day_at(self, target_day: int, cutoff: int | None = None) -> int | None:
         _b_day, b_lsd, _b_pkgs = _find_history_entry(self.base_scan_history, target_day)
         best_lsd = b_lsd
         for s_day, s_seq, _ in self.scans:
             if s_day <= target_day and (cutoff is None or s_seq < cutoff):
                 if best_lsd is None or s_day > best_lsd:
                     best_lsd = s_day
         return best_lsd
     ```
     Compute `compute_via(pkgs)` lazily **at most once per deployment emitting a row** in `GET /exposures`, and **never** in `GET /summary`.
   - **`fix_by`:** `compute_fix_by(iv.opened_day, adv.severity_at(target_day, cutoff))` (always dynamic per Stage 4 Rule 5!).
   - **`exploited`:** `adv.exploited_day is not None and adv.exploited_day <= target_day and (cutoff is None or (adv.exploited_known_seq is not None and adv.exploited_known_seq < cutoff))`.
   - **`accepted_until`:** `self.accepted_until(did, aid, target_day, cutoff)`.
   - **`overdue`:** `target_day > fix_by and accepted_until is None`.
   - **`risk` (in `GET /summary`):** `0` if `accepted_until is not None`, else `crit_at * sev_at * (10 if exploited else 1) * (5 if overdue else 1)`, where `crit_at, _ = dep.settings_at(target_day, cutoff)` (last `(day, seq, crit, wins)` in `dep.settings_history` with `day <= target_day` and `cutoff is None or seq < cutoff`).

### 3.4 `known` Validation & Exact §4 Check Ordering on Read Endpoints (`app/validation.py`, `app/main.py`)

```python
def validate_known_query(
    known_values: list[str],
    as_of: int | None,
    min_known: int,
    max_day: int,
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
    floor = as_of if as_of > min_known else min_known
    if val < floor or val > max_day:
        raise ValidationError(f"known must be between {floor} and {max_day}")
    return val
```

| Endpoint | Exact §4 Check Order | Critical Edge Cases |
|---|---|---|
| `GET /exposures` | `401` → `403` (`ops`/`team`) → **`422` ALL query params in exact order**: `deployment_id` (dup) → `ecosystem` → `limit` → `after` → `as_of` (`min_as_of..highest_accepted_day`) → **`known`** (requires `as_of`; `max(as_of, min_known)..highest_accepted_day`) → **`404`** `deployment_id` unknown or other team's → `200` | `?known=5` without `as_of` → `422`. `?as_of=5&known=4` → `422`. `?deployment_id=unknown&as_of=5&known=4` → `422` (not `404`). Post-Stage-3 import at day 30 with `min_as_of=0`: `?as_of=10&known=29` → `422`, `?as_of=10&known=30` → `200`. |
| `GET /summary` | `401` → `403` (`ops`) → **`422` `as_of` then `known`** → `200` | `team`/`feed`/`scanner` with `?known=5` gets `403 forbidden`, NOT `422`. |
| `GET /deployments/{deployment_id}` | `401` → `403` (`ops`/`team`) → **`404`** path `deployment_id` unknown or other team's → **`422` `as_of` only** → `200` | `stage-4.md` & `world_3.past` specify `known` only on `GET /exposures` and `GET /summary`. `dep.to_api_dict_at(as_of)` uses moment-ordered `packages_at(as_of, None)`, `last_scan_day_at(as_of, None)` (`max` non-`None` scan day `<= as_of`), and `settings_at(as_of, None)`. |

---

## 4. Accepted Risk (`POST /acceptances`)

### 4.1 Schema, Validation & Exact §4 Check Ordering (`app/validation.py`, `app/main.py`)

Mirrors frozen Stage 2/3 `POST /freezes` exactly:
1. `401 unauthenticated` → `403 forbidden` (requires `ops` or `team` role).
2. `422 validation_failed`: `Idempotency-Key` header, strict JSON object, exact keys `{"deployment_id", "advisory_id", "until", "day"}` (reject `"from"` or any extra/missing/duplicate keys!), `deployment_id = require_valid_id(...)`, `advisory_id = require_valid_id(...)`, `day = require_strict_int(body["day"], "day", 0)`, `until = require_strict_int(body["until"], "until", day)`.
3. `§12` idempotency lookup on raw `req_canonical` (`_check_idempotency`).
4. `409 stale_time` if `day < ctx.state.highest_accepted_day` (cached via `_record_refusal`).
5. `404 not_found` if `deployment_id` is unknown OR (`caller.role == "team"` and `dep.team_id != caller.team_id`) (cached via `_record_refusal`).
6. `409 not_exposed` if `advisory_id not in ctx.state.open_exposures.get(deployment_id, {})` (covers unknown advisories, withdrawn advisories, and advisories not currently open on `deployment_id`; cached via `_record_refusal`).
7. Commit WAL record `{"op": "acceptance", "deployment_id": did, "advisory_id": aid, "day": day, "until": until, "idem": ...}` and return:
   ```json
   201 Created
   {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 12, "until": 40}}
   ```

### 4.2 Semantics & Interactions (`app/state.py`, `app/planner.py`)

- **Storage:** `self.acceptances: dict[tuple[str, str], list[tuple[int, int, int]]]` storing `(from_day, until_day, seq)` per `(deployment_id, advisory_id)`. Multiple and overlapping acceptances are allowed.
- **Query helper:**
  ```python
  def accepted_until(
      self, deployment_id: str, advisory_id: str, day: int, cutoff: int | None = None
  ) -> int | None:
      best: int | None = None
      for f_day, u_day, seq in self.acceptances.get((deployment_id, advisory_id), ()):
          if (cutoff is None or seq < cutoff) and f_day <= day <= u_day:
              if best is None or u_day > best:
                  best = u_day
      return best
  ```
- **Exact behavioral matrix when `accepted_until(did, aid, target_day, cutoff) is not None`:**
  - `GET /exposures`: row IS still emitted; `"accepted_until": best_until`; `"overdue": False`; `"exploited"` is **unchanged** (`True` if exploited on/before `target_day` as known at `cutoff`).
  - `GET /summary`: exposure STILL counts toward `open_exposures` and `exploited_open`, does NOT count toward `overdue`, and contributes `0` to `risk`.
  - `POST /plans` (Rule 4): ignored on `plan_day` (treated as non-existent for Rule 4 and priority scoring).
- **Acceptance survival across close & reopen:** Because `stage-4.md` defines acceptance strictly by `deployment_id`, `advisory_id`, and `from <= day <= until`, storing acceptances in `self.acceptances[(did, aid)]` independent of exposure intervals automatically handles expiry, re-exposure within `[from, until]`, and `as_of`/`known` queries identically to `world_4.py`.

---

## 5. Stage 4 Dependency- & Reliability-Aware Planner (`app/planner.py`)

### 5.1 Surgical Additions on Top of Frozen Stage 3 Planner Core

The Stage 4 planner preserves 100% of frozen Stage 3's proven architecture (freeze-aware next-eligible window gap `1..180`, 7-day discounted Smith's-rule `_SMITH_DISCOUNTS = (1.0, 0.80, ..., 0.80^6)` + `P(exploited)` survival model, 2-pass exact static feasibility filter, exact per-deployment Rule-3 equivalence classes, fail-first MRV + unit-propagation + dead-end-pruning `find_repair_bundle`, ecosystem-partitioned shared-slot bundle batching with subset-closure aggregation and 1-step knapsack lookahead, exact Rule-4 Phase 1c completeness sweep, post-loop 0-slot Phase 1a harvest, Phase 2a zero-slot clean proactive piggybacking, Phase 2b spare-slot proactive upgrades, and bit-exact cross-process determinism), adding **4 clean Stage 4 upgrades**:

1. **Accepted-Risk Exclusion (Rule 4 & Valuation):**
   - When populating `open_by_dep_pkg[did]` and `open_aids_by_dep_pkg[did]`, skip any `aid` with `state.accepted_until(did, aid, day) is not None`.
   - In `bundle_net(did, moves)`, skip regression penalties for any `naid` already open on `did` or accepted on `day` (`naid in all_dep_exps or state.accepted_until(did, naid, day) is not None`).
   - Because accepted exposures are omitted from `open_by_dep_pkg[did]`, Phases 1a/1b/1c never waste slots closing them and Rule 4 matches `stage-4.md` identically.
2. **Dynamic `fix_by` & Withdrawn Exclusion:**
   - Compute `fb = compute_fix_by(exp.opened_day, advisories[aid].severity)` dynamically in Step 1b (reflecting any severity amendment).
   - `state.advisories_covering(eco, pkg, vk)` excludes withdrawn advisories (`adv.withdrawn_day is None`).
3. **Zero-Lookahead Bayesian Team Operational Reliability (`team_rel[tid]`):**
   - Strictly inferred from past accepted plans `state.plans` on `[max(0, day - 4), day - 1]` vs. current observed deployment versions `dep.packages` (zero hidden information, zero lookahead!).
   - For each past planned day `pday` and deployment `did` in `state.plans[pday]["upgrades"]`, mark upgrade `(did, pkey -> tvk)` as **confirmed** iff `cvk is None or cvk >= tvk`. Group by `(team_id, pday)` into `[confirmed_deps, unconfirmed_deps]` (a deployment counts as confirmed on `pday` if *any* of its planned upgrades on `pday` took effect).
   - For each eligible team `tid`:
     - If no recent planned days in `[day - 4, day - 1]`, or if its most recent planned day had `confirmed_deps > 0`: `team_rel[tid] = 0.90` (healthy).
     - Otherwise walk backwards through consecutive 0-confirmed planned days, summing `streak_unconf_deps` and finding `span = day - oldest_miss_day`:
       ```python
       prior_down = 0.25 if span <= 3 else 0.05
       lik_healthy = 0.18 ** min(streak_unconf_deps, 8)
       post_down = prior_down / (prior_down + (1.0 - prior_down) * lik_healthy)
       team_rel[tid] = (1.0 - post_down) * 0.90 + post_down * 0.08
       ```
   - **Why this works so well on `interrupted` without hurting other profiles:** Under normal `10%` independent upgrade failures, a multi-deployment team almost always confirms at least one deployment on its most recent planned day (`team_rel = 0.90`). When a team enters a multi-day outage, consecutive 0-confirmed deployments drive `post_down → 1`, redirecting scarce slots to healthy teams — while free shared-slot piggybacking (Phase 1a / Phase 2a) acts as a **zero-slot liveness probe** that immediately detects recovery the day the team resumes!
4. **Zero-Lookahead Bayesian Pending-Late-Scan Retry Discount (`dep_pkg_mult[(did, pkey)]`):**
   - When a healthy team (`team_rel[tid] >= 0.50`) has `m >= 1` unconfirmed planned attempts for `(did, pkey)` in `[max(0, day - 14), day - 1]` AND `dep.last_scan_day < pday` (no scan dated `>= pday` has arrived yet — meaning the upgrade may already have succeeded and its scan is simply delayed in transit!):
     ```python
     delta = day - first_pday  # < 14
     p_still_pending = 0.90 * 0.08 * ((14.0 - delta) / 14.0)
     p_all_failed = 0.10 ** m
     dep_pkg_mult[(did, pkey)] = max(0.05, p_all_failed / (p_all_failed + p_still_pending))
     ```
   - Multiplies `exposure_score`, `bundle_net` regression penalty, and `pro_score` by `team_rel[tid] * dep_pkg_mult.get((did, pkey), 1.0)`.
   - Automatically snaps back to `1.0` the moment a scan dated `>= pday` arrives (proving failure) or `delta >= 14` (past the 14-day late-scan window).
   - If a team is suspected down (`team_rel < 0.50`), `dep_pkg_mult` is skipped (`1.0`) to avoid double-discounting.
   - **Determinism:** Iterate `sorted({dep.team_id for dep, _ in eligible})` and `sorted(unconf_attempts)` so floating-point results remain 100% deterministic across `PYTHONHASHSEED` values.

### 5.2 Empirical Benchmarks & Verification (`world_4.py`)

Benchmarked the exact Stage 4 planner (`compute_plan_stage4_exact`: frozen Stage 3 `planner.py` core + the 4 Stage 4 additions above) directly against `world_4.py` (`stage=4`) across all 4 profiles × 5 seeds (`42, 7, 13, 99, 2026`), plus all 4 `largest()` (300 deployments, 180 days) stress runs. Every audited quarter (`world_4.audit(w, days="all")` on seed 42 of all 4 profiles) and all 4 `largest()` runs (`world_4.audit(w)`) passed **100% CLEAN** with zero contract, Rule 1–5, `as_of`, or `known` violations.

**5-Seed Quarter Scores vs. Stage 4 Starting Policy (`100 * (start_loss - loss) / start_loss`, seeds `42, 7, 13, 99, 2026`):**

| Profile | `s3_base` (no reliability/late signals) | **`s4_both` (full Stage 4 planner)** | Delta vs. `s3_base` |
|---|---|---|---|
| `standard` | `65.5, 66.3, 66.4, 51.0, 50.8` — mean **`60.00`** | `67.3, 67.6, 70.0, 53.4, 56.3` — mean **`62.95`** | **`+2.95`** (wins 5/5 seeds) |
| `shared` | `74.2, 76.4, 79.0, 60.4, 69.4` — mean **`71.87`** | `75.6, 77.1, 79.8, 62.8, 72.2` — mean **`73.50`** | **`+1.63`** (wins 5/5 seeds) |
| `staggered` | `72.7, 76.0, 79.7, 62.5, 70.3` — mean **`72.25`** | `74.6, 77.1, 81.2, 63.5, 72.5` — mean **`73.78`** | **`+1.53`** (wins 5/5 seeds) |
| `interrupted` | `69.7, 73.3, 77.2, 55.4, 62.3` — mean **`67.58`** | `73.9, 75.6, 78.8, 57.8, 67.3` — mean **`70.68`** | **`+3.10`** (wins 5/5 seeds) |

- **Additive Ablation on `interrupted` (5-seed means):** `s3_base` (`67.58`) → `s4_team` only (`70.7, 74.9, 78.3, 56.9, 65.7`, mean **`69.31`**, `+1.73`) and `s4_late` only (`70.3, 74.2, 78.1, 57.0, 66.8`, mean **`69.30`**, `+1.72`) → **`s4_both` (`70.68`, `+3.10`)**. Zero regressions on any of the 20/20 profile-seed pairs!

**`largest()` Stress Suite (300 deployments, 180 days, seed `42`, `world_4.audit()` 100% CLEAN):**

| Profile | Starting Policy Loss | `s4_both` Loss | Score | `/plans` Latency (`avg / p95 / max`) | `world_4.audit()` |
|---|---|---|---|---|---|
| `largest(standard)` | `1,606,121,747` | `468,988,955` | **`70.8`** | `289.0 / 685.0 / 1261.6 ms`* | **CLEAN** |
| `largest(shared)` | `2,047,126,401` | `561,395,255` | **`72.6`** | `292.2 / 1002.2 / 1373.5 ms`* | **CLEAN** |
| `largest(staggered)` | `1,968,707,039` | `457,622,970` | **`76.8`** | `288.8 / 793.3 / 1223.8 ms`* | **CLEAN** |
| `largest(interrupted)` | `2,184,362,394` | `625,839,889` | **`71.3`** | **`119.6 / 309.1 / 392.9 ms`** (unloaded) | **CLEAN** |

*\*`standard`/`shared`/`staggered` `largest()` timings were collected under 8-way full-CPU parallel saturation; unloaded (`largest(interrupted)`), `/plans` runs at `119.6 ms` avg / `309.1 ms` p95 / `392.9 ms` peak — comfortably inside the `1.0 s` planning latency budget.*

- **Cross-Process Determinism Proof (`interrupted`, seed `42`):** Identical across separate Python processes with `PYTHONHASHSEED=1` vs. `PYTHONHASHSEED=999` — loss `134,176,657`, plan-history SHA-256 `df84d691dbb1f4f5c32b12a47303950ef0710b081ea03a614f37d596511da79b` (**bit-identical**).
- **Bitemporal Engine & Export Sizing (90-day `interrupted` quarter):** `changed_pkeys` delta optimization in `_rebuild_deployment` verified 100% identical across all 60 deployments with `2.2x` speedup (`94.2 ms -> 42.1 ms`). The prototype export before D2 was `2.03 MiB` (`4,113` scans, `474` revisions, `1,101` acceptances, `89` watermarks), with JSON serialization at `234.0 ms`. The revised export size and load time await the Stage 4 gates.

---

## 6. Crash-Safe Persistence & Multi-Version Upgrades (`app/storage.py`, `app/state.py`)

### 6.1 WAL & Snapshot Mechanics

- **`storage.py` unchanged:** Continues atomic generation-based `snapshot-<gen>.json` + CRC32-framed `fsync` `wal-<gen>.log` + `CURRENT` swap with 16 MiB compaction threshold and torn-tail truncation on recovery.
- **New/updated WAL records:**
  - `{"op": "amendment", "advisory_id": aid, "day": day, "ranges": raw_ranges_or_none, "severity": sev_or_none, "idem": ...}`
  - `{"op": "withdrawal", "advisory_id": aid, "day": day, "idem": ...}`
  - `{"op": "exploited", "advisory_id": aid, "day": day, "since": effective_since, "idem": ...}` (backwards-compatible with older records lacking `"since"` by falling back to `rec["day"]`)
  - `{"op": "acceptance", "deployment_id": did, "advisory_id": aid, "day": day, "until": until, "idem": ...}`
- **Deterministic `seq` Replay (Zero `seq` Bloat in WAL):**
  - `apply_wal_record()` invokes `_advance_clock(day)` for every accepted mutating op (`release`, `yank`, `freeze`, `advisory`, `amendment`, `withdrawal`, `exploited`, `scan`, `change`, `acceptance`, `plan`, `token`), and NEVER for `op == "idempotency_only"`. `op == "reset"` resets `next_seq = 1`, `day_watermarks = []`, `event_days = []`, `min_as_of = min_known = min_scan_day = base_day = 0`.
  - Because snapshots persist `next_seq`, `day_watermarks` and `event_days`, replaying WAL records in commit order reproduces the same sequence values, watermarks and request days after `SIGKILL`.

### 6.2 Stage 4 Export Format (v4) & Multi-Version `POST /_test/import`

- **F1 (R1):** Frozen `stage-3/app/state.py:890–911` checks each intersecting scan segment using `adv.parsed_ranges`. Both the open and closed v3 loaders use it (`state.py:1472–1474,1547–1549`). That input is historically valid within v3 because its advisories have no revisions. In a migrated v4 state, passing current ranges would reject genuine historical intervals after an amendment. Snapshot startup calls the state loader before reading any WAL entries (`stage-3/app/storage.py:59–78`), so replay cannot recover from a rejected baseline.
- **F2 (R2):** With `next_seq=8`, either `(6,5)` or `(6,7)` passes bounds and monotonicity by itself. Moving the first day-6 watermark to sequence 7 admits a day-5 scan at sequence 6 into `(as_of=5, known=5)`, violating the first-higher-day rule (`spec/stage-4.md:74–78`; reviewer probe in #23 comment `80516f6d-e178-4be1-998f-2419fb0d05f4`).
- **F3 (R3):** Frozen v3 accepts a 64-character non-ASCII string into `hmac.compare_digest` after testing type and length alone. The reviewer observed `TypeError` in the loader. The HTTP import handler catches `ValidationError` (`stage-3/app/state.py:2288–2319`, `stage-3/app/main.py:161–171`). Existing tests change valid ASCII digest text or recompute a checksum over malformed state (`stage-3/tests/test_stage3_upgrade.py:179–213`).
- **Export Envelope (`GET /_test/export`):**
  ```json
  {
    "format": "exposure-stage-4-export",
    "version": 4,
    "checksum": "<64-hex sha256('exposure-stage-4-export-v4:' + canonical_json(state))>",
    "state": { ... }
  }
  ```
- **Stage 4 `state` schema (exact 20 keys):**
  - `initialized`, `highest_accepted_day`, `min_as_of`, `min_known`, `min_scan_day`, `base_day`, `next_seq`, `day_watermarks` (`[{"day", "seq"}, ...]`), `event_days` (`[day, ...]`), `teams`, `deployments`, `tokens`, `ever_used_tokens`, `releases`, `yanks`, `freezes`, `advisories`, `acceptances` (`[{"deployment_id", "advisory_id", "from", "until", "seq"}, ...]`), `plans`, `idempotency`.
  - **Per-deployment fields in v4:** `deployment_id`, `team_id`, `criticality`, `windows`, `packages`, `last_scan_day`, `settings_history` (`[{"day", "seq", "criticality", "windows"}, ...]`), `base_scan_history` (`[{"day", "last_scan_day", "packages"}, ...]`), `scans` (`[{"day", "seq", "packages"}, ...]`), `base_open` (`[{"advisory_id", "opened_day", "active_from"}, ...]`), `base_closed` (`[{"advisory_id", "opened_day", "active_from", "closed_day"}, ...]`).
  - **Per-advisory fields in v4:** `advisory_id`, `ecosystem`, `package`, `ranges`, `severity`, `likelihood`, `published_day`, `exploited_day`, `amended_day`, `withdrawn_day`, `exploited_known_seq`, `withdrawn_seq`, `revisions` (`[{"day", "seq", "ranges", "severity"}, ...]`).
  - **Uninitialized (`initialized: false`):** exact 20 keys with `highest_accepted_day: 0`, `min_as_of: 0`, `min_known: 0`, `min_scan_day: 0`, `base_day: 0`, `next_seq: 1`, `tokens: null`, `plans: {}`, and all 11 list collections `[]`.
  - **Derived state on v4 load:** `current_intervals` and `open_exposures` are reconstructed deterministically via `_rebuild_deployment(did)` for every deployment (guaranteeing exported exposures can never drift from scans/revisions!).

- **Strict Multi-Version `POST /_test/import` (Atomic Replace-on-Success, `422` Reject-with-Unchanged-State on Any Failure):**
  - **D3 (recommended, R3) / U5, validate checksum syntax before dispatch.** In the Stage 4 envelope reader, require a string of exactly 64 ASCII lowercase hexadecimal characters for all four accepted format/version pairs. Reject malformed text with `ValidationError` before calling any format-specific loader or comparing digests. Use constant-time comparison against the existing digest for the selected format. This retains the digest representation produced by frozen exporters (`stage-3/app/state.py:2280–2319`) and uses the atomic `422 validation_failed` response in `stage-3/app/main.py:161–171`.
  1. **Native Stage 4 (`format == "exposure-stage-4-export"`, `version == 4`, prefix `"exposure-stage-4-export-v4:"`):**
     - Exact 20 state keys and strict invariants:
       - `0 <= min_as_of <= base_day <= highest_accepted_day`, `min_known == base_day`, `min_scan_day == base_day`, `next_seq >= 1`.
       - **U4 (R2), validate the first crossing from accepted request days.** Require `event_days` to contain exactly `next_seq - 1` strict integers in `[base_day, highest_accepted_day]`. Walk in sequence order starting at `base_day`. On every day that exceeds the running maximum, collect `(day, seq)` and advance the maximum. Require the collected list and final maximum to equal `day_watermarks` and `highest_accepted_day`. Each submitted watermark is an object with exactly `day` and `seq`, both strict integers. Where state carries a positive sequence and its request day (scans, settings changes, advisory publications/amendments/withdrawals, acceptances), require that day to agree with the sequence's `event_days` entry. For retroactive exploit flags compare the effective `since` as a lower bound on the recorded request day. Reconstruct only after validation. A legacy import starts at its anchor with an empty timeline. Idempotent replays and refusals preserve the timeline, and concurrent accepted events append in commit order.
       - Every advisory's `revisions` is non-empty with `revisions[0].day == published_day`: if `published_day < base_day`, `revisions[0].seq` MUST be `0`; if `published_day == base_day`, `revisions[0].seq` may be `0` (imported) or `1 <= seq < next_seq` (published post-import on `base_day`); if `published_day > base_day`, `1 <= revisions[0].seq < next_seq`. Every subsequent amendment `revisions[k]` (`k >= 1`) MUST have `max(base_day, revisions[k-1].day) <= revisions[k].day <= highest_accepted_day` and `revisions[k-1].seq < revisions[k].seq < next_seq`. Validate ranges/severity on every revision; `revisions[-1]` matches current `ranges`/`severity`; `amended_day` equals `revisions[-1].day` iff `len(revisions) > 1` else `None`; `withdrawn_day is None` iff `withdrawn_seq is None` (otherwise `max(base_day, revisions[-1].day) <= withdrawn_day <= highest_accepted_day`, `revisions[-1].seq < withdrawn_seq < next_seq`); `exploited_day is None` iff `exploited_known_seq is None` (otherwise `published_day <= exploited_day <= highest_accepted_day` and `0 <= exploited_known_seq < next_seq`, with `exploited_known_seq == 0` allowed only when `exploited_day <= base_day`).
       - Every deployment's `base_scan_history` satisfies Stage 3's exact `scan_history` invariants on `[min_as_of, base_day]`; every post-baseline `scan` satisfies `min_scan_day <= day <= highest_accepted_day`, `1 <= seq < next_seq`, valid released packages with no duplicates; `dep.packages` and `dep.last_scan_day` match the max-`(day, seq)` / max-`day` across `base_scan_history` + `scans`.
       - Every `settings_history` entry has valid criticality/windows, non-decreasing `(day, seq)`, `settings_history[-1]` matches `(dep.criticality, dep.windows)`.
       - **U1 (R1), validate sequence-zero history.** Keep the Stage 3 interval bounds, reference and disjointness checks (`stage-3/app/state.py:1424–1437,1457–1468,1511–1538,1560–1572`). Check coverage over each intersecting segment of `base_scan_history` for `[active_from, closed_day)` in `base_closed` and `[active_from, base_day + 1)` in `base_open`. Each baseline interval must reference an advisory with a sequence-zero publication and use the ranges in that publication revision. Derive the set of open baseline pairs from the final sequence-zero scan and those same publications, and require it to match `base_open`, carrying forward the coverage invariant in `stage-3/app/state.py:876–887,1486`. An empty baseline scan has no open pairs. Current advisory fields, withdrawal markers and positive-sequence scans or revisions are inputs to replay. Keep the frozen v3 loader as the entry point for actual v3 imports. The existing revision history already carries the publication ranges, so this check needs no new persisted field.
       - Every acceptance references a valid `deployment_id` and `advisory_id` (valid IDs; note `advisory_id` must exist in `st.advisories`), `base_day <= from <= until`, `from <= highest_accepted_day`, `1 <= seq < next_seq`.
       - **U2 (R1), reconstruct after validation.** Once the baseline and post-baseline inputs validate, seed `_rebuild_deployment(did)` with `base_open` and `base_closed` and replay positive-sequence events as in §3.3. Use this state load for both native v4 import and startup from a compacted v4 snapshot. Preserve historical view results, interval identity (`opened_day` and `active_from`), current coverage, watermarks and idempotency across repeated loads of the same state. Each import builds a separate candidate under the existing mutation lock and publishes it only after durable snapshot replacement (`stage-3/app/main.py:161–171`; `stage-3/app/storage.py:140–184`). The old service remains the producer of v3 exports during the upgrade.
  2. **Stage 3 Upgrade (`format == "exposure-stage-3-export"`, `version == 3`, prefix `"exposure-stage-3-export-v3:"`):**
     - Run frozen Stage 3's exact 15-key validation (`from_stage3_state_dict`, zero drift!), then initialize Stage 4 fields:
       - `min_as_of = s3.min_as_of` (preserves full Stage 3 `as_of` history!).
       - `min_known = min_scan_day = base_day = highest_day` (enforcing `stage-4.md` "Upgrades": scans `< highest_day` → `409 stale_time`, `known < highest_day` → `422 validation_failed`).
       - `next_seq = 1`, `day_watermarks = []`, `event_days = []`, `acceptances = {}`.
       - Every advisory gets `amended_day = None`, `withdrawn_day = None`, `withdrawn_seq = None`, `exploited_known_seq = 0 if adv.exploited_day is not None else None`, `revisions = [(adv.published_day, 0, adv.parsed_ranges, adv.severity)]`, `raw_revisions = [adv.ranges]`.
       - Every deployment gets `settings_history = [(d, 0, c, list(w)) for d, c, w in s3_dep.settings_history]`, `base_scan_history = list(s3_dep.scan_history)`, `scans = []`, `base_open = [(aid, e.opened_day, e.active_from) for aid, e in sorted(s3_open.items())]`, `base_closed = [(c.advisory_id, c.opened_day, c.active_from, c.closed_day) for c in s3_closed]`, and `current_intervals` rebuilt cleanly.
       - **Verbatim idempotency preservation:** every imported `idempotency` entry is preserved byte-for-byte untouched!
  3. **Stage 2 (`v2`) & Stage 1 (`v1`) Compatibility:**
     - Retain frozen Stage 3's `from_stage2_state_dict` and `from_stage1_state_dict`, wrapping into Stage 4 with `min_as_of = min_known = min_scan_day = base_day = highest_day`, `next_seq = 1`, `day_watermarks = []`, `event_days = []`, and verbatim idempotency preservation.
  4. **Persistence:** Validate completely in memory, then call `write_snapshot_generation(new_state)` before mutating `ctx.state` (atomic on `422` and `SIGKILL`).

---

## 7. Operations Dashboard, Containerization & Comprehensive Verification Plan

### 7.1 Dashboard & Container

- **`app/dashboard.py`:** Carried over verbatim from frozen Stage 3/2. `"accepted_until"` on `GET /exposures` is strictly additive, `overdue` already reflects acceptance, all 12 `data-testid`s and Playwright invariants remain intact, zero outbound requests.
- **`stage-4/Dockerfile` & `stage-4/RUN.md`:** Same single-worker Uvicorn container (`python:3.12-slim`, `DATA_DIR=/data`, `PORT=8080`), documented with `exposure-stage-4` build/run/health/dashboard commands.

### 7.2 Verification & Testing Matrix

Code Author copies the Stage 3 implementation into `stage-4/` on `exposure-stage-4`, retaining the tracked plan. The Stage 1–3 directories must match the frozen base. Update the copied upgrade tests for `exposure-stage-4-export` v4 while preserving the legacy import cases. Update any copied stale-time test that assumes scans become stale immediately below `highest_accepted_day`. Run the local suites and commit the implementation to `exposure-stage-4` under D4. The verification matrix is:

1. **Amendments, Withdrawals & Late Exploits Suite (`tests/test_stage4_advisories.py`):**
   - `POST /advisories/{id}/amendments`: `ranges`-only, `severity`-only, both, neither (`422`), `ranges: null`/`severity: null` (`422`), invalid range in advisory ecosystem (`422`), unknown `advisory_id` returns `404` BEFORE body `422`, `stale_time` (`409`, cached), `withdrawn` (`409`, cached), multiple amendments (including same day), widening opens exposures at `opened_day = day`, narrowing closes exposures at `closed_day = day`, severity change dynamically moves `fix_by` on current day while preserving historical `fix_by` at `as_of < amend_day`, `amended_day` updated and `withdrawn_day` null.
   - `POST /advisories/{id}/withdrawal`: `404` before `422`, extra keys `422`, `stale_time` `409`, second withdrawal `409 withdrawn`, amending/flagging withdrawn advisory `409 withdrawn`, closes all open exposures on withdrawal day, `amended_day` untouched by withdrawal, `as_of < withdrawn_day` still shows exposure.
   - `POST /advisories/{id}/exploited`: `since` omitted vs `since == day` (same key → `409 idempotency_key_reuse`), `since: null` / `since < 0` / `since > day` → `422`, `since < published_day` → `409 before_publication` (cached), `withdrawn` checked before `already_exploited` and `before_publication`, `exploited` flips at `as_of >= since` without `known` and hides when `known < flag_day`.
2. **Bitemporal Late Scans & `as_of`/`known` Suite (`tests/test_stage4_bitemporal.py`):**
   - Late scan within 14 days (`day == highest - 14` succeeds, `day == highest - 15` → `409 stale_time`, cached).
   - Late scan never lowers `highest_accepted_day`; **`POST /scans` `200` response returns current `packages` and `last_scan_day`** (not the late scan's older values when a newer scan already exists!).
   - Late scan inserts into historical window only until the next later scan; rewrites `opened_day`, `closed_day`, `version`, `via`, `fix_by` for `as_of` without `known`, while `known < received_day` returns pre-late-scan truth!
   - **U6 (R5), two arrival orders for scans dated day 5.** Use a first scan that exposes a package and a second scan that clears the exposure. If both scans arrive before the first accepted day-6 request, `GET /exposures` and `GET /summary` at `(as_of=5, known=5)` reflect the cleared exposure. If the first accepted day-6 request arrives between the two scans, the same reads reflect the first scan's exposure despite the later accepted day-5 scan. In both cases `as_of=5` without `known` reflects the cleared exposure. Successful idempotent retries and a v4 reload preserve the same visibility.
   - `known` validation & §4 ordering: `known` without `as_of` → `422`, `known < as_of` → `422`, `known > highest_accepted_day` → `422`, duplicate/malformed `known` → `422`, `GET /exposures?deployment_id=unknown&as_of=5&known=4` → `422` (not `404`), `GET /summary?as_of=5&known=4` as `team` → `403` (not `422`), `GET /deployments/{id}?as_of=d` moment-ordered.
3. **Accepted Risk Suite (`tests/test_stage4_acceptances.py`):**
   - `POST /acceptances`: exact keys (`"from"` rejected `422`), `until < day` → `422`, `stale_time` (`409`, cached) before `404 not_found` (unknown dep or other team's dep, cached) before `409 not_exposed` (unknown/withdrawn/unexposed advisory, cached), `201` returns `"from": day`.
   - Overlapping acceptances → `accepted_until` is max covering `until`; after `until`, `accepted_until` reverts to `null`, `overdue` and `risk` restore.
   - While accepted: `overdue: false`, `risk` contribution `0`, `open_exposures` and `exploited_open` still count it, `as_of < from` shows unaccepted, `known` before acceptance hides it, Rule 4 ignores it on `plan_day`.
4. **Stage 4 Planner & `world_4` Suite (`tests/test_stage4_planner.py`):**
   - Accepted exposure ignored by Rule 4; withdrawn advisory ignored; amended severity updates urgency; Bayesian team-outage diversion + zero-slot liveness recovery; Bayesian late-scan retry discount; cross-process `PYTHONHASHSEED` determinism.
   - Full `world_4.py` multi-seed × 4-profile (`standard`, `shared`, `staggered`, `interrupted`) + `largest()` runs with `world_4.audit(w, days="all")` 100% clean and slowest `/plans` well under `1.0 s`.
5. **Stage 3 → Stage 4 Upgrade, SIGKILL & Concurrency Suites (`tests/test_stage4_upgrade.py`, `tests/test_durability.py`, `tests/test_concurrency.py`):**
   - Live frozen `stage-3/` container → `GET /_test/export` → `stage-4/` `POST /_test/import`: verifies continuation + `world_4.audit`, `min_as_of` preserved (`as_of < imported_max_day` works if within Stage 3's `min_as_of`), `known < imported_max_day` → `422`, `known == imported_max_day` → `200`, scan `< imported_max_day` → `409 stale_time`, verbatim replay of pre-export Stage 3 responses (no `amended_day`/`withdrawn_day` on pre-export `POST /advisories`), Stage 4 export/import round-trip preserving all bitemporal `known`/`as_of` state and `min_known`/`min_scan_day`, and atomic `422` rejection on tampered checksums/watermarks/revisions/scans/acceptances.
   - **U3 (R1), upgrade, round-trip and restart acceptance.** Start from a genuine v3 export at day 5 with advisory A covering `plain/lib` below `2.0.0`, one deployment running `1.0.0` with an open interval from day 0, and a second deployment whose interval closed on day 3 after it stopped running that version. Amend A on day 6 to cover `2.0.0` and higher. The pre-amendment exposure is visible at `(as_of=5, known=5)` and absent on day 6. The second deployment is exposed on day 2 and absent on day 3. Historical views preserve the original opening day and deadline, and a later scan reporting `2.0.0` opens an interval at that scan's day. Repeat the historical coverage checks after withdrawal and exercise a same-day amendment at the imported anchor to verify sequence-zero ordering. Compare responses before and after v4 re-import and after restart from a compacted snapshot containing the accepted changes, with an empty generation WAL. A valid v4 checksum over an interval whose baseline package is outside the publication ranges must still yield atomic `422`, including on retry, with the previously loaded state intact. Empty baseline collections from reset must also survive export and reload. Stage 4 service results for these cases are pending implementation.
   - **U4 acceptance (R2).** Export a live v4 state in which a day-6 revision at sequence 5 first crosses day 5, a day-5 scan arrives at sequence 6, and another day-6 request is accepted at sequence 7. The untouched export re-imports and preserves the exclusion of that scan at `(5,5)`. Move the day-6 watermark from `(6,5)` to `(6,7)` in the exported state and recompute its v4 checksum. Import must return `422 validation_failed`. Compare the target's exported state and `(5,5)` results before and after rejection. Also verify that a first day advance by a plan request survives v4 re-import and a normal compacted restart, which must preserve the cutoff and request-day sequence.
   - **U5 acceptance (R3).** For each of v1, v2, v3 and v4, a genuine envelope still imports successfully. Retain that envelope's format and state and substitute checksum inputs including a 64-character non-ASCII string, a 64-character ASCII non-hex string, the wrong length and a non-string. Each input yields `422 validation_failed`. The target's export and durable state across restart match their pre-request values, including after a repeated rejection. These are planned service checks. The reviewer observed the frozen v3 loader failure directly and could not run the HTTP probe because Starlette was unavailable in the harness environment.
   - `SIGKILL` recovery mid-quarter verifying bitemporal `(as_of, known)` reads and `day_watermarks` match pre-kill state 100%, plus 50-in-flight concurrent mixed read/write/amend/late-scan/accept/plan/`(as_of, known)` requests.
6. **Regression & Official Harness Gates (sequential, never parallel):**
   - All Stage 1, Stage 2, Stage 3, Stage 4, and Playwright Dashboard suites pass against `stage-4/`.
   - **D4 gate routing (R4).** Before each gate, Delivery Manager verifies both worktrees and confirms `stage-1/` through `stage-3/` match `fc11583c06f5c7b5cffa74dc06ecab6a1cd52a5a`. Delivery Manager temporarily detaches the canonical `result` worktree at the exact committed candidate. Code Author runs the host gate first, and Code Reviewer independently runs the isolated gate at the same revision. Use fresh output directories and verify that each `report.json` records the candidate revision. Delivery Manager restores canonical `result` to `main` after each harness stops and the worktree is clean. The `main` ref stays at the frozen base, and the reviewed branch and commit go to the owner for integration. Gate execution and both report receipts await implementation.
   - Host check: `python -m harness run --track exposure --repo <workspace>/dark-factory/band-work/result --stage 4 --out <workspace>/dark-factory/band-work/checks/s4-01`
   - Final isolated check (no outbound network, 2 vCPU, 3 GiB, verifies Stage 3 → Stage 4 upgrade + `stage_1`–`stage_4` suites + Playwright dashboard): `python -m harness run --track exposure --repo <workspace>/dark-factory/band-work/result --stage 4 --mode isolated --out <workspace>/dark-factory/band-work/checks/s4-final`
