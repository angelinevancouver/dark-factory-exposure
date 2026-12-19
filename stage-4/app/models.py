"""Core domain models, Stage 2 version algebras, and Stage 3 history helpers."""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field
from typing import Any

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
ECOSYSTEM_SET = frozenset(ECOSYSTEMS)
LONGEST_VERSION = 64

_NUM_RE = re.compile(r"\A(?:0|[1-9][0-9]{0,8})\Z", re.ASCII)
_PLAIN_RE = re.compile(
    r"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z",
    re.ASCII,
)
_WREN_RE = re.compile(
    r"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z",
    re.ASCII,
)
_HERON_RE = re.compile(
    r"\A(?:(0|[1-9][0-9]{0,8})!)?"
    r"((?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,4})"
    r"(?:(a|b|rc)(0|[1-9][0-9]{0,8})|\.(post|dev)(0|[1-9][0-9]{0,8}))?\Z",
    re.ASCII,
)
_HERON_RANK = {"dev": -4, "a": -3, "b": -2, "rc": -1, None: 0, "post": 1}

_CRANE_RE = re.compile(
    r"\A(?:(0|[1-9][0-9]{0,8}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?\Z",
    re.ASCII,
)
_CRANE_TEN_DIGITS_RE = re.compile(r"[0-9]{10}", re.ASCII)
_CRANE_RUNS_RE = re.compile(r"([^0-9]*)([0-9]*)", re.ASCII)
_CRANE_END = ((0,), 0)
_CRANE_CHAR_WEIGHT: dict[str, int] = {"~": -1, ".": 300, "+": 301}

PACKAGE_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z", re.ASCII)
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z", re.ASCII)
LIMIT_RE = re.compile(r"\A[1-9][0-9]{0,2}\Z", re.ASCII)
AS_OF_RE = re.compile(r"\A(?:0|[1-9][0-9]*)\Z", re.ASCII)


def is_strict_int(value: Any) -> bool:
    """Return True iff value is an exact Python int (rejects bool, float, str, None)."""
    return type(value) is int


def _parse_plain(text: str) -> tuple[int, int, int]:
    m = _PLAIN_RE.match(text)
    if m is None:
        raise ValueError(f"invalid plain version: {text!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _parse_wren(text: str) -> tuple[Any, ...]:
    m = _WREN_RE.match(text)
    if m is None:
        raise ValueError(f"invalid wren version: {text!r}")
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    pre = m.group(4)
    if pre is None:
        return (core, 1, ())
    ids: list[tuple[int, Any]] = []
    for ident in pre.split("."):
        if ident.isdigit():
            if _NUM_RE.match(ident) is None:
                raise ValueError(f"invalid numeric pre-release in wren version: {text!r}")
            # Spec stage 2: numeric identifier is newer than alphanumeric identifier.
            ids.append((1, int(ident)))
        else:
            ids.append((0, ident))
    return (core, 0, tuple(ids))


def _parse_heron(text: str) -> tuple[Any, ...]:
    m = _HERON_RE.match(text)
    if m is None:
        raise ValueError(f"invalid heron version: {text!r}")
    epoch, release, pre, pre_n, other, other_n = m.groups()
    nums = [int(n) for n in release.split(".")]
    while nums and nums[-1] == 0:
        nums.pop()
    kind, suffix_n = (pre, pre_n) if pre is not None else (other, other_n)
    return (int(epoch or 0), tuple(nums), _HERON_RANK[kind], int(suffix_n or 0))


def _crane_part(part: str) -> tuple[Any, ...]:
    runs = [
        (
            tuple(_CRANE_CHAR_WEIGHT.get(c, ord(c)) for c in letters) + (0,),
            int(digits or 0),
        )
        for letters, digits in _CRANE_RUNS_RE.findall(part)
        if letters or digits
    ]
    return (*runs, _CRANE_END)


def _parse_crane(text: str) -> tuple[Any, ...]:
    m = _CRANE_RE.match(text)
    if m is None or _CRANE_TEN_DIGITS_RE.search(text) is not None:
        raise ValueError(f"invalid crane version: {text!r}")
    epoch, upstream, revision = m.groups()
    return (int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0"))


_PARSERS = {
    "plain": _parse_plain,
    "wren": _parse_wren,
    "heron": _parse_heron,
    "crane": _parse_crane,
}


@functools.lru_cache(maxsize=65536)
def parse_version(ecosystem: str, text: str) -> tuple[Any, ...]:
    """Parse a version in `ecosystem` into a canonical totally-ordered tuple, or raise ValueError."""
    if (
        ecosystem not in _PARSERS
        or not isinstance(text, str)
        or not (1 <= len(text) <= LONGEST_VERSION)
        or not text.isascii()
    ):
        raise ValueError(f"invalid {ecosystem!r} version: {text!r}")
    return _PARSERS[ecosystem](text)


def is_valid_ecosystem(value: Any) -> bool:
    return isinstance(value, str) and value in ECOSYSTEM_SET


def is_valid_version(ecosystem: str, value: Any) -> bool:
    if not isinstance(ecosystem, str) or not isinstance(value, str):
        return False
    try:
        parse_version(ecosystem, value)
        return True
    except ValueError:
        return False


def is_valid_package(value: Any) -> bool:
    return isinstance(value, str) and PACKAGE_RE.match(value) is not None


def is_valid_id(value: Any) -> bool:
    return isinstance(value, str) and ID_RE.match(value) is not None


def plan_slot_cost(upgrades: list[dict[str, str]]) -> int:
    """Exact Stage 2/3 slot cost: plain upgrades cost 1 each; non-plain share per (eco, pkg, canonical_ver)."""
    grouped = {
        (u["ecosystem"], u["package"], parse_version(u["ecosystem"], u["version"]))
        for u in upgrades
        if u["ecosystem"] != "plain"
    }
    return len(grouped) + sum(1 for u in upgrades if u["ecosystem"] == "plain")


@dataclass(frozen=True, slots=True)
class ParsedRange:
    introduced: tuple[Any, ...] | None
    fixed: tuple[Any, ...] | None


def parse_range_dict(ecosystem: str, raw: dict[str, str | None]) -> ParsedRange:
    intro = (
        parse_version(ecosystem, raw["introduced"])
        if raw["introduced"] is not None
        else None
    )
    fix = parse_version(ecosystem, raw["fixed"]) if raw["fixed"] is not None else None
    return ParsedRange(introduced=intro, fixed=fix)


def version_in_range(v_key: tuple[Any, ...], r: ParsedRange) -> bool:
    return (r.introduced is None or v_key >= r.introduced) and (
        r.fixed is None or v_key < r.fixed
    )


def version_in_ranges(
    v_key: tuple[Any, ...],
    ranges: tuple[ParsedRange, ...],
) -> bool:
    for r in ranges:
        if (r.introduced is None or v_key >= r.introduced) and (
            r.fixed is None or v_key < r.fixed
        ):
            return True
    return False


def compute_fix_by(opened_day: int, severity: int) -> int:
    """Compute immutable fix-by day from severity band (spec §9)."""
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def compute_weight(
    criticality: int,
    severity: int,
    exploited_day: int | None,
    fix_by: int,
    day: int,
) -> int:
    """Exact integer exposure weight on `day` (spec §11)."""
    exp_mult = 10 if (exploited_day is not None and exploited_day <= day) else 1
    od_mult = 5 if day > fix_by else 1
    return criticality * severity * exp_mult * od_mult


def windows_bitmask(windows: list[int]) -> int:
    mask = 0
    for w in windows:
        mask |= 1 << w
    return mask


def _find_history_entry(history: list[tuple[Any, ...]], as_of: int) -> tuple[Any, ...]:
    """Binary search rightmost entry with entry[0] <= as_of in non-empty strictly-increasing history."""
    lo = 0
    hi = len(history)
    while lo < hi:
        mid = (lo + hi) // 2
        if history[mid][0] <= as_of:
            lo = mid + 1
        else:
            hi = mid
    return history[lo - 1]


@dataclass(frozen=True, slots=True)
class CallerIdentity:
    caller_id: str
    role: str
    team_id: str | None = None


@dataclass(slots=True)
class Team:
    team_id: str


@dataclass(slots=True)
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    wmask: int
    packages: dict[tuple[str, str], str] = field(default_factory=dict)
    last_scan_day: int | None = None
    settings_history: list[tuple[int, int, int, list[int]]] = field(default_factory=list)
    base_scan_history: list[tuple[int, int | None, dict[tuple[str, str], str]]] = field(
        default_factory=list
    )

    scans: list[tuple[int, int, dict[tuple[str, str], str]]] = field(default_factory=list)
    base_open: list[ExposureInterval] = field(default_factory=list)
    base_closed: list[ExposureInterval] = field(default_factory=list)
    current_intervals: list[ExposureInterval] = field(default_factory=list)
    active_intervals: dict[str, ExposureInterval] = field(default_factory=dict)

    def settings_at(self, as_of: int, cutoff: int | None = None) -> tuple[int, list[int]]:
        if cutoff is None:
            _, _, crit, wins = _find_history_entry(self.settings_history, as_of)
            return crit, wins
        for day, seq, crit, wins in reversed(self.settings_history):
            if day <= as_of and seq < cutoff:
                return crit, wins
        raise ValueError("missing baseline deployment settings")

    def scan_at(self, as_of: int, cutoff: int | None = None) -> tuple[int | None, dict[tuple[str, str], str]]:
        base_day, last_scan_day, packages = _find_history_entry(self.base_scan_history, as_of)
        best = (base_day, 0)
        for day, seq, scanned in self.scans:
            if best < (day, seq) and day <= as_of and (cutoff is None or seq < cutoff):
                best = (day, seq)
                last_scan_day, packages = day, scanned
        return last_scan_day, packages

    def to_api_dict(self) -> dict[str, Any]:
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [
                {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": self.packages[(eco, pkg)],
                }
                for eco, pkg in sorted(self.packages)
            ],
            "last_scan_day": self.last_scan_day,
        }

    def to_api_dict_at(self, as_of: int) -> dict[str, Any]:
        crit, wins = self.settings_at(as_of)
        lsd, pkgs = self.scan_at(as_of)
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": crit,
            "windows": list(wins),
            "packages": [
                {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": pkgs[(eco, pkg)],
                }
                for eco, pkg in sorted(pkgs)
            ],
            "last_scan_day": lsd,
        }


@dataclass(slots=True)
class Advisory:
    advisory_id: str
    ecosystem: str
    package: str
    ranges: list[dict[str, str | None]]
    parsed_ranges: tuple[ParsedRange, ...]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None = None
    amended_day: int | None = None
    withdrawn_day: int | None = None
    withdrawn_seq: int | None = None
    exploited_known_seq: int | None = None
    revisions: list[tuple[int, int, tuple[ParsedRange, ...], int]] = field(default_factory=list)
    raw_revisions: list[list[dict[str, str | None]]] = field(default_factory=list)

    def _revision_at(
        self, moment: tuple[int, int], cutoff: int | None
    ) -> tuple[int, int, tuple[ParsedRange, ...], int] | None:
        for revision in reversed(self.revisions):
            day, seq, _, _ = revision
            if (day, seq) <= moment and (cutoff is None or seq < cutoff):
                return revision
        return None

    def covering_at(
        self, moment: tuple[int, int], cutoff: int | None
    ) -> tuple[ParsedRange, ...]:
        if self.withdrawn_seq is not None and (
            cutoff is None or self.withdrawn_seq < cutoff
        ) and (self.withdrawn_day, self.withdrawn_seq) <= moment:
            return ()
        revision = self._revision_at(moment, cutoff)
        return revision[2] if revision is not None else ()

    def severity_at(self, day: int, cutoff: int | None) -> int:
        for rev_day, seq, _, severity in reversed(self.revisions):
            if rev_day <= day and (cutoff is None or seq < cutoff):
                return severity
        raise ValueError("exposure predates advisory publication")

    def exploited_at(self, day: int, cutoff: int | None) -> bool:
        return self.exploited_day is not None and self.exploited_day <= day and (
            cutoff is None or self.exploited_known_seq < cutoff
        )

    def to_api_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "ecosystem": self.ecosystem,
            "package": self.package,
            "ranges": [
                {"introduced": r["introduced"], "fixed": r["fixed"]}
                for r in self.ranges
            ],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
            "amended_day": self.amended_day,
            "withdrawn_day": self.withdrawn_day,
        }


@dataclass(slots=True)
class Exposure:
    deployment_id: str
    advisory_id: str
    ecosystem: str
    package: str
    version: str
    opened_day: int
    fix_by: int
    active_from: int = 0


@dataclass(slots=True)
class ExposureInterval:
    advisory_id: str
    opened_day: int
    active_from: int
    closed_day: int | None = None


@dataclass(slots=True)
class ClosedExposure:
    advisory_id: str
    opened_day: int
    fix_by: int
    active_from: int
    closed_day: int


@dataclass(frozen=True, slots=True)
class IdempotencyRecord:
    path: str
    req_canonical: str
    status: int
    resp_body: Any
