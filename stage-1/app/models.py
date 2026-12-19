"""Domain models, version parsing, range matching, and exact risk arithmetic."""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field
from typing import Any

# Strict ASCII regexes using \A...\Z (never $, which matches before a trailing \n in Python).
VERSION_RE = re.compile(
    r"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z",
    re.ASCII,
)
PACKAGE_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z", re.ASCII)
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z", re.ASCII)
LIMIT_RE = re.compile(r"\A[1-9][0-9]{0,2}\Z", re.ASCII)


def is_strict_int(value: Any) -> bool:
    """Return True iff value is an exact Python int (rejects bool, float, str, None)."""
    return type(value) is int


@functools.lru_cache(maxsize=None)
def parse_version(text: str) -> tuple[int, int, int]:
    """Parse MAJOR.MINOR.PATCH into a 3-tuple of ints, or raise ValueError."""
    if not isinstance(text, str):
        raise ValueError(f"version must be a string: {text!r}")
    m = VERSION_RE.match(text)
    if m is None:
        raise ValueError(f"invalid version: {text!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def is_valid_version(value: Any) -> bool:
    return isinstance(value, str) and VERSION_RE.match(value) is not None


def is_valid_package(value: Any) -> bool:
    return isinstance(value, str) and PACKAGE_RE.match(value) is not None


def is_valid_id(value: Any) -> bool:
    return isinstance(value, str) and ID_RE.match(value) is not None


@dataclass(frozen=True, slots=True)
class ParsedRange:
    introduced: tuple[int, int, int] | None
    fixed: tuple[int, int, int] | None


def parse_range_dict(raw: dict[str, str | None]) -> ParsedRange:
    intro = parse_version(raw["introduced"]) if raw["introduced"] is not None else None
    fix = parse_version(raw["fixed"]) if raw["fixed"] is not None else None
    return ParsedRange(introduced=intro, fixed=fix)


def version_in_ranges(
    v_tuple: tuple[int, int, int],
    ranges: tuple[ParsedRange, ...],
) -> bool:
    for r in ranges:
        if (r.introduced is None or v_tuple >= r.introduced) and (
            r.fixed is None or v_tuple < r.fixed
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
    packages: dict[str, str] = field(default_factory=dict)
    last_scan_day: int | None = None

    def to_api_dict(self) -> dict[str, Any]:
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [
                {"package": pkg, "version": self.packages[pkg]}
                for pkg in sorted(self.packages)
            ],
            "last_scan_day": self.last_scan_day,
        }


@dataclass(slots=True)
class Advisory:
    advisory_id: str
    package: str
    ranges: list[dict[str, str | None]]
    parsed_ranges: tuple[ParsedRange, ...]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None = None

    def to_api_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "package": self.package,
            "ranges": [
                {"introduced": r["introduced"], "fixed": r["fixed"]}
                for r in self.ranges
            ],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }


@dataclass(slots=True)
class Exposure:
    deployment_id: str
    advisory_id: str
    package: str
    version: str
    opened_day: int
    fix_by: int


@dataclass(frozen=True, slots=True)
class IdempotencyRecord:
    path: str
    req_canonical: str
    status: int
    resp_body: Any
