"""Exhaustive Stage 2 version grammar, equivalence, and ordering tests cross-checked against world_2.order."""
from __future__ import annotations

import os
import importlib.util
import sys
from pathlib import Path

import pytest

from app.models import ECOSYSTEMS, is_valid_version, parse_version


def _load_world_2():
    test_dir = Path(
        os.environ.get("EXPOSURE_TEST_DIR", "<workspace>/dark-factory/starfield-buildathon-2026/challenges/exposure/test")
    )
    if str(test_dir) not in sys.path:
        sys.path.insert(0, str(test_dir))
    spec = importlib.util.spec_from_file_location("world_2_vercheck", test_dir / "world_2.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["world_2_vercheck"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_common_invalid_inputs() -> None:
    w2 = _load_world_2()
    # Non-strings, unknown ecosystems, length > 64, trailing newline, non-ASCII
    assert not is_valid_version("unknown", "1.0.0")
    assert not is_valid_version("plain", 123)
    assert not is_valid_version("plain", None)
    assert not is_valid_version("plain", ["1.0.0"])
    assert not is_valid_version("plain", {"v": "1.0.0"})

    # 64-char boundary
    v64 = "1.0.0-" + "a" * 58
    v65 = "1.0.0-" + "a" * 59
    assert len(v64) == 64
    assert len(v65) == 65
    assert is_valid_version("wren", v64)
    assert not is_valid_version("wren", v65)
    assert w2.order("wren", v64) is not None
    with pytest.raises(ValueError):
        w2.order("wren", v65)

    # Heron 74-char string that matches regex alone must fail length > 64
    long_heron = "999999999!999999999.999999999.999999999.999999999.999999999.post999999999"
    assert len(long_heron) > 64
    assert not is_valid_version("heron", long_heron)
    with pytest.raises(ValueError):
        w2.order("heron", long_heron)

    # Trailing newline and non-ASCII digits
    for eco in ECOSYSTEMS:
        for bad in ("1.0.0\n", " 1.0.0", "1.0.0 ", "", "١.0.0", "1.0.0\r"):
            assert not is_valid_version(eco, bad), (eco, bad)
            with pytest.raises(ValueError):
                w2.order(eco, bad)


def test_plain_grammar_and_order() -> None:
    w2 = _load_world_2()
    valid_chain = ["0.0.0", "0.0.1", "0.1.0", "1.0.0", "1.9.0", "1.10.0", "999999999.999999999.999999999"]
    for a, b in zip(valid_chain, valid_chain[1:]):
        assert parse_version("plain", a) < parse_version("plain", b)
        assert w2.order("plain", a) < w2.order("plain", b)

    invalid = ["1.0", "1.0.0.0", "01.0.0", "1.00.0", "1.0.0-rc.1", "1.0.0+b1", "1000000000.0.0", "v1.0.0"]
    for bad in invalid:
        assert not is_valid_version("plain", bad), bad
        with pytest.raises(ValueError):
            w2.order("plain", bad)


def test_wren_grammar_equivalence_and_numeric_newer_than_alnum() -> None:
    w2 = _load_world_2()
    # CRITICAL: in wren, numeric pre-release identifiers are NEWER than alphanumeric!
    strictly_increasing = [
        "1.0.0--",
        "1.0.0-0-1",
        "1.0.0-01a",
        "1.0.0-A",
        "1.0.0-a",
        "1.0.0-alpha",
        "1.0.0-alpha.0",
        "1.0.0-alpha.1",
        "1.0.0-rc.2",
        "1.0.0-z",
        "1.0.0-0",
        "1.0.0-1",
        "1.0.0-2",
        "1.0.0-10",
        "1.0.0-999999999",
        "1.0.0",
        "1.0.1-alpha",
        "1.0.1",
    ]
    for a, b in zip(strictly_increasing, strictly_increasing[1:]):
        assert parse_version("wren", a) < parse_version("wren", b), (a, b)
        assert w2.order("wren", a) < w2.order("wren", b), (a, b)

    # Build metadata ignored (leading zeros and >9 digits allowed in build metadata)
    equiv_groups = [
        ["1.0.0", "1.0.0+a", "1.0.0+b", "1.0.0+01", "1.0.0+000000000000000", "1.0.0+-"],
        ["1.0.0-rc.1", "1.0.0-rc.1+exp.7", "1.0.0-rc.1+001.abc"],
    ]
    for grp in equiv_groups:
        for x in grp:
            assert parse_version("wren", x) == parse_version("wren", grp[0])
            assert w2.order("wren", x) == w2.order("wren", grp[0])

    invalid = [
        "1.0",
        "01.0.0",
        "1.0.0-01",
        "1.0.0-00",
        "1.0.0-1000000000",
        "1.0.0-",
        "1.0.0+",
        "1.0.0-a..b",
        "1.0.0+a..b",
        "1.0.0-+a",
        "1.0.0-a_b",
        "1.0.0+a_b",
    ]
    for bad in invalid:
        assert not is_valid_version("wren", bad), bad
        with pytest.raises(ValueError):
            w2.order("wren", bad)


def test_heron_grammar_equivalence_and_order() -> None:
    w2 = _load_world_2()
    strictly_increasing = [
        "0",
        "0.0.1",
        "0.1",
        "2.0.dev0",
        "2.0.dev1",
        "2.0a0",
        "2.0a1",
        "2.0b0",
        "2.0rc0",
        "2.0rc10",
        "2.0",
        "2.0.post0",
        "2.0.post1",
        "2.0.0.0.1",
        "1!0.0.dev0",
        "1!0",
        "2!0",
    ]
    for a, b in zip(strictly_increasing, strictly_increasing[1:]):
        assert parse_version("heron", a) < parse_version("heron", b), (a, b)
        assert w2.order("heron", a) < w2.order("heron", b), (a, b)

    equiv_groups = [
        ["0", "0.0", "0.0.0", "0!0", "0!0.0.0.0.0"],
        ["2", "2.0", "2.0.0", "2.0.0.0", "2.0.0.0.0", "0!2.0.0"],
        ["2.0rc1", "0!2.0.0rc1", "2rc1"],
        ["2.0.post3", "2.0.0.post3"],
        ["2.0.dev0", "0!2.0.0.dev0"],
    ]
    for grp in equiv_groups:
        for x in grp:
            assert parse_version("heron", x) == parse_version("heron", grp[0])
            assert w2.order("heron", x) == w2.order("heron", grp[0])

    invalid = [
        "1!",
        "1.2.3.4.5.6",
        "2.0a1.dev0",
        "2.0a1.post1",
        "2.0.post1.dev0",
        "2.0rc1a1",
        "2.0.a1",
        "2.0post1",
        "2.0dev0",
        "2.0a",
        "2.0A1",
        "2.0-rc1",
        "2.0+local",
        "01!1.0",
        "1.01",
        "1.0a01",
        "v1.0",
        "1000000000.0",
    ]
    for bad in invalid:
        assert not is_valid_version("heron", bad), bad
        with pytest.raises(ValueError):
            w2.order("heron", bad)


def test_crane_grammar_equivalence_and_order() -> None:
    w2 = _load_world_2()
    strictly_increasing = [
        "1~~",
        "1~",
        "1~a",
        "1",
        "1A",
        "1Z",
        "1a",
        "1z",
        "1.0-~",
        "1.0-0~",
        "1.0",
        "1.0-0a",
        "1.0-1",
        "1.0-a",
        "1.0a0b",
        "1.0a1",
        "1.0ab",
        "1.0.0~",
        "1.0.0",
        "1.0.1",
        "1.0+1",
        "1+dfsg",
        "1:0~",
        "2:0.9~rc1-1",
    ]
    for a, b in zip(strictly_increasing, strictly_increasing[1:]):
        assert parse_version("crane", a) < parse_version("crane", b), (a, b)
        assert w2.order("crane", a) < w2.order("crane", b), (a, b)

    equiv_groups = [
        ["1.2", "1.2-0", "1.2-00", "0:1.2-0", "0:01.02-000", "0:000000001.000000002-000000000"],
        ["1.0a", "1.0a0", "1.0a00"],
        ["1.0~", "1.0~0"],
        ["1.", "1.0"],
    ]
    for grp in equiv_groups:
        for x in grp:
            assert parse_version("crane", x) == parse_version("crane", grp[0]), (x, grp[0])
            assert w2.order("crane", x) == w2.order("crane", grp[0]), (x, grp[0])

    # Trailing .0 is NOT equal in crane (unlike heron)
    assert parse_version("crane", "1") < parse_version("crane", "1.0") < parse_version("crane", "1.0.0")
    assert w2.order("crane", "1") < w2.order("crane", "1.0") < w2.order("crane", "1.0.0")

    invalid = [
        "01:1.0",
        "00:1.0",
        "a1.0",
        "1.2-",
        "1.2-3-4",
        "1:2:3",
        "0000000001",
        "1.0000000000",
        "1-0000000001",
        "1.0_1",
        ":1.0",
    ]
    for bad in invalid:
        assert not is_valid_version("crane", bad), bad
        with pytest.raises(ValueError):
            w2.order("crane", bad)
