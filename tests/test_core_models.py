from __future__ import annotations

import math
import re

import pytest

from lib_fingerprint.core.errors import ParseError, SignatureError
from lib_fingerprint.core.models import (
    CATEGORIES,
    Hit,
    LibMatch,
    LibSignature,
    Report,
    ScanStats,
    VersionPattern,
    iter_categories,
    normalize_version,
)


def make_sig(**changes):
    values = {
        "name": "examplelib",
        "version_patterns": (VersionPattern(r"examplelib v(\d+\.\d+)"),),
        "error_strings": ("examplelib: out of memory", "examplelib: bad header"),
        "constants": (bytes(range(16)),),
    }
    values.update(changes)
    return LibSignature(**values)


# ------------------------------------------------------------------ normalize_version


@pytest.mark.parametrize(
    "text,expected",
    [
        ("1.2.3", "1.2.3"),
        ("  1.0.2k-fips ", "1.0.2k-fips"),
        ("v0.17.0", "v0.17.0"),
        ("8d", "8d"),
        ("1.21rc2", "1.21rc2"),
        ("1.0+build.5", "1.0+build.5"),
        ("(devel)", None),
        ("abc", None),
        ("1.2.", None),
        ("-1.2", None),
        ("", None),
        ("1" * 65, None),
        ("1.2\x003", None),
        (None, None),
        (12, None),
    ],
)
def test_normalize_version(text, expected):
    assert normalize_version(text) == expected


# ------------------------------------------------------------------ VersionPattern


def test_version_pattern_defaults_and_anchor():
    pattern = VersionPattern(r"zlib (\d+\.\d+)")
    assert pattern.group == 1 and not pattern.weak and pattern.effective_anchor == "zlib "
    match = pattern.compile().search(b"xx zlib 1.3 yy")
    assert pattern.version_from(match) == "1.3"


def test_version_pattern_group_zero_and_template():
    whole = VersionPattern(r"ver\d+\.\d+", group=0)
    assert whole.effective_anchor == "ver"
    assert whole.version_from(whole.compile().search(b"ver1.2")) == "ver1.2"
    perl =VersionPattern(r"This is perl (\d), version (\d+), subversion (\d+)", template="{1}.{2}.{3}")
    match = perl.compile().search(b"This is perl 5, version 42, subversion 3 (")
    assert perl.version_from(match) == "5.42.3"
    mixed = VersionPattern(r"lib-(\d+)_(\d+)", template="v{1}.{2}-x")
    assert mixed.version_from(mixed.compile().search(b"lib-3_7")) == "v3.7-x"


def test_group_zero_whole_match():
    pattern = VersionPattern(r"1\.\d+\.\d+", group=0, anchor="1.")
    assert pattern.version_from(pattern.compile().search(b"x1.2.3")) == "1.2.3"


def test_optional_group_that_did_not_participate():
    pattern = VersionPattern(r"lib(?:-(\d+))?x", anchor="lib")
    assert pattern.version_from(pattern.compile().search(b"libx")) is None
    templated = VersionPattern(r"lib(\d)(?:-(\d))?x", anchor="lib", template="{1}.{2}")
    assert templated.version_from(templated.compile().search(b"lib1x")) is None


def test_version_from_rejects_garbage_capture():
    pattern = VersionPattern(r"lib ([^ ]+) ", anchor="lib ")
    assert pattern.version_from(pattern.compile().search(b"lib \xff\xfe ")) is None


@pytest.mark.parametrize(
    "kwargs,message",
    [
        ({"regex": r"lib (\d+)", "group": 2}, "does not exist"),
        ({"regex": r"lib (\d+)", "group": -1}, "does not exist"),
        ({"regex": r"lib (\d+)", "group": True}, "must be an int"),
        ({"regex": r"lib (\d+)", "group": 1.0}, "must be an int"),
        ({"regex": r"(\d+)lib"}, "needs an anchor"),
        ({"regex": r"l(\d+)"}, "needs an anchor"),
        ({"regex": r"(\d+)lib", "anchor": "libx"}, "not literal text"),
        ({"regex": r"(\d+)lib", "anchor": "x" * 65}, "printable ASCII"),
        ({"regex": r"(\d+)lib", "anchor": "li\x01"}, "printable ASCII"),
        ({"regex": r"lib (\d+)", "anchor": 5}, "anchor must be a string"),
        ({"regex": r"lib (\d+)", "template": 5}, "template must be a string"),
        ({"regex": r"lib (\d+)", "template": "{2}"}, "does not exist"),
        ({"regex": r"lib (\d+)", "template": "v{1}!"}, "only {1}"),
        ({"regex": r"lib (\d+)", "template": "abc"}, "references no group"),
        ({"regex": r"lib (\d+)", "template": "{1}" * 12}, "longer than"),
        ({"regex": r"lib (\d+)", "weak": 1}, "weak must be a bool"),
        ({"regex": r"lib (a+)+"}, "nested quantifiers"),
        ({"regex": 42}, "must be a string"),
    ],
)
def test_version_pattern_validation(kwargs, message):
    with pytest.raises(SignatureError, match=re.escape(message)):
        VersionPattern(**kwargs)


def test_version_pattern_is_hashable_and_comparable():
    assert VersionPattern(r"lib (\d)") == VersionPattern(r"lib (\d)")
    assert len({VersionPattern(r"lib (\d)"), VersionPattern(r"lib (\d)", weak=True)}) == 2


# ------------------------------------------------------------------ LibSignature


def test_signature_converts_lists_to_tuples():
    sig = make_sig(
        version_patterns=[VersionPattern(r"examplelib v(\d+)")],
        error_strings=["examplelib: out of memory", "examplelib: bad header"],
        constants=[bytearray(range(8))],
        constant_labels=["table"],
        confidence_weight=1,
    )
    assert isinstance(sig.version_patterns, tuple)
    assert isinstance(sig.error_strings, tuple)
    assert sig.constants == (bytes(range(8)),) and isinstance(sig.constants[0], bytes)
    assert sig.constant_labels == ("table",)
    assert isinstance(sig.confidence_weight, float)
    assert sig.constant_label(0) == "table"


def test_default_constant_label():
    sig = make_sig()
    assert sig.constant_label(0) == "16-byte constant 0001020304050607"
    assert make_sig(constant_labels=("",)).constant_label(0) == "16-byte constant 0001020304050607"


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"name": ""}, "non-empty"),
        ({"name": " padded"}, "non-empty"),
        ({"name": 7}, "non-empty"),
        ({"name": "x" * 81}, "printable ASCII"),
        ({"name": "tab\there"}, "printable ASCII"),
        ({"version_patterns": "notalist"}, "list or tuple"),
        ({"version_patterns": ("x",)}, "VersionPattern objects"),
        ({"version_patterns": (VersionPattern(r"a (\d)"), VersionPattern(r"a (\d)"))}, "duplicate version pattern"),
        ({"error_strings": ("short", "examplelib: bad header")}, "6-512 characters"),
        ({"error_strings": ("x" * 513, "examplelib: bad header")}, "6-512 characters"),
        ({"error_strings": (b"bytes value", "examplelib: bad header")}, "must be str"),
        ({"error_strings": ("café crashed", "examplelib: bad header")}, "printable ASCII"),
        ({"error_strings": ("a     b", "examplelib: bad header")}, "too few visible"),
        ({"error_strings": ("same string", "same string")}, "duplicate error string"),
        ({"error_strings": ("bad header", "examplelib: bad header")}, "contained in another"),
        ({"error_strings": tuple(f"error string {i}" for i in range(129))}, "at most 128"),
        ({"constants": (b"short",)}, "8-4096 bytes"),
        ({"constants": (bytes(4097),)}, "8-4096 bytes"),
        ({"constants": ("text constant",)}, "must be bytes"),
        ({"constants": (b"\x00" * 16,)}, "distinct byte values"),
        ({"constants": (bytes(range(8)), bytes(range(8)))}, "duplicate constant"),
        ({"constants": (bytes(range(8)), bytes(range(12)))}, "contained in another"),
        ({"constants": tuple(bytes([i, i + 1, i + 2, i + 3] * 2) + bytes([i]) for i in range(65))}, "at most 64"),
        ({"constant_labels": ("a", "b")}, "one label per constant"),
        ({"constant_labels": ("x" * 81,)}, "printable ASCII"),
        ({"constant_labels": (5,)}, "printable ASCII"),
        ({"confidence_weight": 0}, "confidence_weight"),
        ({"confidence_weight": 1.5}, "confidence_weight"),
        ({"confidence_weight": math.nan}, "confidence_weight"),
        ({"confidence_weight": True}, "confidence_weight"),
        ({"confidence_weight": "1"}, "confidence_weight"),
        ({"category": "games"}, "unknown category"),
        ({"extractor": "magic"}, "unknown extractor"),
        ({"version_patterns": tuple(VersionPattern(rf"lib{i} (\d)") for i in range(33))}, "at most 32"),
    ],
)
def test_signature_validation(changes, message):
    with pytest.raises(SignatureError, match=re.escape(message)):
        make_sig(**changes)


def test_signature_must_be_detectable():
    with pytest.raises(SignatureError, match="never|non-weak"):
        make_sig(version_patterns=(), error_strings=("examplelib: only one",))
    with pytest.raises(SignatureError):
        make_sig(version_patterns=(VersionPattern(r"lib (\d)", weak=True),), error_strings=())
    # Each of these makes a signature detectable.
    make_sig(version_patterns=(), error_strings=("examplelib: one", "examplelib: two"))
    make_sig(error_strings=())
    make_sig(version_patterns=(), error_strings=(), extractor="go-buildinfo")


def test_categories_are_unique():
    assert len(set(CATEGORIES)) == len(CATEGORIES)


# ------------------------------------------------------------------ results


def test_hit_validation():
    Hit("string", 0, 4, "text")
    for kwargs in (
        {"kind": "other", "offset": 0, "length": 0, "text": ""},
        {"kind": "string", "offset": -1, "length": 0, "text": ""},
        {"kind": "string", "offset": True, "length": 0, "text": ""},
        {"kind": "string", "offset": 0, "length": 1.0, "text": ""},
        {"kind": "string", "offset": 0, "length": 0, "text": 5},
        {"kind": "string", "offset": 0, "length": 0, "text": "x" * 1025},
    ):
        with pytest.raises(ParseError):
            Hit(**kwargs)


def test_lib_match_validation_and_conversion():
    match = LibMatch("zlib", "1.3", 1, ["line"], ["1.3", "1.2"], "compression", [Hit("version", 5, 3, "1.3")])
    assert match.confidence == 1.0 and isinstance(match.confidence, float)
    assert match.evidence == ("line",) and match.versions == ("1.3", "1.2")
    assert match.first_offset == 5
    assert LibMatch("zlib", None, 0.0).first_offset is None
    bad = [
        {"lib": ""},
        {"lib": "   "},
        {"lib": "x" * 257},
        {"lib": 3},
        {"version": "x" * 65},
        {"version": 1},
        {"confidence": 1.01},
        {"confidence": -0.1},
        {"confidence": math.inf},
        {"confidence": True},
        {"evidence": "text"},
        {"evidence": [1]},
        {"evidence": ["x"] * 513},
        {"versions": ["1.3"] * 65},
        {"versions": [3]},
        {"version": "9.9", "versions": ["1.3"]},
        {"category": "nope"},
        {"hits": ["not a hit"]},
        {"hits": [Hit("string", 0, 0, "")] * 2049},
    ]
    for changes in bad:
        values = {"lib": "zlib", "version": "1.3", "confidence": 0.5, "versions": ["1.3"]}
        values.update(changes)
        with pytest.raises(ParseError):
            LibMatch(**values)


def test_scan_stats_and_report_validation():
    stats = ScanStats(10, 1, 2, ["limit"], False)
    assert stats.limited == ("limit",)
    for kwargs in (
        {"bytes_scanned": -1},
        {"regions": 1.5},
        {"signatures": None},
        {"limited": "x"},
        {"limited": ["x"] * 65},
        {"limited": [1]},
        {"cancelled": 0},
    ):
        with pytest.raises(ParseError):
            ScanStats(**kwargs)
    report = Report([LibMatch("zlib", None, 0.5)], "file.bin", "file", ["note"], stats)
    assert isinstance(report.matches, tuple) and report.notes == ("note",)
    for kwargs in (
        {"matches": ["x"]},
        {"source": 5},
        {"address_space": "physical"},
        {"notes": ["n"] * 65},
        {"notes": [5]},
        {"stats": {"bytes_scanned": 1}},
    ):
        with pytest.raises(ParseError):
            Report(**kwargs)


def test_iter_categories():
    matches = [LibMatch("a", None, 0.5, category="crypto"), LibMatch("b", None, 0.5, category="go-module")]
    assert [m.lib for m in iter_categories(matches, ["go-module"])] == ["b"]
