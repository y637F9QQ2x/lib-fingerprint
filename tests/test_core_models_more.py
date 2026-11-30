"""Validation of the fields added for symbols, paths, encodings, weights, SBOM data and report identity."""

from __future__ import annotations

import re

import pytest

from lib_fingerprint.core.errors import ParseError, SignatureError
from lib_fingerprint.core.models import (
    MAX_DETAILS,
    MAX_LOCATIONS,
    MAX_NOTES,
    MAX_SETTINGS,
    Hit,
    LibMatch,
    LibSignature,
    Location,
    Report,
    ScanStats,
    VersionPattern,
    fill_template,
    normalize_identifier,
)

STRINGS = ("examplelib: out of memory", "examplelib: bad header")


def sig(**changes):
    values = {"name": "examplelib", "error_strings": STRINGS}
    values.update(changes)
    return LibSignature(**values)


# ------------------------------------------------------------------ identifiers and templates


@pytest.mark.parametrize(
    "text,expected",
    [
        ("2023-05-16 12:36:15 831d0fb2", "2023-05-16 12:36:15 831d0fb2"),
        ("  abc  ", "abc"),
        ("", None),
        ("---", None),
        ("x" * 129, None),
        ("tab\there", None),
        (5, None),
    ],
)
def test_normalize_identifier(text, expected):
    assert normalize_identifier(text) == expected


def test_identifier_patterns():
    pattern = VersionPattern(r"id=([0-9a-f]{8})", identifier=True)
    match = pattern.compile().search(b"id=deadbeef")
    assert pattern.version_from(match) == "deadbeef"
    templated = VersionPattern(r"id=(\w+)-(\w+)", template="{1}.{2}", identifier=True)
    assert templated.version_from(templated.compile().search(b"id=ab-cd")) == "ab.cd"
    with pytest.raises(SignatureError, match="both weak and an identifier"):
        VersionPattern(r"id=(\w+)", weak=True, identifier=True)
    with pytest.raises(SignatureError, match="identifier must be a bool"):
        VersionPattern(r"id=(\w+)", identifier=1)


@pytest.mark.parametrize(
    "template,version,expected",
    [
        ("pkg:generic/zlib@{version}", "1.3.1", "pkg:generic/zlib@1.3.1"),
        ("pkg:generic/zlib@{version}", "1.0+build 5", "pkg:generic/zlib@1.0%2Bbuild%205"),
        ("pkg:generic/zlib@{version}", None, "pkg:generic/zlib"),
        ("pkg:generic/x{version}", None, "pkg:generic/x"),
        ("cpe:2.3:a:zlib:zlib:{version}:*:*:*:*:*:*:*", "1.3", "cpe:2.3:a:zlib:zlib:1.3:*:*:*:*:*:*:*"),
        ("cpe:2.3:a:x:y:{version}:*:*:*:*:*:*:*", "1.0+b:2", "cpe:2.3:a:x:y:1.0\\+b\\:2:*:*:*:*:*:*:*"),
        ("cpe:2.3:a:x:y:{version}:*:*:*:*:*:*:*", None, ""),
        ("", "1.0", ""),
    ],
)
def test_fill_template(template, version, expected):
    assert fill_template(template, version) == expected


def test_fill_template_percent_encodes_non_ascii():
    assert fill_template("pkg:generic/x@{version}", "1.0-é") == "pkg:generic/x@1.0-%C3%A9"


# ------------------------------------------------------------------ signature fields


def test_new_signature_fields_are_normalised():
    s = sig(
        string_weights=[2, 0.5],
        constant_weights=[],
        terminated_strings=["examplelib: bad header", "examplelib: out of memory"],
        symbols=["examplelib_init"],
        symbol_prefixes=["exlib_"],
        path_names=["examplelib"],
        supersedes=["Other"],
        encodings=["utf16le"],
        min_string_hits=3,
        purl="pkg:generic/examplelib@{version}",
        cpe="cpe:2.3:a:example:examplelib:{version}:*:*:*:*:*:*:*",
    )
    assert s.string_weights == (2.0, 0.5) and all(type(w) is float for w in s.string_weights)
    assert s.terminated_strings == STRINGS  # canonical (error-string) order
    assert s.symbols == ("examplelib_init",) and s.symbol_prefixes == ("exlib_",)
    assert s.path_names == ("examplelib",) and s.supersedes == ("Other",) and s.encodings == ("utf16le",)
    assert s.string_weight(0) == 2.0 and s.string_weight(1) == 0.5 and sig().string_weight(0) == 1.0
    assert sig(constants=(bytes(range(8)),), constant_weights=(4,)).constant_weight(0) == 4.0
    assert sig(constants=(bytes(range(8)),)).constant_weight(0) == 1.0


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"string_weights": (1.0,)}, "string_weights must be empty or have one weight per item"),
        ({"string_weights": (0, 1)}, r"string_weights must be numbers in \(0, 4\]"),
        ({"string_weights": (5, 1)}, r"string_weights must be numbers in \(0, 4\]"),
        ({"string_weights": (True, 1)}, "string_weights must be numbers"),
        ({"string_weights": (float("nan"), 1)}, "string_weights must be numbers"),
        ({"constant_weights": (1.0,)}, "constant_weights must be empty"),
        ({"terminated_strings": ("not one of them",)}, "is not one of the error strings"),
        ({"terminated_strings": (STRINGS[0], STRINGS[0])}, "duplicate terminated string"),
        ({"symbols": ("ab",)}, "symbols must be 3-128 printable ASCII characters"),
        ({"symbols": ("has space",)}, "without spaces"),
        ({"symbols": (5,)}, "symbols must be"),
        ({"symbols": ("dup_x", "dup_x")}, "duplicate entry in symbols"),
        ({"symbol_prefixes": ("x" * 129,)}, "symbol_prefixes must be"),
        ({"symbols": tuple(f"sym_{i}" for i in range(257))}, "at most 256 symbols"),
        ({"path_names": ("Zlib",)}, "path_names entry 'Zlib' must match"),
        ({"path_names": ("",)}, "path_names must be non-empty strings"),
        ({"path_names": tuple(f"p{i}" for i in range(17))}, "at most 16 path_names"),
        ({"path_names": ("a", "a")}, "duplicate entry in path_names"),
        ({"supersedes": ("examplelib",)}, "cannot supersede itself"),
        ({"supersedes": (" spaced",)}, "is not a valid signature name"),
        ({"supersedes": ("A", "a")}, "duplicate entry in supersedes"),
        ({"encodings": ("latin1",)}, "unknown encoding 'latin1'"),
        ({"encodings": ("ascii", "ascii")}, "duplicate encoding"),
        ({"min_string_hits": -1}, r"min_string_hits must be an int in \[0, 64\]"),
        ({"min_string_hits": 65}, "min_string_hits"),
        ({"min_string_hits": 2.0}, "min_string_hits"),
        ({"purl": "generic/zlib"}, "purl 'generic/zlib' must look like"),
        ({"purl": "pkg:Generic/zlib"}, "must look like"),
        ({"purl": 5}, "purl must be a string"),
        ({"cpe": "cpe:2.3:a:zlib:zlib:1.0:*:*:*:*:*:*:*"}, "cpe .* must look like"),
        ({"cpe": "cpe:2.3:x:zlib:zlib:{version}:*:*:*:*:*:*:*"}, "must look like"),
        ({"cpe": "cpe:2.3:a:zlib:{version}:*:*:*:*:*:*:*"}, "must look like"),
        ({"cpe": "cpe:2.3:a:z lib:zlib:{version}:*:*:*:*:*:*:*"}, "must look like"),
        ({"cpe": None}, "cpe must be a string"),
        ({"cpe": "cpe:2.3:a:" + "v" * 200 + ":p:{version}:*:*:*:*:*:*:*"}, "must look like"),
    ],
)
def test_new_signature_fields_are_validated(changes, message):
    with pytest.raises(SignatureError, match=message):
        sig(**changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"symbols": ("examplelib_init",)},
        {"symbol_prefixes": ("exlib_",)},
        {"path_names": ("examplelib",)},
        {"extractor": "rust-toolchain"},
        {"extractor": "esp-app-desc"},
    ],
)
def test_symbols_paths_or_extractors_are_enough_evidence(changes):
    assert LibSignature(name="x", **changes).name == "x"


def test_a_signature_without_any_evidence_source_is_rejected():
    with pytest.raises(SignatureError, match="symbols, path names, version symbols or an extractor"):
        LibSignature(name="x", error_strings=("only one string",))


# ------------------------------------------------------------------ hits, locations, matches


def test_hit_space_and_encoding():
    hit = Hit("symbol", 1, 0, "f", "virtual", "utf16le")
    assert (hit.space, hit.encoding) == ("virtual", "utf16le")
    with pytest.raises(ParseError, match="unknown hit address space"):
        Hit("string", 0, 1, "x", "disk")
    with pytest.raises(ParseError, match="unknown hit encoding"):
        Hit("string", 0, 1, "x", "", "latin1")
    for kind in ("symbol", "identifier"):
        assert Hit(kind, 0, 0, "").kind == kind


def test_location_validation():
    assert Location(0, 3, 6, 0x10, "file").space == "file"
    with pytest.raises(ParseError, match="location end must be after its start"):
        Location(0, 5, 5, 0)
    with pytest.raises(ParseError, match="non-negative"):
        Location(-1, 0, 1, 0)
    with pytest.raises(ParseError, match="unknown location address space"):
        Location(0, 0, 1, 0, "disk")


def match(**changes):
    values = {"lib": "zlib", "version": "1.3", "confidence": 0.5, "evidence": ("string at 0x10",)}
    values.update(changes)
    return LibMatch(**values)


def test_match_locations_must_point_at_the_written_address():
    good = match(locations=[Location(0, 10, 14, 0x10)])
    assert good.locations == (Location(0, 10, 14, 0x10),)
    with pytest.raises(ParseError, match="evidence line 1, which does not exist"):
        match(locations=(Location(1, 10, 14, 0x10),))
    with pytest.raises(ParseError, match="does not match the address"):
        match(locations=(Location(0, 10, 14, 0x11),))
    with pytest.raises(ParseError, match="does not match the address"):
        match(locations=(Location(0, 10, 20, 0x10),))
    with pytest.raises(ParseError, match="locations must be Location objects"):
        match(locations=((0, 10, 14, 0x10),))
    with pytest.raises(ParseError, match=f"at most {MAX_LOCATIONS} locations"):
        match(locations=(Location(0, 10, 14, 0x10),) * (MAX_LOCATIONS + 1))


def test_match_details_and_identifiers():
    m = match(details=[("role", "dependency"), ["checksum", "h1:x"]], purl="pkg:x/y", cpe="c")
    assert m.details == (("role", "dependency"), ("checksum", "h1:x"))
    assert m.detail("checksum") == "h1:x" and m.detail("missing") is None
    with pytest.raises(ParseError, match="details must be \\(key, value\\) pairs"):
        match(details=(("only key",),))
    with pytest.raises(ParseError, match="details keys must be non-empty printable ASCII"):
        match(details=(("", "v"),))
    with pytest.raises(ParseError, match="details value is longer"):
        match(details=(("k", "v" * 513),))
    with pytest.raises(ParseError, match=f"at most {MAX_DETAILS} details"):
        match(details=(("k", "v"),) * (MAX_DETAILS + 1))
    with pytest.raises(ParseError, match="purl must be a string"):
        match(purl=None)
    with pytest.raises(ParseError, match="cpe is longer"):
        match(cpe="c" * 400)


def test_first_offset_ignores_hits_in_another_space():
    m = match(hits=(Hit("symbol", 0x10, 0, "f", "virtual"), Hit("string", 0x400, 1, "s")))
    assert m.first_offset == 0x400
    assert match(hits=(Hit("symbol", 0x10, 0, "f", "virtual"),)).first_offset is None


# ------------------------------------------------------------------ stats and report identity


def test_scan_stats_notes():
    assert ScanStats(notes=["a", "b"]).notes == ("a", "b")
    with pytest.raises(ParseError, match="at most 64 scan notes"):
        ScanStats(notes=("n",) * (MAX_NOTES + 1))
    with pytest.raises(ParseError, match="scan note must be a string"):
        ScanStats(notes=(1,))


def test_report_identity_fields():
    digest = "ab" * 32
    report = Report(
        scope="selection 0x10-0x20", sha256=digest, file_format="ELF", arch="x86_64", tool_version="1.1.0",
        signature_digest=digest, settings=[("min confidence", "0.30")], created="2026-11-29T12:00:00Z",
    )
    assert report.settings == (("min confidence", "0.30"),)
    for name in ("sha256", "signature_digest"):
        with pytest.raises(ParseError, match=re.escape(f"{name} must be 64 lowercase hex digits")):
            Report(**{name: "AB" * 32})
        with pytest.raises(ParseError, match=f"{name} is longer"):
            Report(**{name: "a" * 65})
    with pytest.raises(ParseError, match="scope is longer"):
        Report(scope="s" * 201)
    with pytest.raises(ParseError, match="arch is longer"):
        Report(arch="a" * 65)
    with pytest.raises(ParseError, match=f"at most {MAX_SETTINGS} settings"):
        Report(settings=(("k", "v"),) * (MAX_SETTINGS + 1))
    with pytest.raises(ParseError, match="settings must be"):
        Report(settings="k=v")
