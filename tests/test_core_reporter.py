from __future__ import annotations

import json
import re

import pytest

from lib_fingerprint.core import reporter
from lib_fingerprint.core.errors import ParseError
from lib_fingerprint.core.models import CATEGORIES, Hit, LibMatch, Report, ScanStats
from lib_fingerprint.core.reporter import (
    FORMAT,
    FORMAT_VERSION,
    MAX_MATCHES,
    MAX_REPORT_BYTES,
    from_json,
    match_from_dict,
    match_to_dict,
    md_escape,
    to_json,
    to_markdown,
    to_text,
)


def make_zlib(**changes):
    values = {
        "lib": "zlib",
        "version": "1.3",
        "confidence": 0.95,
        "evidence": ("version string 'deflate 1.3 Copyright'", "constant crc32 table"),
        "versions": ("1.3",),
        "category": "compression",
        "hits": (Hit("version", 0x1000, 21, "deflate 1.3 Copyright"), Hit("constant", 0x2000, 1024, "crc32 table")),
    }
    values.update(changes)
    return LibMatch(**values)


def make_report(**changes):
    values = {
        "matches": (
            make_zlib(),
            LibMatch("openssl", "3.0.2", 0.8, ("OpenSSL 3.0.2 15 Mar 2022",), ("3.0.2", "1.1.1k"), "crypto"),
            LibMatch("golang.org/x/net", "v0.17.0", 1.0, ("buildinfo dep",), ("v0.17.0",), "go-module"),
            LibMatch("serde", None, 0.6, ("crate path",), (), "rust-crate"),
        ),
        "source": "sample.exe",
        "address_space": "virtual",
        "notes": ("Signatures: builtin",),
        "stats": ScanStats(3 << 20, 4, 120, ("region cap of 64 MiB",), False),
    }
    values.update(changes)
    return Report(**values)


def valid_document(**changes):
    document = json.loads(to_json(make_report()))
    document.update(changes)
    return document


def dump(document):
    return json.dumps(document)


# ------------------------------------------------------------------ constants


def test_public_constants():
    assert FORMAT == "lib-fingerprint-report"
    assert FORMAT_VERSION == 2
    assert MAX_REPORT_BYTES == 32 * 1024 * 1024
    assert MAX_MATCHES == 10_000
    assert set(reporter.__all__) >= {"from_json", "to_json", "to_markdown", "to_text", "md_escape"}


def test_groups_cover_every_category_exactly_once():
    covered = [category for _, categories in reporter._GROUPS for category in categories]
    assert sorted(covered) == sorted(CATEGORIES)
    assert reporter._GROUPS[1][1] == ("go-module",) and reporter._GROUPS[2][1] == ("rust-crate",)


# ------------------------------------------------------------------ md_escape


@pytest.mark.parametrize(
    "text,expected",
    [
        ("", ""),
        ("plain text 1.2.3", "plain text 1.2.3"),
        ("a&b", "a&amp;b"),
        ("<script>", "&lt;script&gt;"),
        ("[link](http://x)", "\\[link\\](http://x)"),
        ("| cell |", "\\| cell \\|"),
        ("*bold* _it_ `code` ~strike~", "\\*bold\\* \\_it\\_ \\`code\\` \\~strike\\~"),
        ("back\\slash", "back\\\\slash"),
        ("line1\r\nline2\tend", "line1  line2 end"),
        ("nul\x00bell\x07esc\x1b", "nul?bell?esc?"),
        ("del\x7fc1\x80\x9f", "del?c1??"),
        ("\xa0caf\xe9 中", "\xa0caf\xe9 中"),
    ],
)
def test_md_escape(text, expected):
    assert md_escape(text) == expected


def test_md_escape_neutralises_injection():
    hostile = "</td><img src=x onerror=alert(1)>|[x](javascript:alert(1))\n# heading"
    escaped = md_escape(hostile)
    assert "<" not in escaped and ">" not in escaped and "\n" not in escaped
    assert re.search(r"(?<!\\)[|\[\]]", escaped) is None


# ------------------------------------------------------------------ to_markdown


def test_markdown_full_report():
    text = to_markdown(make_report())
    lines = text.split("\n")
    assert lines[0] == "# Library fingerprint: sample.exe"
    assert lines[1] == ""
    assert "Scanned 3.00 MiB in 4 region(s) with 120 signature(s).  " in lines
    assert "Limit reached: region cap of 64 MiB  " in lines
    assert "Offsets are virtual addresses.  " in lines
    assert "Signatures: builtin  " in lines
    assert "cancelled" not in text
    assert "## Libraries (2)" in lines
    assert "## Go modules (1)" in lines
    assert "## Rust crates (1)" in lines
    assert lines.count("| Name | Version | Confidence | Category | Evidence |") == 1
    assert "| zlib | 1.3 | 0.95 | compression | 2 item(s) |" in lines
    assert "| openssl | 3.0.2 (also 1.1.1k) | 0.80 | crypto | 1 item(s) |" in lines
    # Go modules and Rust crates show their evidence line in the table.
    assert "| Module | Version | Role | Replaced by | Confidence | Evidence |" in lines
    assert "| golang.org/x/net | v0.17.0 |  |  | 1.00 | buildinfo dep |" in lines
    assert "| Crate | Version | Source | Occurrences | Confidence | Evidence |" in lines
    assert "| serde | unknown |  |  | 0.60 | crate path |" in lines
    # Evidence sections exist only for the "Libraries" group.
    assert "### zlib 1.3" in lines and "### openssl 3.0.2" in lines
    assert "- version string 'deflate 1.3 Copyright'" in lines
    assert "### golang.org/x/net v0.17.0" not in text and "### serde" not in text
    assert "- buildinfo dep" not in text
    assert lines[-2] == md_escape(reporter.LEGEND)
    assert text.endswith("\n") and not text.endswith("\n\n\n")


def test_markdown_group_order_and_library_before_modules():
    text = to_markdown(make_report())
    assert text.index("## Libraries") < text.index("## Go modules") < text.index("## Rust crates")


def test_markdown_empty_iterable_defaults():
    text = to_markdown([])
    assert text == (
        "# Library fingerprint\n\nOffsets are virtual addresses.  \n\nNo known libraries were detected.\n\n"
        + md_escape(reporter.LEGEND)
        + "\n"
    )


def test_markdown_from_iterable_with_keywords():
    stats = ScanStats(1 << 19, 1, 2, (), True)
    text = to_markdown(
        iter([make_zlib(version=None, versions=())]),
        source="dump.bin",
        address_space="file",
        notes=["first note"],
        stats=stats,
        title="Custom *title*",
    )
    lines = text.split("\n")
    assert lines[0] == "# Custom \\*title\\*: dump.bin"
    assert "Scanned 0.50 MiB in 1 region(s) with 2 signature(s).  " in lines
    assert "The scan was cancelled; results are incomplete.  " in lines
    assert "Offsets are file offsets.  " in lines
    assert "first note  " in lines
    assert "| zlib | unknown | 0.95 | compression | 2 item(s) |" in lines
    assert "### zlib" in lines


def test_markdown_report_ignores_keyword_overrides():
    report = make_report(source="", stats=None, notes=())
    text = to_markdown(report, source="ignored", address_space="file", notes=["ignored"])
    assert text.startswith("# Library fingerprint\n")
    assert "ignored" not in text and "Offsets are virtual addresses." in text
    assert "Scanned" not in text


def test_markdown_versions_without_primary_version():
    match = LibMatch("libpng", None, 0.5, ("e",), ("1.6.37", "1.6.40"), "image")
    text = to_markdown([match])
    assert "| libpng | unknown (also 1.6.37, 1.6.40) | 0.50 | image | 1 item(s) |" in text


def test_markdown_escapes_hostile_fields():
    match = LibMatch(
        "evil|lib<b>",
        "1_2",
        0.5,
        ("[click](javascript:x) & <img>", "multi\nline"),
        ("1_2", "3*4"),
        "other",
    )
    report = Report((match,), source="a|b`c", notes=("note <i>",))
    text = to_markdown(report, title="T[1]")
    assert text.startswith("# T\\[1\\]: a\\|b\\`c\n")
    assert "note &lt;i&gt;  " in text
    assert "| evil\\|lib&lt;b&gt; | 1\\_2 (also 3\\*4) | 0.50 | other | 2 item(s) |" in text
    assert "### evil\\|lib&lt;b&gt; 1\\_2" in text
    assert "- \\[click\\](javascript:x) &amp; &lt;img&gt;" in text
    assert "- multi line" in text
    assert "<" not in text


def test_markdown_only_modules_has_no_evidence_sections():
    text = to_markdown([LibMatch("serde", "1.0.188", 0.9, ("crate",), ("1.0.188",), "rust-crate")])
    assert "## Libraries" not in text and "## Rust crates (1)" in text
    assert "###" not in text and "- crate" not in text


def test_markdown_confidence_rounding():
    matches = [
        LibMatch("zlib", None, 0.999, category="compression"),
        LibMatch("lz4", None, 0.125, category="compression"),
        LibMatch("bzip2", None, 0.0),
    ]
    text = to_markdown(matches)
    assert "| zlib | unknown | 1.00 | compression | 0 item(s) |" in text
    assert "| lz4 | unknown | 0.12 | compression | 0 item(s) |" in text
    assert "| bzip2 | unknown | 0.00 | other | 0 item(s) |" in text


# ------------------------------------------------------------------ to_text


def test_text_full_report():
    text = to_text(make_report())
    lines = text.split("\n")
    assert lines[0] == "Library fingerprint: sample.exe"
    assert lines[1] == "=" * len(lines[0])
    assert lines[2] == ""
    assert lines[3] == "Scanned 3.00 MiB in 4 region(s) with 120 signature(s)."
    assert "Limit reached: region cap of 64 MiB" in lines
    assert "Offsets are virtual addresses." in lines
    assert "Signatures: builtin" in lines
    assert "Libraries (2)" in lines and "-------------" in lines
    assert "Go modules (1)" in lines and "-" * len("Go modules (1)") in lines
    assert "Rust crates (1)" in lines
    assert "zlib 1.3 [compression] confidence 0.95" in lines
    assert "    version string 'deflate 1.3 Copyright'" in lines
    assert "openssl 3.0.2 [crypto] confidence 0.80" in lines
    assert "    other versions: 1.1.1k" in lines
    assert "golang.org/x/net v0.17.0 [go-module] confidence 1.00" in lines
    assert "serde unknown version [rust-crate] confidence 0.60" in lines
    # Evidence is listed for every group, Go modules and Rust crates included.
    assert "    buildinfo dep" in lines and "    crate path" in lines
    assert lines[-2] == reporter.LEGEND
    assert text.endswith("\n")


def test_text_empty_defaults():
    assert to_text(()) == (
        "Library fingerprint\n===================\n\nOffsets are virtual addresses.\n\n"
        "No known libraries were detected.\n\n" + reporter.LEGEND + "\n"
    )


def test_text_long_heading_rule_is_capped():
    text = to_text([], source="x" * 200, title="T")
    lines = text.split("\n")
    assert len(lines[0]) == 203
    assert lines[1] == "=" * 78


def test_text_from_iterable_with_stats_and_cancel():
    stats = ScanStats(0, 0, 0, ("a", "b"), True)
    text = to_text(
        [make_zlib(version=None, versions=("1.2.11", "1.3"))],
        source="core.dmp",
        address_space="file",
        notes=("n1", "n2"),
        stats=stats,
        title="Scan",
    )
    lines = text.split("\n")
    assert lines[:2] == ["Scan: core.dmp", "=" * 14]
    assert "Scanned 0.00 MiB in 0 region(s) with 0 signature(s)." in lines
    assert "The scan was cancelled; results are incomplete." in lines
    assert "Limit reached: a" in lines and "Limit reached: b" in lines
    assert "Offsets are file offsets." in lines
    assert lines.index("n1") < lines.index("n2")
    assert "zlib unknown version [compression] confidence 0.95" in lines
    assert "    other versions: 1.2.11, 1.3" in lines


def test_text_does_not_escape():
    text = to_text([LibMatch("a|b<c>", "1_0", 0.5, ("[x](y)",), ("1_0",))])
    assert "a|b<c> 1_0 [other] confidence 0.50" in text
    assert "    [x](y)" in text
    assert "other versions" not in text


# ------------------------------------------------------------------ to_json / match dicts


def test_match_to_dict_shape():
    assert match_to_dict(make_zlib()) == {
        "lib": "zlib",
        "version": "1.3",
        "versions": ["1.3"],
        "confidence": 0.95,
        "category": "compression",
        "evidence": ["version string 'deflate 1.3 Copyright'", "constant crc32 table"],
        "hits": [
            {"kind": "version", "length": 21, "offset": 0x1000, "text": "deflate 1.3 Copyright"},
            {"kind": "constant", "length": 1024, "offset": 0x2000, "text": "crc32 table"},
        ],
        "details": [],
        "locations": [],
        "purl": "",
        "cpe": "",
    }


def test_match_dict_round_trip():
    for match in make_report().matches:
        assert match_from_dict(match_to_dict(match)) == match


def test_to_json_document():
    text = to_json(make_report())
    document = json.loads(text)
    assert document["format"] == FORMAT and document["format_version"] == FORMAT_VERSION
    assert document["source"] == "sample.exe" and document["address_space"] == "virtual"
    assert document["notes"] == ["Signatures: builtin"]
    assert [m["lib"] for m in document["matches"]] == ["zlib", "openssl", "golang.org/x/net", "serde"]
    assert document["stats"] == {
        "bytes_scanned": 3 << 20,
        "regions": 4,
        "signatures": 120,
        "limited": ["region cap of 64 MiB"],
        "cancelled": False,
        "notes": [],
    }
    assert document["scope"] == "" and document["sha256"] == "" and document["settings"] == []
    # Deterministic: sorted keys, ASCII, trailing newline.
    assert text == json.dumps(document, sort_keys=True, ensure_ascii=True, indent=2) + "\n"
    assert to_json(make_report()) == text


def test_to_json_iterable_without_stats():
    text = to_json([make_zlib()], source="s", address_space="file", notes=["n"])
    document = json.loads(text)
    assert "stats" not in document
    assert document["source"] == "s" and document["address_space"] == "file" and document["notes"] == ["n"]
    assert len(document["matches"]) == 1


def test_to_json_is_ascii_only():
    text = to_json([LibMatch("caf\xe9", None, 0.5)], source="中.bin")
    assert text.isascii()
    assert from_json(text).source == "中.bin"


def test_json_round_trip_full_report():
    report = make_report()
    assert from_json(to_json(report)) == report


def test_json_round_trip_bytes_and_empty():
    report = Report()
    loaded = from_json(to_json(report).encode("utf-8"))
    assert loaded == report and loaded.stats is None


def test_json_round_trip_cancelled_stats():
    report = make_report(stats=ScanStats(1, 1, 1, (), True), address_space="file")
    loaded = from_json(to_json(report))
    assert loaded.stats.cancelled is True and loaded.address_space == "file"


# ------------------------------------------------------------------ from_json defaults


def test_from_json_minimal_document_uses_defaults():
    report = from_json(dump({"format": FORMAT, "format_version": 1, "matches": []}))
    assert report == Report()


def test_from_json_explicit_null_stats():
    report = from_json(dump(valid_document(stats=None)))
    assert report.stats is None


def test_match_from_dict_defaults():
    match = match_from_dict({"lib": "zlib", "version": None, "confidence": 1})
    assert match == LibMatch("zlib", None, 1.0)
    assert isinstance(match.confidence, float)
    assert match.category == "other" and match.evidence == () and match.versions == () and match.hits == ()


def test_stats_defaults_for_optional_fields():
    document = valid_document(stats={"bytes_scanned": 5, "regions": 1, "signatures": 2})
    stats = from_json(dump(document)).stats
    assert stats == ScanStats(5, 1, 2, (), False)


# ------------------------------------------------------------------ from_json errors


@pytest.mark.parametrize(
    "text,message",
    [
        ("[]", "expected a JSON object"),
        ('"text"', "expected a JSON object"),
        ("{}", "not a lib-fingerprint-report document"),
        ('{"format": "other"}', "not a lib-fingerprint-report document"),
        ('{"format": "lib-fingerprint-report"}', "missing key 'format_version'"),
        ('{"format": "lib-fingerprint-report", "format_version": "1"}', "unexpected type str"),
        ('{"format": "lib-fingerprint-report", "format_version": true}', "unexpected boolean"),
        ('{"format": "lib-fingerprint-report", "format_version": 1.0}', "unexpected type float"),
        ('{"format": "lib-fingerprint-report", "format_version": 0}', "unsupported format_version 0"),
        ('{"format": "lib-fingerprint-report", "format_version": 3}', "unsupported format_version 3"),
        ('{"format": "lib-fingerprint-report", "format_version": 1}', "missing key 'matches'"),
        ('{"format": "lib-fingerprint-report", "format_version": 1, "matches": {}}', "unexpected type dict"),
        ("{not json", "invalid JSON"),
        ('{"format": NaN}', "NaN"),
        ('{"a": 1, "a": 2}', "duplicate JSON key"),
    ],
)
def test_from_json_rejects_bad_documents(text, message):
    with pytest.raises(ParseError, match=re.escape(message)):
        from_json(text)


def test_from_json_rejects_non_text():
    with pytest.raises(ParseError, match="must be str or bytes"):
        from_json(42)


def test_from_json_rejects_invalid_utf8():
    with pytest.raises(ParseError, match="not valid UTF-8"):
        from_json(b'{"format": "\xff"}')


def test_from_json_max_bytes():
    text = to_json(make_report())
    assert from_json(text, max_bytes=len(text)) == make_report()
    with pytest.raises(ParseError, match="larger than"):
        from_json(text, max_bytes=len(text) - 1)
    with pytest.raises(ParseError, match="larger than"):
        from_json(text.encode(), max_bytes=10)


def test_from_json_too_many_matches():
    matches = [{"lib": "x", "version": None, "confidence": 0.5}] * MAX_MATCHES
    document = {"format": FORMAT, "format_version": 1, "matches": matches}
    assert len(from_json(dump(document)).matches) == MAX_MATCHES
    document["matches"] = matches + [matches[0]]
    with pytest.raises(ParseError, match=f"more than {MAX_MATCHES} matches"):
        from_json(dump(document))


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"source": 5}, "report.source: unexpected type int"),
        ({"address_space": None}, "report.address_space: unexpected type NoneType"),
        ({"address_space": "physical"}, "report: unknown address space 'physical'"),
        ({"notes": "a note"}, "report.notes: unexpected type str"),
        ({"notes": ["ok", 3]}, "report.notes[1]: expected a string"),
        ({"notes": ["n"] * 65}, "at most 64 notes"),
    ],
)
def test_from_json_rejects_bad_report_fields(changes, message):
    with pytest.raises(ParseError, match=re.escape(message)):
        from_json(dump(valid_document(**changes)))


@pytest.mark.parametrize(
    "stats,message",
    [
        ([], "stats: expected an object"),
        (5, "stats: expected an object"),
        ({"regions": 1, "signatures": 1}, "missing key 'bytes_scanned'"),
        ({"bytes_scanned": "1", "regions": 1, "signatures": 1}, "stats.bytes_scanned: unexpected type str"),
        ({"bytes_scanned": True, "regions": 1, "signatures": 1}, "stats.bytes_scanned: unexpected boolean"),
        ({"bytes_scanned": 1, "regions": 1.5, "signatures": 1}, "stats.regions: unexpected type float"),
        ({"bytes_scanned": 1, "regions": 1}, "missing key 'signatures'"),
        ({"bytes_scanned": 1, "regions": 1, "signatures": 1, "limited": [1]}, "stats.limited[0]: expected a string"),
        ({"bytes_scanned": 1, "regions": 1, "signatures": 1, "cancelled": 0}, "stats.cancelled: unexpected type int"),
        ({"bytes_scanned": -1, "regions": 1, "signatures": 1}, "stats: "),
    ],
)
def test_from_json_rejects_bad_stats(stats, message):
    with pytest.raises(ParseError, match=re.escape(message)):
        from_json(dump(valid_document(stats=stats)))


def test_bad_match_error_names_its_index():
    document = valid_document()
    document["matches"][2]["confidence"] = "high"
    with pytest.raises(ParseError, match=re.escape("matches[2].confidence: unexpected type str")):
        from_json(dump(document))


def test_bad_hit_error_names_its_path():
    document = valid_document()
    document["matches"][0]["hits"][1]["offset"] = -4
    with pytest.raises(ParseError, match=re.escape("matches[0].hits[1]: ")):
        from_json(dump(document))


# ------------------------------------------------------------------ match_from_dict errors


def good_match(**changes):
    values = match_to_dict(make_zlib())
    values.update(changes)
    return values


@pytest.mark.parametrize("value", [None, [], "zlib", 3])
def test_match_from_dict_requires_object(value):
    with pytest.raises(ParseError, match=re.escape("match: expected an object")):
        match_from_dict(value)


def test_match_from_dict_custom_path():
    with pytest.raises(ParseError, match=re.escape("entry[7]: expected an object")):
        match_from_dict(None, "entry[7]")


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"lib": 5}, "match.lib: unexpected type int"),
        ({"lib": ""}, "library name"),
        ({"version": 1.3}, "match.version: unexpected type float"),
        ({"version": False}, "match.version: unexpected boolean"),
        ({"confidence": True}, "match.confidence: unexpected boolean"),
        ({"confidence": "0.5"}, "match.confidence: unexpected type str"),
        ({"confidence": 1.5}, "confidence must be a number in [0, 1]"),
        ({"evidence": "text"}, "match.evidence: unexpected type str"),
        ({"evidence": ["ok", None]}, "match.evidence[1]: expected a string"),
        ({"versions": [1]}, "match.versions[0]: expected a string"),
        ({"versions": ["9.9"]}, "version must be one of versions"),
        ({"category": 7}, "match.category: unexpected type int"),
        ({"category": "games"}, "unknown category 'games'"),
        ({"hits": {}}, "match.hits: unexpected type dict"),
        ({"hits": ["x"]}, "match.hits[0]: expected an object"),
        ({"hits": [{"kind": "string", "offset": 0, "length": 1}]}, "missing key 'text'"),
        ({"hits": [{"kind": 1, "offset": 0, "length": 1, "text": "t"}]}, "match.hits[0].kind: unexpected type int"),
        ({"hits": [{"kind": "string", "offset": True, "length": 1, "text": "t"}]}, "match.hits[0].offset: unexpected boolean"),
        ({"hits": [{"kind": "string", "offset": 0, "length": 1.0, "text": "t"}]}, "match.hits[0].length: unexpected type float"),
        ({"hits": [{"kind": "bogus", "offset": 0, "length": 1, "text": "t"}]}, "match.hits[0]: unknown hit kind 'bogus'"),
    ],
)
def test_match_from_dict_rejects_bad_fields(changes, message):
    with pytest.raises(ParseError, match=re.escape(message)):
        match_from_dict(good_match(**changes))


@pytest.mark.parametrize("key", ["lib", "version", "confidence"])
def test_match_from_dict_missing_required_key(key):
    values = good_match()
    del values[key]
    with pytest.raises(ParseError, match=re.escape(f"missing key {key!r}")):
        match_from_dict(values)


def test_match_from_dict_accepts_int_confidence_and_empty_lists():
    match = match_from_dict(good_match(confidence=0, evidence=[], versions=[], hits=[]))
    assert match.confidence == 0.0 and match.evidence == () and match.hits == ()


def test_errors_are_parse_errors_not_builtin():
    # Every malformed input surfaces as the module's ParseError, never KeyError/TypeError.
    for bad in ({}, {"lib": None}, {"lib": "x", "version": None, "confidence": None}):
        with pytest.raises(ParseError):
            match_from_dict(bad)
