"""Report rendering of links, details, identity and settings; format version 1 compatibility."""

from __future__ import annotations

import json

import pytest

from lib_fingerprint.core import reporter
from lib_fingerprint.core.errors import ParseError
from lib_fingerprint.core.models import Hit, LibMatch, Location, Report, ScanStats
from lib_fingerprint.core.reporter import from_json, match_from_dict, report_heading, to_json, to_markdown, to_text

DIGEST = "0123456789abcdef" * 4


LINE0 = 'version 1.3.1 in "deflate 1.3.1" at 0x4010 (+1 more)'
LINE1 = 'string "x" at file offset 0x20'


def zlib(**changes):
    values = {
        "lib": "zlib",
        "version": "1.3.1",
        "confidence": 0.95,
        "evidence": (LINE0, LINE1),
        "versions": ("1.3.1",),
        "category": "compression",
        "hits": (Hit("version", 0x4010, 13, "deflate 1.3.1"), Hit("string", 0x20, 1, "x", "file")),
        "locations": (
            Location(0, LINE0.index("0x4010"), LINE0.index("0x4010") + 6, 0x4010),
            Location(1, LINE1.index("0x20"), LINE1.index("0x20") + 4, 0x20, "file"),
        ),
        "details": (("identifier", "abc|def"),),
        "purl": "pkg:generic/zlib@1.3.1",
        "cpe": "cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*",
    }
    values.update(changes)
    return LibMatch(**values)


def go_module():
    line = "dependency golang.org/x/net v0.17.0 in Go build info at 0x500 (replaced by ../net)"
    start = line.index("0x500")
    return LibMatch(
        "golang.org/x/net", "v0.17.0", 0.95, (line,), ("v0.17.0",), "go-module",
        details=(("role", "dependency"), ("replaced by", "../net")),
        locations=(Location(0, start, start + 5, 0x500),),
        purl="pkg:golang/golang.org/x/net@v0.17.0",
    )


def crate():
    line = 'Rust source path "registry/src/x/serde-1.0.0/" at 0x900 (3 occurrences)'
    start = line.index("0x900")
    return LibMatch(
        "serde", "1.0.0", 0.9, (line, "second line"), ("1.0.0",), "rust-crate",
        details=(("source", "registry"), ("occurrences", "3")),
        locations=(Location(0, start, start + 5, 0x900),),
    )


def full_report(**changes):
    values = {
        "matches": (zlib(), go_module(), crate()),
        "source": "app.exe",
        "scope": "selection 0x4000-0x5000",
        "sha256": DIGEST,
        "file_format": "PE",
        "arch": "x86_64",
        "tool_version": "1.1.0",
        "signature_digest": DIGEST,
        "settings": (("min confidence", "0.30"), ("data", "mapped+unmapped")),
        "created": "2026-11-29T10:00:00Z",
        "notes": ("Loaded 1 custom signature(s) from x.json.",),
        "stats": ScanStats(1 << 20, 2, 122, (), False, ("3 candidate(s) below the minimum confidence were hidden",)),
    }
    values.update(changes)
    return Report(**values)


def test_heading_includes_the_scope():
    assert report_heading(full_report()) == "Library fingerprint: app.exe (selection 0x4000-0x5000)"
    assert report_heading(Report(), "T") == "T"
    assert to_markdown(full_report()).startswith("# Library fingerprint: app.exe (selection 0x4000-0x5000)\n")


def test_summary_shows_identity_settings_and_scan_notes():
    lines = to_text(full_report()).split("\n")
    assert f"File: PE x86_64, SHA-256 {DIGEST}." in lines
    assert "Scanned by Library Fingerprint 1.1.0, signature set 0123456789abcdef, at 2026-11-29T10:00:00Z." in lines
    assert "Settings: min confidence 0.30, data mapped+unmapped." in lines
    assert "Loaded 1 custom signature(s) from x.json." in lines
    assert "3 candidate(s) below the minimum confidence were hidden" in lines
    only_hash = to_text(Report(sha256=DIGEST)).split("\n")
    assert f"File: SHA-256 {DIGEST}." in only_hash
    only_digest = to_text(Report(signature_digest=DIGEST)).split("\n")
    assert "Scanned by signature set 0123456789abcdef." in only_digest


def test_markdown_links_virtual_addresses_and_resolved_file_offsets():
    text = to_markdown(full_report(), links=True, resolve=lambda offset: 0x400000 + offset)
    assert "- version 1.3.1 in \"deflate 1.3.1\" at [0x4010](binaryninja://?expr=0x4010) (+1 more)" in text
    assert '- string "x" at file offset [0x20](binaryninja://?expr=0x400020)' in text
    # Without a resolver a file offset stays plain text.
    plain = to_markdown(full_report(), links=True)
    assert '- string "x" at file offset 0x20' in plain and "expr=0x20)" not in plain
    # Without links nothing is linked at all.
    assert "binaryninja://" not in to_markdown(full_report())


def test_markdown_resolver_failures_cost_only_the_link():
    def broken(offset):
        raise RuntimeError("no mapping")

    text = to_markdown(full_report(), links=True, resolve=broken)
    assert '- string "x" at file offset 0x20' in text
    text = to_markdown(full_report(), links=True, resolve=lambda offset: None)
    assert '- string "x" at file offset 0x20' in text


def test_file_offset_reports_link_only_through_the_resolver():
    report = full_report(address_space="file")
    text = to_markdown(report, links=True, resolve=lambda offset: offset + 0x1000)
    assert "at [0x4010](binaryninja://?expr=0x5010)" in text


def test_hostile_text_around_links_is_escaped():
    line = "[x](javascript:1) at 0x10 <b>"
    start = line.index("0x10")
    m = LibMatch("evil", None, 0.5, (line,), locations=(Location(0, start, start + 4, 0x10),))
    text = to_markdown([m], links=True)
    assert "- \\[x\\](javascript:1) at [0x10](binaryninja://?expr=0x10) &lt;b&gt;" in text


def test_overlapping_locations_are_ignored():
    line = "at 0x10"
    m = LibMatch(
        "lib", None, 0.5, (line,),
        locations=(Location(0, 3, 7, 0x10), Location(0, 3, 7, 0x10)),
    )
    text = to_markdown([m], links=True)
    assert text.count("binaryninja://") == 1


def test_markdown_details_package_url_and_cpe():
    lines = to_markdown(full_report()).split("\n")
    assert "- identifier: abc\\|def" in lines
    assert "- package URL: pkg:generic/zlib@1.3.1" in lines
    assert "- CPE: cpe:2.3:a:zlib:zlib:1.3.1:\\*:\\*:\\*:\\*:\\*:\\*:\\*" in lines


def test_markdown_go_and_rust_tables_show_evidence_inline():
    text = to_markdown(full_report(), links=True)
    assert (
        "| golang.org/x/net | v0.17.0 | dependency | ../net | 0.95 | dependency golang.org/x/net v0.17.0 in Go "
        "build info at [0x500](binaryninja://?expr=0x500) (replaced by ../net) |"
    ) in text
    assert (
        '| serde | 1.0.0 | registry | 3 | 0.90 | Rust source path "registry/src/x/serde-1.0.0/" at '
        "[0x900](binaryninja://?expr=0x900) (3 occurrences) (+1 more) |"
    ) in text
    empty = to_markdown([LibMatch("x", None, 0.5, category="go-module")])
    assert "| x | unknown |  |  | 0.50 | none |" in empty


def test_text_lists_details_package_url_and_cpe():
    lines = to_text(full_report()).split("\n")
    assert "    identifier: abc|def" in lines
    assert "    package URL: pkg:generic/zlib@1.3.1" in lines
    assert "    CPE: cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*" in lines
    assert "    replaced by: ../net" in lines


def test_json_round_trip_with_every_new_field():
    report = full_report()
    text = to_json(report)
    assert from_json(text) == report
    document = json.loads(text)
    assert document["format_version"] == 2
    hit = document["matches"][0]["hits"][1]
    assert hit["space"] == "file" and "encoding" not in hit
    assert document["matches"][0]["locations"][1] == {"line": 1, "start": 26, "end": 30, "offset": 0x20, "space": "file"}
    assert "space" not in document["matches"][0]["locations"][0]
    assert document["settings"] == [["min confidence", "0.30"], ["data", "mapped+unmapped"]]
    assert document["stats"]["notes"] == ["3 candidate(s) below the minimum confidence were hidden"]
    wide = LibMatch("w", None, 0.5, hits=(Hit("string", 1, 2, "x", "", "utf16le"),))
    assert json.loads(to_json([wide]))["matches"][0]["hits"][0]["encoding"] == "utf16le"


def test_format_version_1_documents_still_load():
    document = {
        "format": "lib-fingerprint-report",
        "format_version": 1,
        "source": "old.bin",
        "address_space": "virtual",
        "notes": [],
        "matches": [
            {"lib": "zlib", "version": "1.2", "versions": ["1.2"], "confidence": 0.9, "category": "compression",
             "evidence": ["e"], "hits": [{"kind": "version", "offset": 1, "length": 2, "text": "t"}]}
        ],
        "stats": {"bytes_scanned": 1, "regions": 1, "signatures": 1, "limited": [], "cancelled": False},
    }
    report = from_json(json.dumps(document))
    assert report.matches[0].details == () and report.matches[0].locations == ()
    assert report.scope == "" and report.settings == () and report.stats.notes == ()


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"details": [["k"]]}, r"match\.details\[0\]: expected a \[key, value\] pair of strings"),
        ({"details": [["k", 1]]}, r"match\.details\[0\]: expected"),
        ({"details": "k=v"}, r"match\.details: unexpected type str"),
        ({"locations": [1]}, r"match\.locations\[0\]: expected an object"),
        ({"locations": [{"line": 0, "start": 0, "end": 1}]}, r"missing key 'offset'"),
        ({"locations": [{"line": 0, "start": 0, "end": 1, "offset": 0, "space": 3}]}, r"space: unexpected type int"),
        ({"locations": [{"line": 0, "start": 1, "end": 1, "offset": 0}]}, r"location end must be after its start"),
        ({"locations": [{"line": 5, "start": 0, "end": 1, "offset": 0}]}, r"does not exist"),
        ({"purl": 3}, r"match\.purl: unexpected type int"),
        ({"hits": [{"kind": "string", "offset": 0, "length": 1, "text": "x", "space": "disk"}]}, "unknown hit address space"),
    ],
)
def test_match_from_dict_rejects_bad_new_fields(changes, message):
    obj = {"lib": "zlib", "version": None, "confidence": 0.5, "evidence": ["e"]}
    obj.update(changes)
    with pytest.raises(ParseError, match=message):
        match_from_dict(obj)


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"settings": [["a"]]}, r"report\.settings\[0\]: expected a \[key, value\] pair"),
        ({"sha256": "XYZ"}, r"report: sha256 must be 64 lowercase hex digits"),
        ({"scope": 5}, r"report\.scope: unexpected type int"),
        ({"stats": {"bytes_scanned": 0, "regions": 0, "signatures": 0, "notes": [1]}}, r"stats\.notes\[0\]: expected a string"),
    ],
)
def test_from_json_rejects_bad_new_report_fields(changes, message):
    document = json.loads(to_json(Report()))
    document.update(changes)
    with pytest.raises(ParseError, match=message):
        from_json(json.dumps(document))


def test_legend_explains_confidence_and_weak_versions():
    assert "Confidence (0-1)" in reporter.LEGEND and "weak version" in reporter.LEGEND
    assert "(0.95)" in reporter.LEGEND and "(0.90)" in reporter.LEGEND and "(0.70)" in reporter.LEGEND


def test_md_escape_hides_bidi_zero_width_and_separator_characters():
    assert reporter.md_escape("a\u2066b\u2028c") == "a?b?c"
    assert reporter.md_escape("x\u202ey\u200bz\u2029") == "x?y?z?"
    assert reporter.md_escape("caf\u00e9 \u4e2d\u6587") == "caf\u00e9 \u4e2d\u6587"  # ordinary text is kept
    match = LibMatch("lib", None, 0.5, ("e",), details=(("build vcs.revision", "abc\u202edef"),))
    assert "abc?def" in to_markdown(Report(matches=(match,)))


def test_a_newer_format_version_raises_its_own_parse_error():
    from lib_fingerprint.core.errors import NewerFormatError

    newer = json.dumps({"format": reporter.FORMAT, "format_version": reporter.FORMAT_VERSION + 1, "matches": []})
    with pytest.raises(NewerFormatError, match="newer than"):
        from_json(newer)
    older = json.dumps({"format": reporter.FORMAT, "format_version": 0, "matches": []})
    with pytest.raises(ParseError) as info:
        from_json(older)
    assert not isinstance(info.value, NewerFormatError)
