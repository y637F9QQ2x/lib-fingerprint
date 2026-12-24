"""Version sources added in 1.2: SQLite source ids, zlib-ng compat builds, version symbols, ports, provenance."""

from __future__ import annotations

import json

import pytest

from lib_fingerprint.core import scanner as scanner_module
from lib_fingerprint.core.byteio import plain_text
from lib_fingerprint.core.errors import ParseError, SignatureError
from lib_fingerprint.core.extractors import _MODINFO_END, _MODINFO_START, build_go_buildinfo, format_modinfo
from lib_fingerprint.core.models import LibSignature, Report, VersionPattern
from lib_fingerprint.core.reporter import to_markdown, to_text
from lib_fingerprint.core.sbom import to_cyclonedx
from lib_fingerprint.core.scanner import PORT_DEMOTION, Scanner, scan
from lib_fingerprint.core.signatures import SIGNATURES, get_signature

SQLITE_STRINGS = b"\x00database disk image is malformed\x00attempt to write a readonly database\x00"
SID_3504 = b"2025-07-30 19:33:53 4d8adfb30e03f9cf27f800a2c1ba3c48fb4ca1b08b0f5ed59a4d5ecbf45e20a3"
SID_BETWEEN = b"2025-08-15 10:00:00 " + b"ab" * 32  # no release that day: between 3.50.4 and 3.51.0
VERSIONINFO_3146 = "ProductVersion\x00\x003.14.6\x00".encode("utf-16-le")
LIBYAML_STRINGS = b"\x00found character that cannot start any token\x00while scanning a simple key\x00"


def by_name(matches):
    return {match.lib: match for match in matches}


def sig(name):
    return get_signature(name)


# ------------------------------------------------------------------ SQLite


def test_utf16_version_resource_is_not_taken_as_the_sqlite_version():
    # Two SQLite strings next to a UTF-16 ProductVersion block: the version resource is not the SQLite version.
    matches = scan(SQLITE_STRINGS + VERSIONINFO_3146, [sig("SQLite")])
    (sqlite,) = matches
    assert sqlite.version is None and sqlite.versions == ()
    assert sqlite.cpe == "" and sqlite.purl == "pkg:generic/sqlite"


def test_a_bare_version_without_a_source_id_is_not_used():
    (sqlite,) = scan(SQLITE_STRINGS + b"\x003.14.6\x00", [sig("SQLite")])
    assert sqlite.version is None


def test_a_bare_version_alone_is_not_evidence():
    # python.exe and many DLLs: only a version-like C string, so no "too little evidence" note either.
    scanner = Scanner([sig("SQLite")])
    scanner.feed(b"\x003.14.6\x00" + VERSIONINFO_3146)
    assert scanner.results() == [] and scanner.stats.notes == ()


def test_the_source_id_date_gives_the_release_and_rejects_other_versions():
    data = SQLITE_STRINGS + b"\x00fts5: " + SID_3504 + b"\x00\x003.14.6\x00" + VERSIONINFO_3146
    (sqlite,) = scan(data, [sig("SQLite")])
    assert (sqlite.version, sqlite.versions) == ("3.50.4", ("3.50.4",))
    assert sqlite.cpe == "cpe:2.3:a:sqlite:sqlite:3.50.4:*:*:*:*:*:*:*"
    assert sqlite.detail("source id") == SID_3504.decode()
    assert sqlite.evidence[0].startswith("version 3.50.4: the source id at ")
    assert sqlite.evidence[0].endswith("names the check-in of the SQLite 3.50.4 release")
    # The source id is recorded once as an identifier hit (no duplicate version hit at the same place).
    assert [hit.kind for hit in sqlite.hits if hit.offset == data.index(SID_3504)] == ["identifier"]


def test_cpython_sqlite3_dll_layout():
    # sqlite3_version[] after a run of '@' bytes (no NUL before it), the source id elsewhere.
    data = b"\x00" + SID_3504 + b"\x00" + bytes(300) + b"@" * 80 + b"3.50.4\x00\x00\x11\x10"
    (sqlite,) = scan(data, SIGNATURES)
    assert (sqlite.lib, sqlite.version) == ("SQLite", "3.50.4")


def test_a_build_between_releases_uses_a_consistent_bare_version():
    data = SQLITE_STRINGS + b"\x00" + SID_BETWEEN + b"\x00" + b"@" * 8 + b"3.50.5\x00\x003.14.6\x00"
    (sqlite,) = scan(data, [sig("SQLite")])
    assert (sqlite.version, sqlite.versions) == ("3.50.5", ("3.50.5",))
    assert any(line.startswith("weak version 3.50.5 in ") for line in sqlite.evidence)


def test_a_build_between_releases_without_a_consistent_string_has_no_version():
    data = SQLITE_STRINGS + b"\x00" + SID_BETWEEN + b"\x00\x003.14.6\x00\x003.52.0\x00"
    (sqlite,) = scan(data, [sig("SQLite")])
    assert sqlite.version is None and sqlite.detail("source id") == SID_BETWEEN.decode()


def test_another_checkin_of_a_release_day_is_not_labelled_with_that_release():
    # A trunk build compiled on 2025-07-30, the day of 3.50.4, is not 3.50.4 by its date alone.
    trunk = b"2025-07-30 21:10:00 " + b"cd" * 32
    (sqlite,) = scan(SQLITE_STRINGS + b"\x00" + trunk + b"\x00", [sig("SQLite")])
    assert sqlite.version is None and sqlite.detail("source id") == trunk.decode()
    assert not any("release" in line for line in sqlite.evidence)
    # Its own sqlite3_version string gives the version when that day's check-ins can carry it.
    (sqlite,) = scan(SQLITE_STRINGS + b"\x00" + trunk + b"\x00\x003.51.0\x00\x003.14.6\x00", [sig("SQLite")])
    assert (sqlite.version, sqlite.versions) == ("3.51.0", ("3.51.0",))


@pytest.mark.parametrize("checkin,version", [("5443d8229b", "3.44.7"), ("224b014b54", "3.50.8"), ("66f2557bd5", "3.53.6")])
def test_releases_of_the_same_day_are_told_apart_by_their_checkin(checkin, version):
    source_id = f"2026-11-13 12:00:00 {checkin}".encode() + b"0" * 54
    (sqlite,) = scan(SQLITE_STRINGS + b"\x00" + source_id + b"\x00", [sig("SQLite")])
    assert sqlite.version == version
    assert sqlite.evidence[0].endswith(f"names the check-in of the SQLite {version} release")


# ------------------------------------------------------------------ Tcl

TCL_STRINGS = b"\x00invalid command name \"\x00wrong # args: should be \"\x00TCL_LIBRARY\x00"


def test_tcl_patch_level_beside_its_variable_name():
    # Layout of tcl86t.dll (CPython 3.14): "8.6.15" 20 bytes before "tcl_patchLevel", "8.6" after it.
    data = TCL_STRINGS + b"pointerSize\x008.6.15\x00\x00\x00\x00\x00\x00tcl_patchLevel\x00\x008.6\x00\x00\x00\x00\x00"
    (tcl,) = scan(data, [sig("Tcl")])
    assert (tcl.version, tcl.purl) == ("8.6.15", "pkg:generic/tcl@8.6.15")
    assert any(line.startswith("weak version 8.6.15 in ") for line in tcl.evidence)


def test_tcl_patch_level_far_from_the_variable_name_or_without_tcl_is_not_used():
    far = TCL_STRINGS + b"8.6.15\x00" + b"\x00" * 200 + b"tcl_patchLevel\x00"
    (tcl,) = scan(far, [sig("Tcl")])
    assert tcl.version is None
    # A weak version alone never reports Tcl.
    assert scan(b"\x008.6.15\x00tcl_patchLevel\x00", [sig("Tcl")]) == []


# ------------------------------------------------------------------ zlib-ng


def zlibng_compat(gap: int, release: bytes = b"2.2.4") -> bytes:
    # CPython's zlibmodule: ZLIB_VERSION and ZLIBNG_VERSION 0x1bc bytes apart in .rdata.
    head = b"HACL\x00\x00\x00\x00lower\x00\x00\x001.3.1.zlib-ng\x00\x00\x00Z_TREES\x00"
    return head + b"\x00" * gap + b"1.0\x00" + release + b"\x00\x00\x00Z_RLE\x00"


def test_zlibng_compat_build_reports_the_release_not_the_api_version():
    (match,) = scan(zlibng_compat(0x180), [sig("zlib-ng")])
    assert (match.version, match.versions) == ("2.2.4", ("2.2.4",))
    assert match.detail("zlib API version") == "1.3.1.zlib-ng"
    assert match.purl == "pkg:generic/zlib-ng@2.2.4"
    assert any(line.startswith('zlib API version "1.3.1.zlib-ng" at ') for line in match.evidence)


def test_zlibng_release_too_far_from_the_api_version_is_not_used():
    (match,) = scan(zlibng_compat(2000), [sig("zlib-ng")])
    assert match.version is None and match.purl == "pkg:generic/zlib-ng"
    assert match.detail("zlib API version") == "1.3.1.zlib-ng"


def test_zlibng_release_of_another_series_is_not_used():
    (match,) = scan(zlibng_compat(16, b"2.1.6"), [sig("zlib-ng")])
    assert match.version is None


def test_zlibng_api_version_still_explains_zlib():
    data = zlibng_compat(16) + b"\x00incorrect header check\x00invalid distance too far back\x00"
    found = by_name(scan(data, SIGNATURES))
    assert "zlib" not in found and found["zlib-ng"].version == "2.2.4"


# ------------------------------------------------------------------ pattern options


def test_near_pattern_validation():
    pattern = VersionPattern(r"(\d\.\d)", near="marker", distance=100, encodings=["ascii"])
    assert pattern.effective_anchor == "marker" and pattern.encodings == ("ascii",)
    with pytest.raises(SignatureError, match="distance must be in"):
        VersionPattern(r"(\d\.\d)", near="marker")
    with pytest.raises(SignatureError, match="distance must be in"):
        VersionPattern(r"(\d\.\d)", near="marker", distance=4097)
    with pytest.raises(SignatureError, match="distance needs 'near'"):
        VersionPattern(r"ab(\d)", distance=5)
    with pytest.raises(SignatureError, match="takes no 'anchor'"):
        VersionPattern(r"ab(\d)", near="marker", distance=5, anchor="ab")
    with pytest.raises(SignatureError, match="near must be a string"):
        VersionPattern(r"ab(\d)", near=5, distance=5)  # type: ignore[arg-type]
    with pytest.raises(SignatureError, match="distance must be an int"):
        VersionPattern(r"ab(\d)", near="marker", distance=True)  # type: ignore[arg-type]
    with pytest.raises(SignatureError, match="needs an anchor"):
        VersionPattern(r"(\d\.\d)", near="m", distance=5)


def test_pattern_encoding_and_label_validation():
    with pytest.raises(SignatureError, match="unknown pattern encoding"):
        VersionPattern(r"ab(\d)", encodings=("utf8",))
    with pytest.raises(SignatureError, match="duplicate pattern encoding"):
        VersionPattern(r"ab(\d)", encodings=("ascii", "ascii"))
    with pytest.raises(SignatureError, match="pattern encodings must be a list or tuple"):
        VersionPattern(r"ab(\d)", encodings="ascii")  # type: ignore[arg-type]
    with pytest.raises(SignatureError, match="only identifier patterns take a label"):
        VersionPattern(r"ab(\d)", label="x")
    with pytest.raises(SignatureError, match="label must be 1-40"):
        VersionPattern(r"ab(\d)", identifier=True, label="x" * 41)
    with pytest.raises(SignatureError, match="label must be 1-40"):
        VersionPattern(r"ab(\d)", identifier=True, label=" padded")
    with pytest.raises(SignatureError, match="label must be a string"):
        VersionPattern(r"ab(\d)", identifier=True, label=1)  # type: ignore[arg-type]
    assert VersionPattern(r"ab(\d)", identifier=True, label="build id").label == "build id"


def near_sig(encodings=("ascii", "utf16le")):
    pattern = VersionPattern(r"(?<![\w.])(7\.\d\.\d)(?![\w.])", near="MARKER", distance=40, weak=True)
    return LibSignature(
        name="nearlib", version_patterns=(pattern,), error_strings=("nearlib error one", "nearlib error two"),
        encodings=encodings,
    )


def test_near_window_reaches_both_ways():
    strings = b"\x00nearlib error one\x00nearlib error two\x00"
    before = b"7.1.2\x00" + b"x" * 30 + b"MARKER\x00"
    after = b"MARKER\x00" + b"y" * 30 + b"\x007.3.4\x00"
    assert scan(strings + before, [near_sig()])[0].version == "7.1.2"
    assert scan(strings + after, [near_sig()])[0].version == "7.3.4"
    far = b"7.1.2\x00" + b"x" * 60 + b"MARKER\x00"
    assert scan(strings + far, [near_sig()])[0].version is None


def test_near_window_in_wide_text_counts_bytes():
    strings = b"\x00nearlib error one\x00nearlib error two\x00"
    wide = "MARKER yy 7.3.4 ".encode("utf-16-le") + b"\x00\x00"
    (match,) = scan(strings + b"\x00\x00" + wide, [near_sig()])
    assert match.version == "7.3.4"
    assert any("(UTF-16LE)" in line for line in match.evidence)
    too_far = ("MARKER" + " " * 20 + "7.3.4 ").encode("utf-16-le")  # 26 characters = 52 bytes away
    assert scan(strings + b"\x00\x00" + too_far, [near_sig()])[0].version is None


def test_pattern_encodings_restrict_the_search():
    pattern = VersionPattern(r"wlib (\d\.\d)", encodings=("ascii",))
    wide_only = LibSignature(name="wlib", version_patterns=(pattern,), encodings=("ascii", "utf16le"))
    assert scan("wlib 1.2".encode("utf-16-le"), [wide_only]) == []
    assert scan(b"wlib 1.2", [wide_only])[0].version == "1.2"


# ------------------------------------------------------------------ version symbols


def test_signature_version_symbol_validation():
    only = LibSignature(name="v", version_symbols=["v_version"])
    assert only.version_symbols == ("v_version",)
    with pytest.raises(SignatureError, match="cannot be both plain and packed"):
        LibSignature(name="v", version_symbols=("a_ver",), packed_version_symbols=("a_ver",))
    with pytest.raises(SignatureError, match="version_symbols must be 3-128"):
        LibSignature(name="v", version_symbols=("a b",))
    with pytest.raises(SignatureError, match="duplicate entry in packed_version_symbols"):
        LibSignature(name="v", packed_version_symbols=("abc", "abc"))


def test_version_texts_give_strong_versions():
    scanner = Scanner(SIGNATURES)
    assert "ZSTD_versionString" in scanner.version_symbol_names
    assert scanner.match_version_symbol(("_ZSTD_versionString", "other")) == "ZSTD_versionString"
    assert scanner.match_version_symbol("nothing") is None
    recorded = scanner.add_version_texts(
        [
            (0x1000, "ZSTD_versionString", "1.5.7"),
            (0x1000, "ZSTD_versionString", "1.5.7"),  # the same text twice counts once
            (0x1000, "ZSTD_versionString", "zstd"),  # not a version: ignored
            (0x2000, "_xmlParserVersion", "20914-GITv2.9.14"),
            (0x2100, "xmlParserVersion", "2091"),  # not packed: ignored
            (0x3000, "BZ2_bzlibVersion", "1.0.8, 13-Jul-2019"),
            (0x4000, "event_get_version", "2.1.12-stable"),
            (0x5000, "vpx_codec_version_str", "v1.13.1"),
            (0x6000, "unknown_function", "9.9.9"),
            (0x7000, "LZ4_versionString", "1" * 200),  # too long
        ]
    )
    assert recorded == 5
    found = by_name(scanner.results())
    zstd = found["Zstandard"]
    assert (zstd.version, zstd.confidence) == ("1.5.7", 0.6)
    assert zstd.evidence == ('version 1.5.7 from the version function ZSTD_versionString (returns "1.5.7") at 0x1000',)
    assert [(hit.kind, hit.offset) for hit in zstd.hits] == [("symbol", 0x1000)]
    assert zstd.cpe == "cpe:2.3:a:facebook:zstandard:1.5.7:*:*:*:*:*:*:*"
    assert found["libxml2"].version == "2.9.14"
    assert found["bzip2"].version == "1.0.8"
    assert found["libevent"].version == "2.1.12-stable"
    assert found["libvpx"].version == "1.13.1"
    assert "LZ4" not in found


def test_packed_versions_strip_leading_zeros():
    scanner = Scanner([sig("libxml2")])
    scanner.add_version_texts([(0x10, "xmlParserVersion", "21304")])
    assert scanner.results()[0].version == "2.13.4"


def test_version_text_validation_and_limits(monkeypatch):
    scanner = Scanner([sig("Zstandard")])
    with pytest.raises(ParseError, match="symbol address must be a non-negative int"):
        scanner.add_version_texts([(-1, "ZSTD_versionString", "1.5.7")])
    with pytest.raises(ParseError, match="must be strings"):
        scanner.add_version_texts([(1, "ZSTD_versionString", b"1.5.7")])  # type: ignore[list-item]
    with pytest.raises(ParseError, match="unknown address space"):
        scanner.add_version_texts([], space="heap")
    monkeypatch.setattr(scanner_module, "MAX_VERSION_TEXTS", 2)
    texts = [(index, "ZSTD_versionString", f"1.5.{index}") for index in range(5)]
    assert scanner.add_version_texts(texts) == 2
    assert any("version symbols: only the first 2 texts" in item for item in scanner.stats.limited)


def test_version_texts_per_signature_are_capped():
    from lib_fingerprint.core.scanner import ScanOptions

    scanner = Scanner([sig("Zstandard")], ScanOptions(max_version_hits=2))
    assert scanner.add_version_texts([(index, "ZSTD_versionString", f"1.5.{index}") for index in range(4)]) == 2


def test_a_scanner_without_version_symbols():
    scanner = Scanner([LibSignature(name="plain", error_strings=("plain error one", "plain error two"))])
    assert scanner.version_symbol_names == frozenset()
    assert scanner.add_version_texts([(1, "ZSTD_versionString", "1.5.7")]) == 0


def test_version_text_only_signatures_are_not_explained_constants():
    # A library known from a version text is not dropped as "only constants".
    scanner = Scanner([sig("zlib")])
    scanner.add_version_texts([(0x10, "zlibVersion", "1.3.1")])
    assert scanner.results()[0].version == "1.3.1"
    assert scanner._only_explained_constants("zlib", set()) is False


# ------------------------------------------------------------------ ports (Go modules, Rust crates)


def go_blob(*deps):
    modinfo = format_modinfo("example.com/app", "v1.0.0", [(path, "v3.0.1") for path in deps])
    return build_go_buildinfo("go1.22.1", modinfo)


def test_ported_by_validation():
    sig_ = LibSignature(name="p", error_strings=("p error one", "p error two"), ported_by=["gopkg.in/yaml.v3"])
    assert sig_.ported_by == ("gopkg.in/yaml.v3",)
    with pytest.raises(SignatureError, match="ported_by entry"):
        LibSignature(name="p", error_strings=("p error one", "p error two"), ported_by=("has space",))
    with pytest.raises(SignatureError, match="at most 32 ported_by"):
        LibSignature(name="p", error_strings=("p error one", "p error two"), ported_by=[f"m{i}" for i in range(33)])


def test_go_port_explains_the_c_library_strings():
    scanner = Scanner(SIGNATURES)
    scanner.feed(go_blob("gopkg.in/yaml.v3") + LIBYAML_STRINGS)
    found = by_name(scanner.results())
    assert "LibYAML" not in found and "gopkg.in/yaml.v3" in found
    assert any(
        note.startswith("LibYAML was not reported: its strings are explained by the Go module gopkg.in/yaml.v3")
        for note in scanner.stats.notes
    )


def test_go_binary_without_the_port_module_demotes_the_c_library():
    plain = scan(LIBYAML_STRINGS, [sig("LibYAML")])[0]
    scanner = Scanner([sig("LibYAML"), sig("Go runtime")])
    scanner.feed(go_blob("github.com/other/mod") + LIBYAML_STRINGS)
    yaml = by_name(scanner.results())["LibYAML"]
    assert yaml.confidence == pytest.approx(round(plain.confidence * PORT_DEMOTION, 4))
    assert yaml.evidence[-1].startswith("note: this is a Go binary and no symbol or version of LibYAML itself")


def test_own_symbols_keep_the_c_library_in_a_go_binary():
    scanner = Scanner([sig("LibYAML")])
    scanner.feed(go_blob("gopkg.in/yaml.v3") + LIBYAML_STRINGS)
    scanner.add_symbols([(0x10, ("yaml_parser_parse",))])
    yaml = by_name(scanner.results())["LibYAML"]
    assert not any(line.startswith("note: this is a Go binary") for line in yaml.evidence)


def test_own_version_keeps_the_c_library():
    scanner = Scanner([sig("LibYAML")])
    scanner.feed(go_blob("gopkg.in/yaml.v3") + LIBYAML_STRINGS)
    scanner.add_version_texts([(0x10, "yaml_get_version_string", "0.2.5")])
    assert by_name(scanner.results())["LibYAML"].version == "0.2.5"


def test_rust_crate_port_and_rust_binary_demotion():
    crate = b"registry/src/index.crates.io-6f17d22bba15001f/unsafe-libyaml-0.2.11/src/scanner.rs\x00"
    found = by_name(scan(crate + LIBYAML_STRINGS, [sig("LibYAML")]))
    assert "LibYAML" not in found and "unsafe-libyaml" in found
    rustc = b"/rustc/" + b"a" * 40 + b"/library/core/src/panicking.rs\x00"
    yaml = by_name(scan(rustc + LIBYAML_STRINGS, [sig("LibYAML")]))["LibYAML"]
    assert "this is a Rust binary" in yaml.evidence[-1]


def test_go_packages_from_symbols_mark_a_go_binary():
    scanner = Scanner([sig("LibYAML")])
    scanner.feed(LIBYAML_STRINGS)
    # Go escapes the dot of the last path element in symbol names.
    scanner.add_symbols([(0x100, ("gopkg.in/yaml%2ev3.(*parser).parse",))])
    assert "LibYAML" not in by_name(scanner.results())  # the package (from symbols) is the port


def test_c_binary_is_not_affected_by_ports():
    (yaml,) = scan(LIBYAML_STRINGS, [sig("LibYAML")])
    assert not any(line.startswith("note:") for line in yaml.evidence)


# ------------------------------------------------------------------ Go module provenance


def test_modules_are_attributed_to_the_build_information_not_the_sentinel_copy():
    modinfo = format_modinfo("example.com/app", "v1.0.0", [("golang.org/x/text", "v0.14.0")])
    copy = _MODINFO_START + modinfo.encode() + _MODINFO_END
    blob = build_go_buildinfo("go1.22.1", modinfo)
    data = copy + b"\x00" * (4096 - len(copy)) + blob  # the rodata copy sorts first
    matches = [m for m in scan(data, [sig("Go runtime")]) if m.category == "go-module"]
    assert [m.detail("source") for m in matches] == ["inline", "inline"]
    assert all("in Go build info at 0x1000" in m.evidence[0] for m in matches)


def test_a_different_sentinel_copy_is_still_reported():
    other = format_modinfo("example.com/tool", "v2.0.0", [("example.com/extra", "v1.1.1")])
    copy = _MODINFO_START + other.encode() + _MODINFO_END
    blob = build_go_buildinfo("go1.22.1", format_modinfo("example.com/app", "v1.0.0"))
    data = copy + b"\x00" * (4096 - len(copy)) + blob
    sources = {m.lib: m.detail("source") for m in scan(data, [sig("Go runtime")]) if m.category == "go-module"}
    assert sources == {"example.com/app": "inline", "example.com/tool": "modinfo", "example.com/extra": "modinfo"}


# ------------------------------------------------------------------ values shown as stored


def test_go_settings_are_plain_in_every_format():
    modinfo = format_modinfo("example.com/app", "v1.0.0", (), [("-ldflags", '"-s -w"')])
    scanner = Scanner([sig("Go runtime")], address_space="file")
    scanner.feed(build_go_buildinfo("go1.22.1", modinfo))
    report = Report(matches=tuple(scanner.results()), address_space="file", stats=scanner.stats)
    text = to_text(report)
    assert 'build -ldflags: "-s -w"' in text and "\\" not in text
    assert text.count('"-s -w"') == 1  # once (a detail), not also as an evidence line
    markdown = to_markdown(report)
    assert '- build -ldflags: "-s -w"' in markdown
    document = json.loads(to_cyclonedx(report))
    runtime = next(c for c in document["components"] if c["name"] == "Go runtime")
    values = [p["value"] for p in runtime["properties"]]
    assert values.count('"-s -w"') == 1 and not any("ldflags" in v for v in values if v != '"-s -w"')


def test_plain_text():
    assert plain_text(b'a"b\\c') == 'a"b\\c'
    assert plain_text(b"\x00\tx\xff") == "??x?"
    assert plain_text(b"abcdef", 3) == "abc..."
    assert plain_text(b"abc", -1) == "..."
    assert plain_text(b"") == ""


def test_detail_keys_are_printable_and_values_keep_their_text():
    assert scanner_module._details([("k\x01", "a\\b\x02")]) == (("k\\x01", "a\\b?"),)


# ------------------------------------------------------------------ numeric version functions


@pytest.mark.parametrize(
    "value,kind,expected",
    [
        (10507, "decimal", "1.5.7"),  # ZSTD_versionNumber
        (10904, "decimal", "1.9.4"),  # LZ4_versionNumber
        (0x010401, "bytes", "1.4.1"),  # WebPGetDecoderVersion
        (0x000601, "bytes", "0.6.1"),
        (0x1001000, "brotli", "1.1.0"),  # BROTLI_VERSION
        (0x1000009, "brotli", "1.0.9"),
        (0, "decimal", None),
        (-5, "bytes", None),
        (1 << 32, "brotli", None),
        (0x01000000, "bytes", None),  # does not fit three bytes
        (1_000_000, "decimal", None),  # major 100
        (0x10003E8, "brotli", None),  # patch 1000
        (0x40, "brotli", None),  # 0.0.64: a mask or an offset
    ],
)
def test_numeric_versions(value, kind, expected):
    assert scanner_module._numeric_version(value, kind) == expected


def test_numeric_version_signature_validation():
    ok = LibSignature(name="n", numeric_version_symbols=("n_version",), numeric_version_format="bytes")
    assert ok.numeric_version_symbols == ("n_version",)
    with pytest.raises(SignatureError, match="go together"):
        LibSignature(name="n", numeric_version_symbols=("n_version",))
    with pytest.raises(SignatureError, match="go together"):
        LibSignature(name="n", error_strings=("n error one", "n error two"), numeric_version_format="decimal")
    with pytest.raises(SignatureError, match="unknown numeric_version_format"):
        LibSignature(name="n", numeric_version_symbols=("n_version",), numeric_version_format="hex")
    with pytest.raises(SignatureError, match="both a string and a number"):
        LibSignature(name="n", version_symbols=("n_version",), numeric_version_symbols=("n_version",),
                     numeric_version_format="decimal")


def test_add_version_numbers():
    scanner = Scanner(SIGNATURES)
    assert scanner.returns_number("BrotliDecoderVersion") and not scanner.returns_number("ZSTD_versionString")
    assert not scanner.returns_number("unknown")
    recorded = scanner.add_version_numbers(
        [
            (0x100, "BrotliDecoderVersion", 0x1001000),
            (0x100, "BrotliDecoderVersion", 0x1000),  # a smaller constant of the same function (0.1.0)
            (0x200, "_ZSTD_versionNumber", 10507),
            (0x300, "ZSTD_versionString", 10507),  # a text function: numbers are ignored
            (0x400, "nothing", 10507),
            (0x500, "WebPGetDecoderVersion", 0x7FFFFFFF),  # implausible
        ]
    )
    assert recorded == 2
    libs = by_name(scanner.results())
    assert libs["Brotli"].version == "1.1.0" and libs["Brotli"].versions == ("1.1.0",)  # the largest constant
    assert libs["Zstandard"].evidence[0] == (
        "version 1.5.7 from the version function ZSTD_versionNumber (returns 10507) at 0x200"
    )
    assert "libwebp" not in libs
    # A text function given text and numeric functions given text: each only takes its own kind.
    assert scanner.add_version_texts([(0x100, "BrotliDecoderVersion", "1.1.0")]) == 0


def test_add_version_numbers_validation(monkeypatch):
    scanner = Scanner([sig("Brotli")])
    with pytest.raises(ParseError, match="symbol address must be"):
        scanner.add_version_numbers([(None, "BrotliDecoderVersion", 1)])  # type: ignore[list-item]
    with pytest.raises(ParseError, match="values ints"):
        scanner.add_version_numbers([(1, "BrotliDecoderVersion", "1")])  # type: ignore[list-item]
    with pytest.raises(ParseError, match="values ints"):
        scanner.add_version_numbers([(1, "BrotliDecoderVersion", True)])  # type: ignore[list-item]
    monkeypatch.setattr(scanner_module, "MAX_VERSION_TEXTS", 1)
    assert scanner.add_version_numbers([(1, "BrotliDecoderVersion", 0x1001000)] * 3) == 1
    assert scanner.add_version_numbers([(2, "BrotliDecoderVersion", 0x1001000)]) == 0  # over the limit
    assert any("only the first 1 texts" in item for item in scanner.stats.limited)
