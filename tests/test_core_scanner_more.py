"""Scanner features: encodings, terminated and weighted strings, symbols, paths, identifiers,
Go pointer format and sentinels, Rust toolchain, ESP-IDF, supersedes, unattributed constants,
hidden-candidate notes, address spaces and evidence locations."""

from __future__ import annotations

import random
import struct

import pytest

from lib_fingerprint.core import scanner as scanner_module
from lib_fingerprint.core.errors import ParseError
from lib_fingerprint.core.extractors import (
    ESP_APP_DESC_MAGIC,
    build_go_buildinfo,
    build_go_pointer_header,
    format_modinfo,
)
from lib_fingerprint.core import extractors
from lib_fingerprint.core.models import MAX_TEXT_LENGTH, LibSignature, Report, VersionPattern
from lib_fingerprint.core.reporter import from_json, to_json
from lib_fingerprint.core.scanner import (
    GO_PACKAGE_CONFIDENCE,
    P_STRING,
    P_SYMBOL,
    P_VERSION,
    RUST_CRATE_CONFIDENCE,
    RUST_SYMBOL_CONFIDENCE,
    ScanOptions,
    Scanner,
    scan,
    score,
)
from lib_fingerprint.core.signatures import SIGNATURES

AES_HEAD = bytes(range(0x10, 0x30))
TABLE_B = bytes(range(0x40, 0x60))


def le(text: str) -> bytes:
    return text.encode("utf-16-le")


def strings_sig(name, *strings, **changes):
    return LibSignature(name=name, error_strings=strings, **changes)


def located(match, index=0):
    """The address text each location of evidence line ``index`` points at."""
    line = match.evidence[index]
    return [(line[loc.start : loc.end], loc.offset, loc.space) for loc in match.locations if loc.line == index]


def go_sig():
    return LibSignature(name="Go runtime", extractor="go-buildinfo", category="runtime")


# ------------------------------------------------------------------ options and scoring


def test_score_with_symbols_and_weights():
    assert score(strong=False, weak=False, strings=0, constants=0, symbols=3) == round(1 - (1 - P_SYMBOL) ** 3, 4)
    assert score(strong=False, weak=False, strings=1.5, constants=0) == round(1 - (1 - P_STRING) ** 1.5, 4)
    assert score(strong=True, weak=False, strings=0, constants=0, symbols=-2) == P_VERSION


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"min_symbol_hits": 0}, "min_symbol_hits"),
        ({"min_symbol_hits": 65}, "min_symbol_hits"),
        ({"encodings": ()}, "encodings"),
        ({"encodings": ("ascii", "ascii")}, "encodings"),
        ({"encodings": ("latin1",)}, "encodings"),
        ({"encodings": "ascii"}, "encodings"),
        ({"source_paths": 1}, "source_paths must be a bool"),
        ({"symbol_modules": None}, "symbol_modules must be a bool"),
    ],
)
def test_scan_options_validate_new_fields(changes, message):
    with pytest.raises(ParseError, match=message):
        ScanOptions(**changes)


def test_scan_options_accept_an_encoding_list():
    assert ScanOptions(encodings=["ascii", "utf16be"]).encodings == ("ascii", "utf16be")


def test_scanner_rejects_bad_address_spaces():
    with pytest.raises(ParseError, match="address space"):
        Scanner([], address_space="physical")
    scanner = Scanner([])
    with pytest.raises(ParseError, match="address space"):
        scanner.feed(b"", space="disk")
    with pytest.raises(ParseError, match="address space"):
        scanner.add_symbols([], space="disk")
    assert scanner.address_space == "virtual"


def test_progress_is_reported_per_region():
    sigs = [strings_sig(f"lib{i}", f"lib{i} first error", f"lib{i} second error") for i in range(40)]
    seen = []
    Scanner(sigs).feed(b"\x00" * 64, progress=seen.append)
    assert seen == sorted(seen) and seen[-1] == 1.0 and len(seen) >= 3 and 0 < seen[0] < 1


# ------------------------------------------------------------------ encodings


def test_utf16le_strings_are_found_and_labelled():
    sig = strings_sig("crt", "Microsoft Visual C++ Runtime Library", "Runtime Error!\n\nProgram: ")
    data = b"\x00" * 6 + le("Microsoft Visual C++ Runtime Library") + b"\x00\x00" + b"Runtime Error!\n\nProgram: \x00"
    (match,) = scan(data, [sig])
    assert match.evidence == (
        'string "Microsoft Visual C++ Runtime Library" at 0x6 (UTF-16LE)',
        'string "Runtime Error!\\n\\nProgram: " at 0x50',
    )
    wide = [hit for hit in match.hits if hit.encoding]
    assert [(hit.offset, hit.length, hit.encoding) for hit in wide] == [(6, 72, "utf16le")]


def test_ascii_only_scans_do_not_see_wide_text():
    sig = strings_sig("crt", "first wide message", "second wide message")
    data = le("first wide message") + b"\x00\x00" + le("second wide message")
    assert scan(data, [sig], ScanOptions(encodings=("ascii",))) == []
    # A signature can ask for an encoding itself, whatever the scan default.
    wide_sig = strings_sig("crt", "first wide message", "second wide message", encodings=("utf16le",))
    assert [m.lib for m in scan(data, [wide_sig], ScanOptions(encodings=("ascii",)))] == ["crt"]


def test_utf16be_signature():
    sig = strings_sig("be", "big endian error", "second message here", encodings=("utf16be",))
    data = b"\x00\x00" + "big endian error".encode("utf-16-be") + b"\x00\x00" + "second message here".encode("utf-16-be")
    (match,) = scan(data, [sig])
    assert match.evidence[0].endswith("(UTF-16BE)")
    assert {hit.encoding for hit in match.hits} == {"utf16be"}


def test_version_pattern_in_wide_text():
    sig = LibSignature(name="widelib", version_patterns=(VersionPattern(r"WideLib v(\d+\.\d+\.\d+)"),))
    data = b"\x90" * 4 + le("WideLib v2.3.4 build") + b"\x00\x00"
    (match,) = scan(data, [sig])
    assert match.version == "2.3.4"
    assert match.evidence == ('version 2.3.4 in "WideLib v2.3.4 build" at 0x4 (UTF-16LE)',)
    (hit,) = match.hits
    assert (hit.kind, hit.offset, hit.length, hit.encoding) == ("version", 4, 28, "utf16le")


def test_short_anchor_is_searched_in_the_raw_buffer():
    # The anchor "v." is shorter than an indexed run; a match between non-text bytes is still found.
    sig = LibSignature(name="tiny", version_patterns=(VersionPattern(r"v\.(\d)", anchor="v."),))
    (match,) = scan(b"\x01v.7\x01", [sig])
    assert match.version == "7"


# ------------------------------------------------------------------ terminated and weighted strings


def test_terminated_strings_need_a_nul_after_them():
    sig = strings_sig(
        "pcre", "nothing to repeat", "missing ) at end", terminated_strings=("nothing to repeat",)
    )
    inside = b"there is nothing to repeat here\x00missing ) at end\x00"
    assert scan(inside, [sig]) == []
    whole = b"\x00nothing to repeat\x00missing ) at end\x00"
    assert [m.lib for m in scan(whole, [sig])] == ["pcre"]
    at_region_end = b"missing ) at end\x00nothing to repeat"
    assert [m.lib for m in scan(at_region_end, [sig])] == ["pcre"]


def test_terminated_wide_strings():
    sig = strings_sig("w", "wide message one", "wide message two", terminated_strings=("wide message one",))
    good = le("wide message one") + b"\x00\x00" + le("wide message two")
    bad = le("wide message one!") + b"\x00\x00" + le("wide message two")
    assert [m.lib for m in scan(good, [sig])] == ["w"]
    assert scan(bad, [sig]) == []


def test_string_weights_count_toward_detection_and_confidence():
    banner = "UniqueLib (c) its authors"
    sig = strings_sig("unique", banner, "uniquelib: out of memory", string_weights=(2.0, 1.0))
    (match,) = scan(banner.encode() + b"\x00", [sig])
    assert match.confidence == score(strong=False, weak=False, strings=2.0, constants=0)
    generic = strings_sig("generic", "generic failure one", "generic failure two", string_weights=(0.5, 0.5))
    assert scan(b"generic failure one\x00generic failure two\x00", [generic]) == []


def test_per_signature_min_string_hits():
    sig = strings_sig("strict", "strict error one", "strict error two", "strict error three", min_string_hits=3)
    two = b"strict error one\x00strict error two\x00"
    assert scan(two, [sig]) == []
    assert [m.lib for m in scan(two + b"strict error three\x00", [sig])] == ["strict"]
    loose = strings_sig("loose", "loose error one", "loose error two", min_string_hits=1)
    assert [m.lib for m in scan(b"loose error one\x00", [loose], ScanOptions(min_string_hits=5))] == ["loose"]


def test_constant_weights():
    sig = LibSignature(
        name="tables", error_strings=("tables: error one", "tables: error two"), constants=(AES_HEAD,),
        constant_weights=(3.0,),
    )
    (match,) = scan(b"tables: error one\x00tables: error two\x00" + AES_HEAD, [sig])
    assert match.confidence == score(strong=False, weak=False, strings=2, constants=3.0)


# ------------------------------------------------------------------ address spaces and locations


def test_regions_in_another_address_space():
    sig = strings_sig("lib", "lib: first problem", "lib: second problem")
    scanner = Scanner([sig])  # a virtual-address report
    scanner.feed(b"\x00lib: first problem\x00", 0x400000)
    scanner.feed(b"lib: second problem\x00", 0x20, space="file")
    (match,) = scanner.results()
    assert match.evidence == (
        'string "lib: first problem" at 0x400001',
        'string "lib: second problem" at file offset 0x20',
    )
    assert located(match, 0) == [("0x400001", 0x400001, "")]
    assert located(match, 1) == [("0x20", 0x20, "file")]
    assert [(hit.offset, hit.space) for hit in match.hits] == [(0x400001, ""), (0x20, "file")]
    assert match.first_offset == 0x400001


def test_same_offset_in_two_spaces_is_two_occurrences():
    sig = strings_sig("lib", "lib: first problem", "lib: second problem")
    data = b"lib: first problem\x00lib: second problem\x00"
    scanner = Scanner([sig], address_space="file")
    scanner.feed(data, 0x10)
    scanner.feed(data, 0x10, space="virtual")
    scanner.feed(data, 0x10, space="file")  # the report's own space: same as the first feed
    (match,) = scanner.results()
    assert match.evidence[0] == 'string "lib: first problem" at 0x10 (+1 more)'
    assert sorted((hit.space, hit.offset) for hit in match.hits if hit.text == "lib: first problem") == [
        ("", 0x10), ("virtual", 0x10),
    ]


def test_every_location_points_at_its_address_text():
    sigs = [
        LibSignature(
            name="zlib",
            version_patterns=(VersionPattern(r"inflate (\d+\.\d+) Copyright"),),
            error_strings=("incorrect header check", "invalid block type"),
            constants=(AES_HEAD,),
            symbols=("inflateInit_", "inflateEnd", "inflateReset"),
            path_names=("zlib",),
        )
    ]
    data = b"inflate 1.3 Copyright\x00incorrect header check\x00invalid block type\x00/zlib-1.3/x.c\x00" + AES_HEAD
    scanner = Scanner(sigs)
    scanner.feed(data, 0x1000)
    scanner.add_symbols([(0x5000, ("inflateInit_",)), (0x5010, ("inflateEnd",)), (0x5020, ("inflateReset",))])
    (match,) = scanner.results()
    assert len(match.locations) == len(match.evidence)
    for loc in match.locations:
        assert match.evidence[loc.line][loc.start : loc.end] == f"{loc.offset:#x}"


def test_clipped_evidence_keeps_only_intact_locations():
    evidence = scanner_module._Evidence()
    evidence.add("x" * (MAX_TEXT_LENGTH - 5) + " at ", ("", 0x123456))
    assert evidence.lines[0].endswith("...") and evidence.locations == []
    evidence.add("short at ", ("file", 0x10), " tail")
    assert evidence.locations[0].line == 1 and evidence.locations[0].space == "file"
    for _ in range(scanner_module.MAX_EVIDENCE + 3):
        evidence.add("more")
    assert len(evidence.lines) == scanner_module.MAX_EVIDENCE


# ------------------------------------------------------------------ symbols


def symbol_sig(**changes):
    values = {"name": "SQLite", "symbol_prefixes": ("sqlite3_",), "category": "database"}
    values.update(changes)
    return LibSignature(**values)


def test_symbols_detect_a_library():
    scanner = Scanner([symbol_sig()])
    count = scanner.add_symbols(
        [
            (0x401000, ("sqlite3_open",)),
            (0x401100, ("_sqlite3_prepare_v2", "sqlite3_prepare_v2")),
            (0x401200, "sqlite3_step"),
            (0x401300, ("unrelated",)),
            (0x401400, ("", None)),
        ]
    )
    assert count == 5
    (match,) = scanner.results()
    assert match.confidence == score(strong=False, weak=False, strings=0, constants=0, symbols=3)
    assert match.evidence == (
        "3 matching symbol(s), first sqlite3_open at 0x401000 (also _sqlite3_prepare_v2, sqlite3_step)",
    )
    assert [(hit.kind, hit.offset, hit.space) for hit in match.hits] == [
        ("symbol", 0x401000, ""), ("symbol", 0x401100, ""), ("symbol", 0x401200, ""),
    ]


def test_too_few_symbols_are_only_noted():
    scanner = Scanner([symbol_sig()])
    scanner.add_symbols([(0x10, ("sqlite3_open",)), (0x20, ("sqlite3_close",))])
    assert scanner.results() == []
    assert any("SQLite" in note and "too little evidence" in note for note in scanner.stats.notes)
    lenient = Scanner([symbol_sig()], ScanOptions(min_symbol_hits=2))
    lenient.add_symbols([(0x10, ("sqlite3_open",)), (0x20, ("sqlite3_close",))])
    assert [m.lib for m in lenient.results()] == ["SQLite"]


def test_symbol_hits_in_a_file_offset_report_are_virtual():
    scanner = Scanner([symbol_sig()], address_space="file")
    scanner.add_symbols([(a, (f"sqlite3_f{a}",)) for a in (0x10, 0x20, 0x30)])
    (match,) = scanner.results()
    assert match.evidence[0].startswith("3 matching symbol(s), first sqlite3_f16 at address 0x10")
    assert {hit.space for hit in match.hits} == {"virtual"}
    assert match.first_offset is None


def test_symbols_add_to_string_evidence():
    sig = symbol_sig(error_strings=("database disk image is malformed", "attempt to write a readonly database"))
    scanner = Scanner([sig])
    scanner.feed(b"database disk image is malformed\x00attempt to write a readonly database\x00")
    scanner.add_symbols([(0x10, ("sqlite3_open",))])
    (match,) = scanner.results()
    assert match.confidence == score(strong=False, weak=False, strings=2, constants=0, symbols=1)


def test_symbol_address_validation_and_limit(monkeypatch):
    scanner = Scanner([symbol_sig()])
    with pytest.raises(ParseError, match="symbol address"):
        scanner.add_symbols([(-1, ("sqlite3_open",))])
    with pytest.raises(ParseError, match="symbol address"):
        scanner.add_symbols([("0x10", ("sqlite3_open",))])
    monkeypatch.setattr(scanner_module, "MAX_SYMBOLS", 3)
    limited = Scanner([symbol_sig()])
    assert limited.add_symbols([(i, (f"sqlite3_{i}",)) for i in range(10)]) == 3
    assert limited.stats.limited == ("symbols: only the first 3 symbols were examined",)


def test_symbols_per_signature_are_capped(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_SYMBOLS_PER_SIGNATURE", 4)
    scanner = Scanner([symbol_sig()])
    scanner.add_symbols([(i, (f"sqlite3_{i}",)) for i in range(10)])
    assert scanner.results()[0].evidence[0].startswith("at least 4 matching symbol(s)")
    assert "SQLite: only the first 4 matching symbols are recorded" in scanner.stats.limited


def test_go_packages_from_symbols_without_build_info():
    scanner = Scanner([go_sig()])
    scanner.add_symbols(
        [
            (0x1000, ("github.com/spf13/cobra.(*Command).Execute",)),
            (0x0F00, ("github.com/spf13/cobra/doc.GenMarkdown",)),
            (0x2000, ("golang.org/x/net/http2.(*Framer).ReadFrame",)),
            (0x3000, ("runtime.main",)),
        ]
    )
    matches = scanner.results()
    assert [(m.lib, m.version, m.category, m.confidence) for m in matches] == [
        ("github.com/spf13/cobra", None, "go-module", GO_PACKAGE_CONFIDENCE),
        ("golang.org/x/net", None, "go-module", GO_PACKAGE_CONFIDENCE),
    ]
    cobra = matches[0]
    assert cobra.evidence == (
        "2 function symbol(s) in Go package(s) of github.com/spf13/cobra, first github.com/spf13/cobra/doc.GenMarkdown"
        " at 0xf00",
    )
    assert cobra.detail("role") == "package seen in symbols" and cobra.detail("symbols") == "2"
    assert [value for key, value in cobra.details if key == "package"] == [
        "github.com/spf13/cobra", "github.com/spf13/cobra/doc",
    ]
    assert cobra.purl == "pkg:golang/github.com/spf13/cobra"


def test_build_info_modules_take_precedence_over_symbol_packages():
    scanner = Scanner([go_sig()])
    scanner.feed(build_go_buildinfo("go1.21.0", format_modinfo("a.io/app", "v1.0.0")))
    scanner.add_symbols([(0x1000, ("github.com/x/y.F",))])
    assert [m.lib for m in scanner.results() if m.category == "go-module"] == ["a.io/app"]


def test_symbol_modules_can_be_switched_off():
    scanner = Scanner([go_sig()], ScanOptions(symbol_modules=False))
    scanner.add_symbols([(0x1000, ("github.com/x/y.F",)), (0x2000, ("_RNvC5tokio3run",))])
    assert scanner.results() == []


def test_go_package_count_is_capped(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_GO_PACKAGES", 2)
    scanner = Scanner([go_sig()])
    scanner.add_symbols([(i, (f"example.com/m{i}/p.F",)) for i in range(5)])
    assert len(scanner.results()) == 2


def test_rust_crates_from_symbols():
    scanner = Scanner([])
    scanner.feed(b"registry/src/index.crates.io-6f17d22bba15001f/serde_json-1.0.108/src/de.rs\x00", 0x100)
    scanner.add_symbols(
        [
            (0x2000, ("_ZN10serde_json2de8from_str17h0123456789abcdefE",)),
            (0x2100, ("_ZN10serde_json5value2to17h0123456789abcdefE",)),
            (0x3000, ("_RNvCs1_5tokio3run",)),
            (0x2F00, ("_RNvCs1_5tokio4main",)),
            (0x4000, ("_ZN3std2io5print17h0123456789abcdefE",)),
        ]
    )
    matches = {m.lib: m for m in scanner.results()}
    assert set(matches) == {"serde_json", "tokio"}
    serde = matches["serde_json"]
    assert serde.confidence == RUST_CRATE_CONFIDENCE and serde.version == "1.0.108"
    assert serde.evidence[1] == "2 mangled symbol(s) of the crate, first at 0x2000"
    tokio = matches["tokio"]
    assert (tokio.version, tokio.confidence) == (None, RUST_SYMBOL_CONFIDENCE)
    assert tokio.evidence == ("2 mangled symbol(s) of crate tokio, first _RNvCs1_5tokio4main at 0x2f00",)
    assert tokio.details == (("source", "symbols"), ("symbols", "2")) and tokio.purl == "pkg:cargo/tokio"


def test_rust_symbol_crate_count_is_capped(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_RUST_SYMBOL_CRATES", 1)
    scanner = Scanner([])
    scanner.add_symbols([(1, ("_RNvC5alpha1f",)), (2, ("_RNvC5bravo1f",))])
    assert [m.lib for m in scanner.results()] == ["alpha"]


# ------------------------------------------------------------------ source paths and identifiers


def test_source_path_version_is_strong_evidence():
    sig = LibSignature(name="OpenSSL", path_names=("openssl",), category="crypto", cpe="cpe:2.3:a:openssl:openssl:{version}:*:*:*:*:*:*:*")
    data = b"\x00../openssl-3.0.8/crypto/evp/evp_enc.c\x00/x/openssl-3.0.8/ssl/s3.c\x00"
    (match,) = scan(data, [sig])
    assert (match.version, match.confidence) == ("3.0.8", P_VERSION)
    # One path per name and version is kept per region (the first one).
    assert match.evidence == ('source path "/openssl-3.0.8" names version 3.0.8 at 0x3',)
    assert match.hits[0].kind == "path"
    assert match.purl == "pkg:generic/openssl@3.0.8"
    assert match.cpe == "cpe:2.3:a:openssl:openssl:3.0.8:*:*:*:*:*:*:*"
    assert scan(data, [sig], ScanOptions(source_paths=False)) == []


def test_source_path_names_shared_by_two_signatures():
    first = LibSignature(name="one", path_names=("shared",))
    second = LibSignature(name="two", path_names=("shared", "other"))
    matches = scan(b"/src/shared-1.0/a.c\x00", [first, second])
    assert sorted(m.lib for m in matches) == ["one", "two"]


def test_source_path_hits_are_capped():
    sig = LibSignature(name="z", path_names=("zlib",))
    data = b"\x00".join(f"/zlib-1.{i}/x".encode() for i in range(10))
    (match,) = scan(data, [sig], ScanOptions(max_version_hits=3))
    assert len(match.versions) == 3


def test_identifier_pattern_is_strong_and_reported_as_a_detail():
    sig = LibSignature(
        name="SQLite",
        version_patterns=(
            VersionPattern(r"(20\d\d-\d\d-\d\d [0-9a-f]{8})", anchor="20", identifier=True),
            VersionPattern(r"(?<![^\x00])(3\.\d{1,2}\.\d{1,2})\x00", anchor="3.", weak=True),
        ),
    )
    data = b"\x002023-05-16 831d0fb2\x00"
    (match,) = scan(data, [sig])
    assert match.version is None and match.confidence == P_VERSION
    assert match.details == (("identifier", "2023-05-16 831d0fb2"),)
    assert match.evidence == ('identifier "2023-05-16 831d0fb2" at 0x1',)
    assert match.hits[0].kind == "identifier"
    (with_version,) = scan(data + b"3.42.0\x00", [sig])
    assert with_version.version == "3.42.0"
    assert with_version.evidence[0] == 'weak version 3.42.0 in "3.42.0" at 0x15'


# ------------------------------------------------------------------ Rust toolchain and ESP-IDF


COMMIT = "ed61e7d7e242494fb7057f2657300d9e77bb4fcb"


def rust_sig():
    return LibSignature(name="Rust standard library", extractor="rust-toolchain", category="runtime")


def test_rust_toolchain_commit():
    path = f"/rustc/{COMMIT}/library/core/src/panicking.rs".encode()
    scanner = Scanner([rust_sig()])
    scanner.feed(path + b"\x00" + path, 0x100)
    scanner.feed(path + b"\x00" + path, 0x100)  # overlapping region: no double count
    scanner.feed(path, 0x5000)
    (match,) = scanner.results()
    assert match.version is None and match.confidence == P_VERSION
    assert match.details == (("rustc commit", COMMIT),)
    assert match.evidence == (f"Rust toolchain commit {COMMIT} in source paths at 0x100 (3 occurrence(s))",)
    assert scan(path, [rust_sig()], ScanOptions(rust_crates=False)) == []


def esp_desc(idf: bytes = b"v5.1.2") -> bytes:
    def field(text: bytes, size: int) -> bytes:
        return text + bytes(size - len(text))

    return (
        ESP_APP_DESC_MAGIC + struct.pack("<III", 0, 0, 0) + field(b"1.0", 32) + field(b"blink", 32)
        + field(b"12:00:00", 16) + field(b"Jan  1 2024", 16) + field(idf, 32) + bytes(32)
    )


def test_esp_idf_descriptor():
    sig = LibSignature(name="ESP-IDF", extractor="esp-app-desc", category="system")
    (match,) = scan(bytes(16) + esp_desc(), [sig])
    assert match.version == "5.1.2"
    assert match.evidence == ('ESP-IDF application descriptor at 0x10: project "blink", IDF "v5.1.2"',)
    assert match.hits[0].kind == "buildinfo"
    # Without a signature that asks for it, the descriptor is not decoded at all.
    assert scan(esp_desc(), [strings_sig("x", "first error", "second error")]) == []


# ------------------------------------------------------------------ Go: settings, checksums, pointer format


def test_go_build_settings_and_checksums():
    modinfo = (
        "path\texample.com/app\nmod\texample.com/app\tv1.2.3\t\n"
        "dep\tgolang.org/x/text\tv0.14.0\th1:ScX5w1eTa3QqT8oi6+ziP7dTV1S2+ALU0bI+0zXKWiQ=\n"
        "dep\tgithub.com/old/thing\tv1.0.0\n=>\tgithub.com/fork/thing\tv1.0.1\th1:abc=\n"
        "build\tGOOS=linux\nbuild\tvcs.revision=0123456789abcdef\nbuild\tvcs.modified=true\n"
    )
    matches = scan(build_go_buildinfo("go1.21.5", modinfo), [go_sig()])
    runtime = matches[0]
    # Each setting appears once, as a detail; the evidence only counts them.
    assert runtime.evidence[1:] == ("3 build setting(s) in the build information (see details)",)
    assert [pair for pair in runtime.details if pair[0].startswith("build ")] == [
        ("build GOOS", "linux"),
        ("build vcs.revision", "0123456789abcdef"),
        ("build vcs.modified", "true"),
    ]
    assert runtime.detail("build vcs.revision") == "0123456789abcdef"
    assert runtime.purl == "pkg:golang/stdlib@1.21.5" or runtime.purl.startswith("pkg:generic/")
    text = next(m for m in matches if m.lib == "golang.org/x/text")
    assert text.evidence[0].endswith("checksum h1:ScX5w1eTa3QqT8oi6+ziP7dTV1S2+ALU0bI+0zXKWiQ=")
    assert text.detail("checksum") == "h1:ScX5w1eTa3QqT8oi6+ziP7dTV1S2+ALU0bI+0zXKWiQ="
    assert text.detail("role") == "dependency" and text.detail("source") == "inline"
    assert text.purl == "pkg:golang/golang.org/x/text@v0.14.0"
    old = next(m for m in matches if m.lib == "github.com/old/thing")
    assert old.detail("replaced by") == "github.com/fork/thing v1.0.1"
    app = next(m for m in matches if m.lib == "example.com/app")
    assert app.detail("role") == "main module" and app.detail("checksum") is None
    assert located(app) == [("0x0", 0, "")]


def test_many_go_build_settings_are_summarised():
    settings = [(f"k{i}", "v") for i in range(scanner_module.MAX_GO_SETTINGS_SHOWN + 4)]
    (runtime, _main) = scan(build_go_buildinfo("go1.21.5", format_modinfo("a/b", "v1.0.0", (), settings)), [go_sig()])
    shown = scanner_module.MAX_GO_SETTINGS_SHOWN
    assert runtime.evidence[-1] == f"{shown + 4} build setting(s) in the build information ({shown} shown as details)"
    assert sum(1 for key, _value in runtime.details if key.startswith("build ")) == shown


def test_build_setting_values_are_not_escaped():
    flags = '-s -w -X "main.v=1" C:\\out'
    modinfo = format_modinfo("a/b", "v1.0.0", (), [("-ldflags", flags), ("bad", "x\x01y")])
    (runtime, _main) = scan(build_go_buildinfo("go1.21.5", modinfo), [go_sig()])
    assert runtime.detail("build -ldflags") == flags
    # Control characters (which could break report lines) are the only thing replaced.
    assert runtime.detail("build bad") == "x?y"
    assert not any("ldflags" in line for line in runtime.evidence)


def pointer_image():
    """A fake virtual address space: header at 0x1000, string headers at 0x2000, data at 0x3000."""
    modinfo = extractors._MODINFO_START + format_modinfo("old.example/app", "v0.1.0").encode() + extractors._MODINFO_END
    version = b"go1.16.15"
    memory = {
        0x2000: (0x3000).to_bytes(8, "little") + len(version).to_bytes(8, "little"),
        0x2010: (0x3100).to_bytes(8, "little") + len(modinfo).to_bytes(8, "little"),
        0x3000: version,
        0x3100: modinfo,
    }

    def read(address, size):
        for start, data in memory.items():
            if start <= address and address + size <= start + len(data):
                return data[address - start : address - start + size]
        return None

    image = bytearray(0x3200)
    header = build_go_pointer_header(0x2000, 0x2010)
    image[0x1000 : 0x1000 + len(header)] = header
    image[0x3100 : 0x3100 + len(modinfo)] = modinfo
    return bytes(image), read


def test_go_pointer_format_is_resolved():
    image, read = pointer_image()
    scanner = Scanner([go_sig()])
    scanner.feed(image, 0)
    assert scanner.go_pointer_headers() == [("", 0x1000)]
    # Before resolution, the modules come from the sentinel-framed text and the header is evidence.
    before = scanner.results()
    assert [m.lib for m in before] == ["Go runtime", "old.example/app"]
    assert before[0].evidence == ("Go build info header at 0x1000 (pre-1.18 pointer format)",)
    assert before[1].evidence[0].endswith("in Go module information at 0x3100")
    assert any("pre-1.18 pointer format were not resolved" in note for note in scanner.stats.notes)
    assert scanner.resolve_go_pointers(read) == 1
    assert scanner.go_pointer_headers() == []
    after = scanner.results()
    assert [(m.lib, m.version) for m in after] == [("Go runtime", "1.16.15"), ("old.example/app", "v0.1.0")]
    # The module text the pointer leads to is the sentinel-framed text: reported once.
    assert after[1].detail("source") == "pointer"
    assert not any("pre-1.18" in note for note in scanner.stats.notes)
    assert scanner.resolve_go_pointers(read) == 0  # nothing left to do


def test_go_pointer_resolution_failure_is_noted():
    image, _read = pointer_image()
    scanner = Scanner([go_sig()])
    scanner.feed(image, 0)
    assert scanner.resolve_go_pointers(lambda address, size: None) == 0
    notes = scanner.stats.notes
    assert any(note.startswith("Go build info at 0x1000 (pre-1.18 format) could not be resolved: ") for note in notes)
    assert scanner.go_pointer_headers() == [("", 0x1000)]


class CountingMemory:
    """Version and module string headers at 0x2000/0x2010 whose data is as long as the limits allow."""

    def __init__(self, version_length=extractors.MAX_GO_VERSION):
        version = b"go1.16.15" + b" " * (version_length - len(b"go1.16.15"))
        text = format_modinfo("old.example/app", "v0.1.0").encode() + b"#" * extractors.MAX_GO_STRING
        modinfo = extractors._MODINFO_START + text
        modinfo = modinfo[: extractors.MAX_GO_STRING - 17] + b"\n" + extractors._MODINFO_END
        assert len(modinfo) == extractors.MAX_GO_STRING
        self.blocks = {
            0x2000: (0x3000).to_bytes(8, "little") + len(version).to_bytes(8, "little"),
            0x2010: (0x200000).to_bytes(8, "little") + len(modinfo).to_bytes(8, "little"),
            0x3000: version,
            0x200000: modinfo,
        }
        self.calls = []

    @property
    def total(self):
        return sum(size for _address, size in self.calls)

    def read(self, address, size):
        self.calls.append((address, size))
        for start, data in self.blocks.items():
            if start <= address and address + size <= start + len(data):
                return data[address - start : address - start + size]
        return None


def header_region(count=16, pointers=(0x2000, 0x2010)):
    return build_go_pointer_header(*pointers) * count


def test_go_pointer_headers_are_capped_across_regions():
    import tracemalloc

    cap = scanner_module.MAX_GO_POINTER_HEADERS
    assert cap == extractors.MAX_GO_BLOBS
    memory = CountingMemory()
    scanner = Scanner([go_sig()])
    tracemalloc.start()
    try:
        # Separate regions (segments with gaps between them) used to add 16 headers each, without a total limit.
        for number in range(64):
            assert scanner.feed(header_region(), 0x10000 * number)
        assert len(scanner.go_pointer_headers()) == cap
        assert f"Go build info: only the first {cap} pre-1.18 headers are resolved" in scanner.stats.limited
        assert scanner.resolve_go_pointers(memory.read) == cap
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    # Headers that share their pointers are resolved once: one read of each string header and string.
    assert memory.total <= 2 * 16 + extractors.MAX_GO_VERSION + extractors.MAX_GO_STRING
    assert sorted(memory.calls) == [(0x2000, 16), (0x2010, 16), (0x3000, extractors.MAX_GO_VERSION),
                                    (0x200000, extractors.MAX_GO_STRING)]
    assert peak < 32 << 20
    (runtime, module) = scanner.results()
    assert (runtime.lib, runtime.version) == ("Go runtime", "1.16.15")
    assert [hit.offset for hit in runtime.hits][:2] == [0, 32]  # each header keeps its own offset
    assert (module.lib, module.version) == ("old.example/app", "v0.1.0")
    # A header seen again (overlapping regions) is not a new one.
    assert scanner.feed(header_region(), 0)
    assert scanner.go_pointer_headers() == []


def test_go_pointer_headers_with_different_pointers_are_each_resolved():
    memory = CountingMemory(version_length=9)
    memory.blocks[0x2020] = memory.blocks[0x2000]
    scanner = Scanner([go_sig()])
    scanner.feed(header_region(2) + header_region(1, (0x2020, 0x9990)), 0x1000)
    assert scanner.resolve_go_pointers(memory.read) == 2
    assert [address for address, _size in memory.calls].count(0x2000) == 1
    assert [address for address, _size in memory.calls].count(0x2020) == 1
    notes = scanner.stats.notes
    assert any(note.startswith("Go build info at 0x1040 (pre-1.18 format) could not be resolved: ") for note in notes)
    assert scanner.go_pointer_headers() == [("", 0x1040)]


def test_go_pointer_resolution_polls_cancel():
    memory = CountingMemory(version_length=9)
    scanner = Scanner([go_sig()])
    scanner.feed(header_region(4), 0)
    assert scanner.resolve_go_pointers(memory.read, lambda: True) == 0
    assert memory.calls == [] and scanner.stats.cancelled
    assert len(scanner.go_pointer_headers()) == 4
    # Cancelled after the first header: the others stay unresolved.
    later = Scanner([go_sig()])
    later.feed(header_region(4), 0)
    assert later.resolve_go_pointers(memory.read, lambda: bool(memory.calls)) == 1
    assert later.stats.cancelled and later.go_pointer_headers() == [("", 32), ("", 64), ("", 96)]
    # Never cancelled: everything is resolved.
    done = Scanner([go_sig()])
    done.feed(header_region(4), 0)
    assert done.resolve_go_pointers(memory.read, lambda: False) == 4 and not done.stats.cancelled


def test_go_build_info_blobs_and_module_texts_are_capped_across_regions():
    cap = scanner_module.MAX_GO_INFOS
    blob = build_go_buildinfo("go1.21.5", format_modinfo("a.io/b", "v1.0.0"))
    text = extractors._MODINFO_START + format_modinfo("c.io/d", "v2.0.0").encode() + extractors._MODINFO_END
    scanner = Scanner([go_sig()])
    for number in range(cap + 8):
        assert scanner.feed(blob + bytes(-len(blob) % 16) + text, 0x10000 * number)
    limited = scanner.stats.limited
    assert f"Go build info: only the first {cap} blobs are decoded" in limited
    assert f"Go module information: only the first {cap} blocks are decoded" in limited
    assert len(scanner._go) == cap and len(scanner._go_modinfo) == cap
    assert {(m.lib, m.version) for m in scanner.results()} == {
        ("Go runtime", "1.21.5"), ("a.io/b", "v1.0.0"), ("c.io/d", "v2.0.0")
    }
    # Fewer blobs than the limit: no note.
    few = Scanner([go_sig()])
    for number in range(4):
        few.feed(blob + bytes(-len(blob) % 16) + text, 0x10000 * number)
    assert few.stats.limited == ()


def test_go_sentinels_inside_an_inline_blob_are_not_reported_twice():
    blob = build_go_buildinfo("go1.21.5", format_modinfo("a.io/b", "v1.0.0"))
    matches = scan(blob, [go_sig()])
    assert [m.lib for m in matches] == ["Go runtime", "a.io/b"]
    assert matches[1].detail("source") == "inline"


# ------------------------------------------------------------------ supersedes


def test_superset_absorbs_a_library_without_its_own_version():
    lua = strings_sig("Lua", "table index is nil", "attempt to compare two %s values", category="runtime")
    luajit = LibSignature(
        name="LuaJIT", version_patterns=(VersionPattern(r"LuaJIT (\d+\.\d+\.\d+)"),), supersedes=("Lua",),
        category="runtime",
    )
    data = b"LuaJIT 2.1.0\x00table index is nil\x00attempt to compare two %s values\x00"
    scanner = Scanner([lua, luajit])
    scanner.feed(data)
    (match,) = scanner.results()
    assert match.lib == "LuaJIT"
    assert match.evidence[-1] == "also explains the Lua evidence (Lua is not reported separately)"
    assert any(note.startswith("Lua was not reported: its evidence is explained by LuaJIT") for note in scanner.stats.notes)


def test_superseded_library_with_its_own_version_is_kept_with_a_note():
    old = LibSignature(name="old", version_patterns=(VersionPattern(r"oldlib v(\d+\.\d+)"),))
    new = LibSignature(name="new", version_patterns=(VersionPattern(r"newlib v(\d+\.\d+)"),), supersedes=("old",))
    matches = {m.lib: m for m in scan(b"oldlib v1.2\x00newlib v3.4\x00", [old, new])}
    assert set(matches) == {"old", "new"}
    assert matches["old"].evidence[-1].startswith("note: new contains old code")


def test_supersedes_needs_a_detected_and_stronger_superset():
    base = strings_sig("base", "base error one", "base error two", "base error three")
    fork = strings_sig("fork", "fork error one", "fork error two", supersedes=("base",))
    data = b"base error one\x00base error two\x00base error three\x00fork error one\x00fork error two\x00"
    # The fork has less evidence than the base and no version: both stay.
    assert sorted(m.lib for m in scan(data, [base, fork])) == ["base", "fork"]
    # A superset seen only through constants explains nothing.
    tables = LibSignature(name="tables", constants=(AES_HEAD,), symbols=("never_seen",), supersedes=("base",))
    found = scan(data + AES_HEAD, [base, tables], ScanOptions(constants_alone=True))
    assert sorted(m.lib for m in found) == ["base", "tables"]
    # Superseding a library that was not detected is a no-op.
    assert [m.lib for m in scan(b"fork error one\x00fork error two\x00", [base, fork])] == ["fork"]


def test_supersede_chain_drops_each_library_once():
    a = strings_sig("a", "a error one", "a error two")
    b = LibSignature(name="b", version_patterns=(VersionPattern(r"blib (\d+\.\d+)"),), supersedes=("a",))
    c = LibSignature(name="c", version_patterns=(VersionPattern(r"clib (\d+\.\d+)"),), supersedes=("a", "b"))
    data = b"a error one\x00a error two\x00blib 1.0\x00clib 2.0\x00"
    assert sorted(m.lib for m in scan(data, [a, b, c])) == ["b", "c"]


# ------------------------------------------------------------------ unattributed constants


SOLO_TABLE = bytes(range(0x70, 0x90))


def shared_sigs():
    one = LibSignature(name="one", version_patterns=(VersionPattern(r"onelib (\d+)"),), constants=(AES_HEAD, TABLE_B),
                       constant_labels=("AES S-box", "AES T-table"), category="crypto")
    two = LibSignature(name="two", version_patterns=(VersionPattern(r"twolib (\d+)"),), constants=(AES_HEAD, TABLE_B),
                       constant_labels=("AES S-box", "AES T-table"), category="crypto")
    return [one, two]


def test_shared_constants_alone_are_one_unattributed_entry():
    scanner = Scanner(shared_sigs(), ScanOptions(constants_alone=True, min_confidence=0.5))
    scanner.feed(b"\x00" + AES_HEAD + b"\x00" + TABLE_B)
    (match,) = scanner.results()
    assert match.lib == "Unattributed AES implementation" and match.version is None
    assert match.category == "crypto"
    assert match.confidence == score(strong=False, weak=False, strings=0, constants=2)  # below 0.5, still shown
    assert match.evidence == (
        "constant AES S-box at 0x1",
        "constant AES T-table at 0x22",
        "these tables are used by several libraries: one, two",
    )
    assert any("reported once as an unattributed implementation" in note for note in scanner.stats.notes)


def test_unique_constants_keep_the_library():
    sig = LibSignature(name="solo", error_strings=("solo error one", "solo error two"), constants=(SOLO_TABLE,))
    matches = scan(SOLO_TABLE, [sig] + shared_sigs(), ScanOptions(constants_alone=True, min_confidence=0.9))
    assert [m.lib for m in matches] == ["solo"]


def test_a_kept_constant_only_library_explains_its_shared_tables():
    owner = LibSignature(name="owner", constants=(AES_HEAD, SOLO_TABLE), symbols=("never_seen",))
    other = LibSignature(name="other", constants=(AES_HEAD,), symbols=("never_seen_either",))
    matches = scan(AES_HEAD + SOLO_TABLE, [owner, other], ScanOptions(constants_alone=True))
    assert [m.lib for m in matches] == ["owner"]


def test_unlabelled_shared_tables_get_a_neutral_name():
    first = LibSignature(name="first", constants=(SOLO_TABLE,), symbols=("never_seen",))
    second = LibSignature(name="second", constants=(SOLO_TABLE,), symbols=("never_seen_either",))
    (match,) = scan(SOLO_TABLE, [first, second], ScanOptions(constants_alone=True))
    assert match.lib == "Unattributed table 70717273 implementation"


def test_constants_of_a_detected_library_are_explained():
    matches = scan(b"onelib 3\x00" + AES_HEAD, shared_sigs(), ScanOptions(constants_alone=True))
    assert [m.lib for m in matches] == ["one"]


def test_constants_without_the_setting_are_only_noted():
    scanner = Scanner(shared_sigs())
    scanner.feed(AES_HEAD)
    assert scanner.results() == []
    (note,) = scanner.stats.notes
    assert note.startswith("2 signature(s) had too little evidence to be reported") and note.endswith(": one, two.")


def test_constants_explained_by_a_reported_library_are_not_noted():
    scanner = Scanner(shared_sigs())
    scanner.feed(b"onelib 3\x00" + AES_HEAD)
    assert [m.lib for m in scanner.results()] == ["one"]
    assert scanner.stats.notes == ()


# ------------------------------------------------------------------ hidden-candidate notes


def test_hidden_candidates_are_counted():
    sigs = [strings_sig(f"lib{i}", f"lib{i} error one", f"lib{i} error two") for i in range(10)]
    data = b"\x00".join(f"lib{i} error one\x00lib{i} error two".encode() for i in range(10))
    scanner = Scanner(sigs, ScanOptions(min_confidence=0.9))
    scanner.feed(data)
    assert scanner.results() == []
    (note,) = scanner.stats.notes
    assert note.startswith("10 candidate(s) below the minimum confidence 0.90 were hidden: lib0 (0.36), ")
    assert note.endswith("and 2 more. Lower the 'Minimum confidence' setting to see them.")


def test_many_weak_signatures_are_summarised():
    sigs = [strings_sig(f"lib{i}", f"lib{i} error one", f"lib{i} error two") for i in range(10)]
    scanner = Scanner(sigs)
    scanner.feed(b"\x00".join(f"lib{i} error one".encode() for i in range(10)))
    (note,) = scanner.stats.notes
    assert note.endswith("lib0, lib1, lib2, lib3, lib4, lib5, lib6, lib7 and 2 more.")


def test_hidden_modules_are_counted_too():
    scanner = Scanner([], ScanOptions(min_confidence=0.99))
    scanner.feed(b"registry/src/x/serde-1.0.0/")
    assert scanner.results() == []
    assert "serde (0.90)" in scanner.stats.notes[0]


# ------------------------------------------------------------------ bookkeeping


def test_results_are_cached_until_new_data_arrives():
    sig = strings_sig("lib", "lib: first problem", "lib: second problem")
    scanner = Scanner([sig])
    scanner.feed(b"lib: first problem\x00")
    first = scanner.results()
    assert first == [] and scanner.results() == first
    scanner.feed(b"lib: second problem\x00", 0x100)
    assert [m.lib for m in scanner.results()] == ["lib"]


def test_mark_cancelled_is_reported():
    scanner = Scanner([])
    scanner.mark_cancelled()
    assert scanner.stats.cancelled is True


def test_generic_purl_slug():
    assert scanner_module._generic_purl("FFmpeg libavutil") == "pkg:generic/ffmpeg-libavutil@{version}"
    assert scanner_module._generic_purl("{fmt}") == "pkg:generic/fmt@{version}"
    assert scanner_module._generic_purl("!!!") == "pkg:generic/library@{version}"


def test_go_purl_rejects_unusable_paths():
    assert scanner_module._go_purl("a b/c", "v1") == ""
    assert scanner_module._go_purl("x" * 201, None) == ""
    assert scanner_module._go_purl("github.com/a/b", "v1.0.0+incompatible") == "pkg:golang/github.com/a/b@v1.0.0%2Bincompatible"


# ------------------------------------------------------------------ remaining branches


def test_crate_build_metadata_and_git_revision_details():
    data = (
        b"registry/src/index.crates.io-6f17d22bba15001f/wasi-0.11.0+wasi-snapshot-preview1/src/lib.rs\x00"
        b"/work/.cargo/git/checkouts/tokio-a1b2c3d4e5f60718/7d4a9f2/tokio/src/lib.rs\x00"
    )
    matches = {m.lib: m for m in scan(data, [])}
    wasi = matches["wasi"]
    assert wasi.version == "0.11.0+wasi-snapshot-preview1"
    assert wasi.detail("build metadata") == "wasi-snapshot-preview1"
    assert wasi.purl == "pkg:cargo/wasi@0.11.0%2Bwasi-snapshot-preview1"
    tokio = matches["tokio"]
    # A git dependency is reported as crate@revision.
    assert tokio.version == "7d4a9f2" and tokio.versions == ("7d4a9f2",)
    assert tokio.detail("revision") == "7d4a9f2" and tokio.detail("source") == "git"
    assert tokio.detail("version") == "git revision"
    assert tokio.purl == "pkg:cargo/tokio@7d4a9f2"


def test_inline_build_info_without_a_toolchain_version():
    (runtime,) = scan(build_go_buildinfo("weird", ""), [go_sig()])
    assert runtime.version is None
    assert runtime.evidence == ("Go build info header at 0x0 (no toolchain version)",)


def test_source_path_match_limit_is_noted():
    sig = LibSignature(name="z", path_names=("zlib",))
    scanner = Scanner([sig])
    scanner.feed(b"/zlib-1.0/" + b"/a-1.0/" * (extractors.MAX_PATH_MATCHES + 1))
    assert [m.version for m in scanner.results()] == ["1.0"]
    assert "source paths: match limit reached" in scanner.stats.limited


def test_constant_occurrences_are_capped():
    sig = LibSignature(name="t", error_strings=("t error one", "t error two"), constants=(AES_HEAD,))
    data = b"t error one\x00t error two\x00" + AES_HEAD * 10
    (match,) = scan(data, [sig], ScanOptions(max_hits_per_item=3))
    assert len([hit for hit in match.hits if hit.kind == "constant"]) == 3


def test_details_are_capped():
    pairs = [(f"k{i}", "v") for i in range(scanner_module.MAX_DETAILS + 5)]
    assert len(scanner_module._details(pairs)) == scanner_module.MAX_DETAILS
    assert scanner_module._details([("k" * 100, "v" * 600)]) == (("k" * 61 + "...", "v" * 509 + "..."),)


def test_go_packages_of_one_module_are_capped():
    scanner = Scanner([go_sig()])
    scanner.add_symbols([(i, (f"github.com/a/b/p{i}.F",)) for i in range(80)])
    (module,) = scanner.results()
    assert module.detail("symbols") == "80"
    assert len([key for key, _value in module.details if key == "package"]) == 16


def test_a_dropped_library_does_not_supersede_others():
    a = strings_sig("a", "a error one", "a error two")
    b = strings_sig("b", "b error one", "b error two", "b error three", supersedes=("a",))
    c = LibSignature(name="c", version_patterns=(VersionPattern(r"clib (\d+\.\d+)"),), supersedes=("b",))
    data = b"a error one\x00a error two\x00b error one\x00b error two\x00b error three\x00clib 2.0\x00"
    # c drops b first; b, already dropped, cannot drop a any more.
    assert sorted(m.lib for m in scan(data, [c, b, a])) == ["a", "c"]


def test_inline_blob_without_module_text_has_no_module_offset():
    blob = build_go_buildinfo("go1.21.5", "")
    sentinel_text = extractors._MODINFO_START + format_modinfo("x.io/y", "v1.0.0").encode() + extractors._MODINFO_END
    matches = scan(blob + bytes(-len(blob) % 16) + sentinel_text, [go_sig()])
    assert [(m.lib, m.version) for m in matches] == [("Go runtime", "1.21.5"), ("x.io/y", "v1.0.0")]


def test_occurrence_merging_counts_beyond_the_kept_offsets():
    entry = [("", 0x10), 1, "t", {("", 0x10)}, "", 1]
    scanner_module._merge_occurrences(entry, ("", 0x5), 2, "u", {("", 0x5), ("", 0x10)}, 5)
    # One new distinct offset plus three occurrences whose offsets were not kept.
    assert entry[5] == 1 + 1 + 3 and entry[0] == ("", 0x5) and entry[2] == "u"
    assert scanner_module._occurrences(entry) == 5


def test_overlapping_regions_count_only_new_bytes():
    scanner = Scanner([])
    scanner.feed(bytes(100), 0)
    scanner.feed(bytes(100), 80, new_bytes=20)
    assert scanner.stats.bytes_scanned == 120 and scanner.stats.regions == 2
    for bad in (-1, 101, 1.0):
        with pytest.raises(ParseError, match="new_bytes"):
            scanner.feed(bytes(100), 0, new_bytes=bad)


def test_identifier_context_is_shown_when_it_adds_something():
    sig = LibSignature(name="x", version_patterns=(VersionPattern(r"id=([0-9a-f]{8})", identifier=True),))
    (match,) = scan(b"\x00build id=deadbeef ok\x00", [sig])
    assert match.evidence == ('identifier "deadbeef" in "build id=deadbeef ok" at 0x7',)


# ------------------------------------------------------------------ module paths taken from the binary


def test_blank_and_overlong_go_module_paths_never_break_the_results():
    modinfo = (
        "path\t \nmod\t \tv1.0.0\t\ndep\t \tv1.0.0\th1:\n"
        "dep\ta.b/" + "!" * 150 + "\tv1.0.0\th1:\n"
    )
    scanner = Scanner(SIGNATURES)
    scanner.feed(build_go_buildinfo("go1.22.1", modinfo))
    matches = scanner.results()
    names = [m.lib for m in matches]
    assert "(unnamed Go module)" in names
    assert any(name.startswith("a.b/!!!") for name in names)
    # Percent-encoding would make the package URL too long for a match: it is left out instead.
    assert all(m.purl == "" or len(m.purl) <= 392 for m in matches)
    assert next(m for m in matches if m.lib.startswith("a.b/")).purl == ""
    report = Report(matches=tuple(matches), stats=scanner.stats)
    assert from_json(to_json(report)) == report


def test_overlong_go_package_path_from_symbols_never_breaks_the_results():
    scanner = Scanner(SIGNATURES)  # no build information: modules come from function names
    scanner.add_symbols([(0x1000, ("a.b/" + "!" * 150 + ".F",))])
    (module,) = scanner.results()
    assert module.category == "go-module" and module.lib.startswith("a.b/!!!") and module.purl == ""
    assert scanner.stats.limited == ()


def test_long_path_with_a_plus_heavy_version_gets_no_purl_instead_of_an_error():
    path = "a.b/" + "x!" * 98
    version = "1" + "+1" * 31
    assert len(path) == 200 and len(version) == 63
    (module,) = scan(build_go_buildinfo("go1.22.1", f"dep\t{path}\t{version}\th1:\n"), [])
    assert module.lib == path and module.version == version and module.purl == ""
    assert scanner_module._go_purl("a.b/c", version) == "pkg:golang/a.b/c@1" + "%2B1" * 31
    assert scanner_module._cargo_purl("x" * 400, None) == ""


def test_a_module_entry_that_cannot_be_reported_is_skipped_and_noted(monkeypatch):
    # Defence in depth: whatever a model check rejects costs one entry, never the whole scan.
    monkeypatch.setattr(scanner_module, "_go_purl", lambda path, version: "x" * 1000)
    monkeypatch.setattr(scanner_module, "_cargo_purl", lambda name, version: "x" * 1000)
    note = "2 Go module / Rust crate entries could not be reported (invalid name or identifier)"
    scanner = Scanner([])
    scanner.feed(
        build_go_buildinfo("go1.22.1", format_modinfo("a.io/b", "v1.0.0"))
        + b"\x00registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.0/src/lib.rs\x00"
    )
    assert scanner.results() == []
    assert note in scanner.stats.limited
    symbols = Scanner([])
    symbols.add_symbols([(0x10, ("github.com/a/b.F",)), (0x20, ("_ZN5tokio4main17h0123456789abcdefE",))])
    assert symbols.results() == []
    assert note in symbols.stats.limited


# ------------------------------------------------------------------ caps that keep a report loadable


def crate_paths(count: int) -> bytes:
    return b"".join(
        b"registry/src/index.crates.io-6f17d22bba15001f/c%d-1.0.0/src/lib.rs\x00" % number for number in range(count)
    )


def test_distinct_crates_are_capped_and_the_report_still_loads():
    scanner = Scanner([])
    scanner.feed(crate_paths(5000))
    matches = scanner.results()
    assert len([m for m in matches if m.category == "rust-crate"]) == scanner_module.MAX_CRATES == 4096
    assert "Rust crate paths: only the first 4096 distinct crates are reported" in scanner.stats.limited
    report = Report(matches=tuple(matches), stats=scanner.stats)
    assert from_json(to_json(report)) == report


def test_go_modules_are_capped(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_GO_MODULES", 3)
    modinfo = format_modinfo("a.io/main", "v1.0.0", [(f"a.io/dep{number}", "v1.0.0") for number in range(5)])
    scanner = Scanner([])
    scanner.feed(build_go_buildinfo("go1.22.1", modinfo))
    assert sorted(m.lib for m in scanner.results()) == ["a.io/dep0", "a.io/dep1", "a.io/main"]
    assert "Go modules: only the first 3 distinct modules are reported" in scanner.stats.limited


def test_the_number_of_matches_is_capped(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_MATCHES", 5)
    scanner = Scanner([])
    scanner.feed(crate_paths(8))
    assert len(scanner.results()) == 5
    assert "matches: only the first 5 of 8 are reported" in scanner.stats.limited


def test_reporter_and_models_share_the_match_limit():
    from lib_fingerprint.core import models, reporter

    assert reporter.MAX_MATCHES == models.MAX_MATCHES == scanner_module.MAX_MATCHES == 10_000


# ------------------------------------------------------------------ cancellation and limits of the extractors


def test_cancel_between_the_extractors_stops_the_feed(monkeypatch):
    calls = []

    def cancel():
        calls.append(1)
        return True

    data = b"registry/src/x/serde-1.0.0/\x00" * 4
    # A buffer smaller than the scan window is cheap to finish: the extractors do not ask.
    small = Scanner([])
    assert small.feed(data, should_cancel=cancel) is True and calls == []
    monkeypatch.setattr(scanner_module, "SCAN_WINDOW", 16)
    scanner = Scanner([])  # no signatures: the first check is the one between the extractors
    assert scanner.feed(data, should_cancel=cancel) is False
    assert calls == [1] and scanner.stats.cancelled and scanner.stats.bytes_scanned == 0 and scanner.stats.regions == 0
    # Only the Go extractor runs: there is nothing between two extractors to check.
    go_only = Scanner([], ScanOptions(rust_crates=False, source_paths=False))
    assert go_only.feed(data, should_cancel=cancel) is True and calls == [1]


def test_extractor_limits_are_noted(monkeypatch):
    monkeypatch.setattr(extractors, "MAX_MAGIC_CANDIDATES", 4)
    sig = LibSignature(name="ESP-IDF", extractor="esp-app-desc")
    scanner = Scanner([sig])
    go_magic = (extractors.GO_BUILDINFO_MAGIC + b"\xff\xff") * 8
    scanner.feed(ESP_APP_DESC_MAGIC * 8 + go_magic + extractors._MODINFO_END * 8)
    limited = scanner.stats.limited
    assert "ESP-IDF application descriptors: magic occurrence limit reached" in limited
    assert "Go build info: magic occurrence limit reached" in limited
    assert "Go module information: sentinel limit reached" in limited


def test_a_terminated_string_beyond_the_checked_occurrences_is_noted():
    sig = strings_sig("t", "t error one", "t error two", terminated_strings=("t error one",))
    note = "t: occurrence limit reached before a NUL-terminated occurrence of string 1 was found"
    scanner = Scanner([sig], ScanOptions(max_hits_per_item=2))
    scanner.feed(b"t error one!" * 40 + b"t error one\x00")
    assert note in scanner.stats.limited
    found = Scanner([sig], ScanOptions(max_hits_per_item=2))
    found.feed(b"t error one\x00" + b"t error one!" * 40)
    assert found.stats.limited == ()


# ------------------------------------------------------------------ text from the binary in reports


def test_bidi_and_zero_width_characters_of_build_settings_become_question_marks():
    settings = [("vcs.revision", "abc\u202edef\u200b"), ("x", "p\u2029q\u2066r")]
    modinfo = format_modinfo("a/b", "v1.0.0", (), settings)
    (runtime, _main) = scan(build_go_buildinfo("go1.21.5", modinfo), [go_sig()])
    assert runtime.detail("build vcs.revision") == "abc?def?"
    assert runtime.detail("build x") == "p?q?r"
    assert scanner_module._plain("caf\u00e9 \u4e2d") == "caf\u00e9 \u4e2d"  # ordinary text is kept


# ------------------------------------------------------------------ window-by-window pattern evaluation (GIL)


def window_fixture(seed: int) -> bytes:
    rng = random.Random(seed)
    pieces = [
        b"deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler\x00",
        b"incorrect header check\x00invalid distance too far back\x00",
        "invalid distance too far back".encode("utf-16-le") + b"\x00\x00",
        b"/opt/rs/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.197/src/de.rs\x00",
        b"/rustc/82e1608dfa6e0b5569232559e3d385fea5a93112/library/std/src/io.rs\x00",
        b"/build/zlib-1.2.13/inflate.c\x00",
        b"OpenSSL 3.0.13 30 Jan 2024\x00",
        b"GNU C Library (GNU libc) stable release version 2.35.\x00",
        b"2024-01-15 17:01:13 1066602b2b1976fe58b5150777cced894af17c803e068f5918390d6915b46e1d\x00",
        b"1.0.",
        b"libcurl/8.5.0\x00sqlite-autoconf-3420000\x00",
    ]
    parts = []
    for _ in range(rng.randint(5, 60)):
        kind = rng.random()
        if kind < 0.5:
            parts.append(rng.choice(pieces))
        elif kind < 0.8:
            parts.append(bytes(rng.randrange(256) for _ in range(rng.randint(0, 200))))
        else:
            parts.append(bytes(rng.randint(0, 120)))
    return b"".join(parts)


@pytest.mark.parametrize("window", [64, 97])
def test_scanner_results_are_the_same_with_tiny_windows(monkeypatch, window):
    from lib_fingerprint.core import textindex

    expected = []
    for seed in range(12):
        scanner = Scanner(SIGNATURES)
        scanner.feed(window_fixture(seed), 0x1000)
        expected.append((to_json(scanner.results()), scanner.stats))
    monkeypatch.setattr(scanner_module, "SCAN_WINDOW", window)
    monkeypatch.setattr(textindex, "SCAN_WINDOW", window)
    for seed in range(12):
        scanner = Scanner(SIGNATURES)
        scanner.feed(window_fixture(seed), 0x1000)
        assert (to_json(scanner.results()), scanner.stats) == expected[seed], seed


def test_a_merged_window_is_searched_in_pieces(monkeypatch):
    # Dense anchors merge into one window much larger than the scan window.
    pattern = VersionPattern(r"(\d+\.\d+\.\d+)", near="1.0.", distance=4096)
    sig = LibSignature(name="near", version_patterns=(pattern,))
    data = (b"1.0." + b"\x00" * 296) * 64 + b"\x003.4.5\x00" + (b"1.0." + b"\x00" * 296) * 64
    whole = scan(data, [sig])
    calls = []
    original = scanner_module._window_matches

    def recording(regex, haystack, low, high):
        calls.append(high - low)
        return original(regex, haystack, low, high)

    monkeypatch.setattr(scanner_module, "_window_matches", recording)
    monkeypatch.setattr(scanner_module, "SCAN_WINDOW", 512)
    assert scan(data, [sig]) == whole and [m.version for m in whole] == ["3.4.5"]
    assert max(calls) > 512  # one merged window, evaluated piece by piece


# ------------------------------------------------------------------ chunk boundaries, caps and cancellation


def builtin(name):
    return next(sig for sig in SIGNATURES if sig.name == name)


def test_a_version_cut_off_at_a_chunk_end_is_replaced_by_the_full_one():
    pad = b"\x00" * 600
    data = pad + b"libarchive 3.7.10\x00" + pad
    cut = len(pad) + len(b"libarchive 3.7.1")  # the first chunk ends inside the banner
    scanner = Scanner([builtin("libarchive")])
    scanner.feed(data[:cut], 0)
    scanner.feed(data[cut - 512 :], cut - 512)
    (match,) = scanner.results()
    assert match.version == "3.7.10" and match.versions == ("3.7.10",)
    assert [m.version for m in scan(data, [builtin("libarchive")])] == ["3.7.10"]


def test_a_terminated_string_at_a_chunk_end_waits_for_the_next_chunk():
    sig = strings_sig("t", "t error one", "t error two", terminated_strings=("t error one",))
    pad = b"\x00" * 600
    data = pad + b"t error one, continued\x00" + pad
    cut = len(pad) + len(b"t error one")
    scanner = Scanner([sig])
    scanner.feed(data[:cut], 0)
    scanner.feed(data[cut - 512 :], cut - 512)
    assert scanner._states[0].strings[0] == {}  # the overlapping chunk shows no NUL after it
    kept = Scanner([sig])
    data = pad + b"t error one\x00" + pad
    kept.feed(data[:cut], 0)
    kept.feed(data[cut - 512 :], cut - 512)
    assert len(kept._states[0].strings[0]) == 1 and not kept._provisional  # a NUL follows it after all
    last = Scanner([sig])
    last.feed(pad + b"t error one")  # the end of the region still counts as the end of the string
    assert len(last._states[0].strings[0]) == 1


def test_rust_toolchain_commits_are_capped():
    scanner = Scanner([builtin("Rust standard library")])
    for chunk in range(2):
        data = b"".join(b"/rustc/%040x/library/\x00" % n for n in range(chunk * 100, chunk * 100 + 100))
        scanner.feed(data, chunk << 20)
    assert len(scanner._commits) == scanner_module.MAX_COMMITS
    assert f"Rust toolchain: only the first {scanner_module.MAX_COMMITS} distinct commits are reported" in (
        scanner.stats.limited
    )
    assert len(scanner.results()) == 1


def test_a_slow_version_pattern_polls_cancellation_between_pieces():
    # An accepted custom pattern that starts with an unbounded repeat is quadratic in a digit run; the
    # merged anchor window is searched piece by piece and the scan can be cancelled between pieces.
    pattern = VersionPattern(r"(\d+\.\d+) build", near="MYLIB", distance=4096)
    sig = LibSignature(name="mylib", version_patterns=(pattern,))
    data = ((b"1" * 2000 + b"MYLIB") * 40)[: 64 << 10]
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 1  # the first ask (before the signature) lets the scan start

    scanner = Scanner([sig])
    assert scanner.feed(data, 0, cancel) is False
    assert scanner.stats.cancelled and scanner.stats.regions == 0 and len(calls) == 2
    finished = Scanner([sig])
    assert finished.feed(data, 0, lambda: False) is True and finished.stats.regions == 1


def test_a_slow_version_pattern_polls_cancellation_between_separate_windows():
    # Anchors spaced so that their windows do not merge: each window is searched in one call, so the
    # scan must also be cancellable between windows, not only between the pieces of one window.
    pattern = VersionPattern(r"(\d+\.\d+) build", near="MYLIB", distance=64)
    sig = LibSignature(name="mylib", version_patterns=(pattern,))
    data = (b"1" * 300 + b"MYLIB") * 400 + b"\x002.5 build\x00"
    expected = scan(data, [sig])
    assert [m.version for m in expected] == ["2.5"]
    asked = []
    finished = Scanner([sig])
    assert finished.feed(data, 0, lambda: asked.append(1) or False) is True
    assert finished.results() == expected  # asking (and never cancelling) does not change the results
    windows = len(data) // 305
    span = 2 * 64 + len(b"MYLIB")
    assert len(asked) >= 1 + (windows * span) // (scanner_module.PATTERN_PIECE + span)
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 1  # the first ask (before the signature) lets the scan start

    scanner = Scanner([sig])
    assert scanner.feed(data, 0, cancel) is False
    assert scanner.stats.cancelled and scanner.stats.regions == 0 and len(calls) == 2
    assert scanner.results() == []  # stopped after about one piece of windows, before the banner


def test_the_libssh_pattern_stays_linear_on_long_digit_runs():
    sig = builtin("libssh")
    assert [m.version for m in scan(b"libssh 0.10.6 (c) 2003-2023 Aris Adamantiadis\x00", [sig])] == ["0.10.6"]
    # A match may not start inside a digit run (each such start costs the rest of the run).
    regex = next(r for p, r, _a in scanner_module._Compiled(sig, ("ascii",)).patterns if "Aris" in p.regex)
    assert regex.search(b"9" * 40 + b"0.10.6 (c) 2003-2023 Aris Adamantiadis") is None


def test_path_extractors_poll_cancellation_between_windows(monkeypatch):
    from lib_fingerprint.core import textindex

    monkeypatch.setattr(textindex, "SCAN_WINDOW", 256)
    vendored = b"".join(b"/vendor/crate%d/src/lib.rs\x00" % n for n in range(64))
    commits = b"".join(b"/rustc/%040x/library/\x00" % n for n in range(64))
    paths = b"".join(b"/build/zlib-1.2.%d/inflate.c\x00" % n for n in range(64))
    for call, data in (
        (lambda poll: extractors.find_rust_crates(vendored, should_cancel=poll)[0], vendored),
        (lambda poll: extractors.find_rustc_commits(commits, should_cancel=poll), commits),
        (lambda poll: extractors.find_source_paths(paths, {"zlib"}, should_cancel=poll)[0], paths),
    ):
        everything = call(None)
        asked = []
        partial = call(lambda: asked.append(1) or True)
        assert len(everything) == 64 and 0 < len(partial) < 64 and asked


def test_cancellation_inside_the_path_extractors_stops_the_feed(monkeypatch):
    from lib_fingerprint.core import textindex

    monkeypatch.setattr(scanner_module, "SCAN_WINDOW", 16)
    monkeypatch.setattr(textindex, "SCAN_WINDOW", 64)
    data = (b"/vendor/crate/src/lib.rs\x00/rustc/%040x/library/\x00/build/zlib-1.2.13/inflate.c\x00" % 7) * 40
    asked = []
    assert Scanner([builtin("zlib")]).feed(data, 0, lambda: asked.append(1) or False) is True
    assert len(asked) > 100  # between the windows of every path search, not only between the extractors
    for stop_at in [*range(1, len(asked), 7), len(asked)]:
        calls = []
        scanner = Scanner([builtin("zlib")])
        assert scanner.feed(data, 0, lambda: calls.append(1) or len(calls) >= stop_at) is False, stop_at
        # A search that stopped early is followed by one more ask that tells it from a finished one.
        assert scanner.stats.cancelled and scanner.stats.regions == 0 and stop_at <= len(calls) <= stop_at + 1


# ------------------------------------------------------------------ caps are noted, counts past a cap are lower bounds


def test_go_packages_past_the_cap_are_noted(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_GO_PACKAGES", 2)
    scanner = Scanner([go_sig()])
    scanner.add_symbols([(i, (f"example.com/m{i}/p.F",)) for i in range(4)])
    scanner.add_symbols([(9, ("example.com/m3/p.G",))])  # a module already dropped is counted once
    assert len(scanner.results()) == 2
    assert "Go packages from symbols: only the first 2 modules are reported (at least 2 more)" in scanner.stats.limited
    # The dropped names kept for the count are bounded too, so the count stays a lower bound.
    many = Scanner([go_sig()])
    many.add_symbols([(i, (f"example.com/m{i}/p.F",)) for i in range(9)])
    assert "Go packages from symbols: only the first 2 modules are reported (at least 2 more)" in many.stats.limited
    below = Scanner([go_sig()])
    below.add_symbols([(i, (f"example.com/m{i}/p.F",)) for i in range(2)])
    assert below.stats.limited == ()


def test_rust_symbol_crates_past_the_cap_are_noted(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_RUST_SYMBOL_CRATES", 1)
    scanner = Scanner([])
    scanner.add_symbols([(1, ("_RNvC5alpha1f",)), (2, ("_RNvC5bravo1f",)), (3, ("_RNvC5bravo1g",))])
    assert [m.lib for m in scanner.results()] == ["alpha"]
    assert scanner.stats.limited == ("Rust crates from symbols: only the first 1 crates are reported (at least 1 more)",)


def test_rustc_commit_match_limit_is_noted(monkeypatch):
    commit = "/rustc/" + "ab" * 20 + "/library/core/src/lib.rs\x00"
    data = (commit * 3).encode()
    assert extractors._find_rustc_commits(data) == (extractors.find_rustc_commits(data), False)
    commits, truncated = extractors._find_rustc_commits(data, limit=2)
    assert truncated and commits[0].count == 2
    monkeypatch.setattr(
        scanner_module, "_find_rustc_commits", lambda text, **kw: extractors._find_rustc_commits(text, limit=2, **kw)
    )
    scanner = Scanner([])
    scanner.feed(data)
    assert "Rust toolchain paths: match limit reached" in scanner.stats.limited


def test_undecodable_sentinel_module_information_is_noted():
    bad = extractors._MODINFO_START + b"path\t\xc3\x28\n" + extractors._MODINFO_END
    infos, truncated, rejected = extractors._scan_go_modinfo_sentinels(b"\x00" * 16 + bad, 0x100)
    assert (infos, truncated) == ([], False)
    assert rejected == [(0x110, "module information is not valid UTF-8")]
    scanner = Scanner([go_sig()])
    scanner.feed(b"\x00" * 16 + bad, 0x1000)
    scanner.feed(b"\x00" * 16 + bad, 0x1000)  # the same block again (an overlapping chunk) counts once
    assert scanner.stats.limited == (
        "1 sentinel-framed Go module information block(s) could not be decoded (module information is not valid UTF-8)",
    )


def test_undecodable_sentinel_blocks_are_counted_up_to_a_bound(monkeypatch):
    monkeypatch.setattr(scanner_module, "MAX_GO_INFOS", 2)
    bad = b"\x00" * 16 + extractors._MODINFO_START + b"path\t\xff\n" + extractors._MODINFO_END
    scanner = Scanner([go_sig()])
    scanner.feed(bad * 3)
    assert scanner.stats.limited[0].startswith("at least 2 sentinel-framed Go module information block(s)")


def test_go_build_settings_past_the_cap_are_counted_and_noted():
    settings = [(f"k{index}", "v") for index in range(extractors.MAX_GO_SETTINGS + 44)]
    scanner = Scanner([go_sig()])
    scanner.feed(build_go_buildinfo("go1.21.0", format_modinfo("a.io/app", "v1.0.0", (), settings)))
    runtime = next(m for m in scanner.results() if m.lib == "Go runtime")
    total = extractors.MAX_GO_SETTINGS + 44
    assert runtime.evidence[-1] == (
        f"{total} build setting(s) in the build information ({scanner_module.MAX_GO_SETTINGS_SHOWN} shown as details)"
    )
    assert scanner.stats.limited == (
        f"Go build info: only the first {extractors.MAX_GO_SETTINGS} build settings are kept "
        "(1 block(s), up to 44 more in one)",
    )


def test_overlong_go_module_lines_are_noted():
    long_dep = "dep\tx.org/" + "a" * extractors.MAX_GO_LINE + "\tv1.0.0\th1:"
    text = format_modinfo("a.io/app", "v1.0.0", [("x.org/ok", "v1.0.0")]) + long_dep + "\n"
    scanner = Scanner([go_sig()])
    scanner.feed(build_go_buildinfo("go1.21.0", text))
    assert {m.lib for m in scanner.results() if m.category == "go-module"} == {"a.io/app", "x.org/ok"}
    assert scanner.stats.limited == (
        f"Go build info: lines longer than {extractors.MAX_GO_LINE} characters were skipped, so their modules are "
        "not reported (1 block(s), up to 1 line(s) in one)",
    )


def test_constant_cap_is_noted_and_count_is_a_lower_bound():
    sig = LibSignature(name="tablelib", constants=(AES_HEAD,), symbols=("never_seen",), category="crypto")
    options = ScanOptions(max_hits_per_item=2, constants_alone=True)
    scanner = Scanner([sig], options)
    scanner.feed((AES_HEAD + b"\x00" * 8) * 3)
    (match,) = scanner.results()
    assert match.evidence[0] == "constant " + sig.constant_label(0) + " at 0x0 (+at least 1 more)"
    assert scanner.stats.limited == ("tablelib: only the first 2 occurrences of constant 1 are recorded",)
    exact = Scanner([sig], options)
    exact.feed((AES_HEAD + b"\x00" * 8) * 2)
    assert exact.results()[0].evidence[0].endswith(" (+1 more)") and exact.stats.limited == ()


def test_shared_constant_cap_is_a_lower_bound_in_the_unattributed_entry():
    first = LibSignature(name="one", constants=(TABLE_B,), symbols=("never_seen",), category="crypto")
    second = LibSignature(name="two", constants=(TABLE_B,), symbols=("never_seen_either",), category="crypto")
    scanner = Scanner([first, second], ScanOptions(max_hits_per_item=2, constants_alone=True))
    scanner.feed((TABLE_B + b"\x00" * 8) * 3)
    (match,) = scanner.results()
    assert match.lib.startswith("Unattributed") and match.evidence[0].endswith("(+at least 1 more)")


def test_version_pattern_cap_is_noted():
    sig = LibSignature(name="barlib", version_patterns=(VersionPattern(r"barlib (\d+\.\d+)", anchor="barlib"),))
    data = (b"\x00" * 1000).join(b"barlib 1.%d" % index for index in range(4))
    scanner = Scanner([sig], ScanOptions(max_version_hits=2))
    scanner.feed(data)
    assert scanner.results()[0].versions == ("1.0", "1.1")
    assert scanner.stats.limited == ("barlib: only the first 2 matches of version pattern 1 are recorded",)
    exact = Scanner([sig], ScanOptions(max_version_hits=4))
    exact.feed(data)
    exact.feed(data)  # the same matches again record nothing new and drop nothing
    assert exact.stats.limited == ()


def test_repeated_version_past_the_cap_prints_a_lower_bound():
    sig = LibSignature(name="barlib", version_patterns=(VersionPattern(r"barlib (\d+\.\d+)", anchor="barlib"),))
    data = (b"\x00" * 1000).join([b"barlib 1.0"] * 3)
    (match,) = results_of(sig, data, ScanOptions(max_version_hits=2))
    assert match.evidence[0].endswith("(+at least 1 more)")


def results_of(sig, data, options):
    scanner = Scanner([sig], options)
    scanner.feed(data)
    return scanner.results()


def test_source_path_version_cap_is_noted():
    sig = LibSignature(name="OpenSSL", path_names=("openssl",), category="crypto")
    data = b"\x00/a/openssl-3.0.8/x.c\x00/b/openssl-3.0.9/y.c\x00"
    scanner = Scanner([sig], ScanOptions(max_version_hits=1))
    scanner.feed(data)
    assert scanner.results()[0].versions == ("3.0.8",)
    assert scanner.stats.limited == ("OpenSSL: only the first 1 source-path versions are recorded",)


def test_version_symbol_text_cap_is_noted():
    sig = LibSignature(name="zstd", version_symbols=("ZSTD_versionString",))
    scanner = Scanner([sig], ScanOptions(max_version_hits=1))
    scanner.add_version_texts([(0x10, "ZSTD_versionString", "1.5.6"), (0x20, "ZSTD_versionString", "1.5.7")])
    assert scanner.results()[0].versions == ("1.5.6",)
    assert scanner.stats.limited == ("zstd: only the first 1 version-symbol texts are recorded",)


def test_limit_notes_past_the_cap_are_counted():
    sigs = [
        LibSignature(name=f"lib{index:02d}", version_patterns=(VersionPattern(r"dup (\d+\.\d+)", anchor="dup"),))
        for index in range(scanner_module.MAX_LIMIT_NOTES + 6)
    ]
    scanner = Scanner(sigs, ScanOptions(max_anchor_candidates=1))
    scanner.feed(b"dup 1.0 dup 1.1")
    limited = scanner.stats.limited
    assert len(limited) == scanner_module.MAX_LIMIT_NOTES
    assert limited[-1] == "too many limits to list: 7 more were reached"


# ------------------------------------------------------------------ UTF-16 text seen in both byte orders


def wide_sig(**changes):
    return strings_sig("widelib", "first problem text", "second problem text", encodings=("utf16le", "utf16be"), **changes)


@pytest.mark.parametrize("codec,encoding", [("utf-16-be", "utf16be"), ("utf-16-le", "utf16le")])
def test_utf16_text_is_reported_once_in_its_own_byte_order(codec, encoding):
    first, second = "first problem text".encode(codec), "second problem text".encode(codec)
    data = b"\x00\x00" + first + b"\x00\x00" + second + b"\x00\x00"
    (match,) = scan(data, [wide_sig()])
    assert [(hit.offset, hit.encoding) for hit in match.hits] == [(2, encoding), (4 + len(first), encoding)]
    assert not any("more" in line for line in match.evidence)


def test_utf16_reading_with_odd_alignment_is_dropped_across_chunks():
    text = "first problem text".encode("utf-16-be")
    data = b"\x00\x00" + text + b"\x00\x00" + "second problem text".encode("utf-16-be") + b"\x00\x00"
    scanner = Scanner([wide_sig()])
    scanner.feed(data, 0x100)
    scanner.feed(data[2:], 0x102)  # an overlapping chunk finds the same text again
    (match,) = scanner.results()
    assert [hit.encoding for hit in match.hits] == ["utf16be", "utf16be"]
    assert match.hits[0].offset == 0x102


@pytest.mark.parametrize("codec,encoding", [("utf-16-be", "utf16be"), ("utf-16-le", "utf16le")])
def test_utf16_version_is_recorded_once_in_its_own_byte_order(codec, encoding):
    sig = LibSignature(
        name="widever",
        version_patterns=(VersionPattern(r"widever (\d+\.\d+)", anchor="widever"),),
        encodings=("utf16le", "utf16be"),
    )
    (match,) = scan(b"\x00\x00" + "widever 2.5".encode(codec) + b"\x00\x00", [sig])
    assert match.versions == ("2.5",) and [(hit.offset, hit.encoding) for hit in match.hits] == [(2, encoding)]


def test_constants_seen_again_in_an_overlapping_chunk_are_not_a_cap():
    sig = LibSignature(name="tablelib", constants=(AES_HEAD,), symbols=("never_seen",), category="crypto")
    scanner = Scanner([sig], ScanOptions(max_hits_per_item=2, constants_alone=True))
    data = (AES_HEAD + b"\x00" * 8) * 2
    scanner.feed(data)
    scanner.feed(data)  # the same occurrences again
    assert scanner.results()[0].evidence[0].endswith(" (+1 more)") and scanner.stats.limited == ()
