"""bn_adapter against the fake Binary Ninja API."""

from __future__ import annotations

import hashlib
import json
import os
import re

import binaryninja as bn
import pytest

from lib_fingerprint import bn_adapter
from lib_fingerprint import plugin
from lib_fingerprint.bn_adapter import (
    METADATA_KEY,
    SELECTION_METADATA_KEY,
    TAG_TYPE_NAME,
    _Budget,
    count_tags,
    file_offset_to_address,
    file_sha256,
    has_report,
    iter_chunks,
    load_report,
    load_signatures,
    mapped_ranges,
    raw_view,
    read_config,
    remove_tags,
    scan_range,
    scan_view,
    store_report,
    tag_report,
    unmapped_file_ranges,
    view_name,
)
from lib_fingerprint.core import config
from lib_fingerprint.core.extractors import build_go_pointer_header, format_modinfo
from lib_fingerprint.core import extractors
from lib_fingerprint.core.models import MAX_DETAIL_VALUE, MAX_TEXT_LENGTH, Hit, LibMatch, Report
from lib_fingerprint.core.reporter import to_json
from lib_fingerprint.core.signatures import SIGNATURES

ZLIB_TEXT = (
    b"deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler\x00"
    b"incorrect header check\x00invalid distance too far back\x00"
)
RUSTC = b"rustc version 1.75.0 (82e1608df 2023-12-21)\x00"


def run_config(**values):
    cfg, problems = config.config_from_values(values)
    assert problems == []
    return cfg


def elf_view(text=b"", comment=RUSTC, bss=0x1000):
    """A file of 0x3000 bytes: one segment maps file 0x0-0x2000 at 0x400000 (+ .bss); 0x2000- is unmapped."""
    raw_data = bytearray(0x3000)
    raw_data[0x100 : 0x100 + len(text)] = text
    raw_data[0x2100 : 0x2100 + len(comment)] = comment
    raw = bn.FakeBinaryView(bytes(raw_data), start=0, filename="/samples/app.elf")
    mapped = bytes(raw_data[:0x2000]) + bytes(bss)
    segment = bn.FakeSegment(0x400000, 0x2000 + bss, data_offset=0, data_length=0x2000)
    return bn.FakeBinaryView(mapped, start=0x400000, filename="/samples/app.elf", segments=[segment], raw=raw)


# ------------------------------------------------------------------ settings and signatures


def test_read_config_uses_the_registered_settings():
    plugin._register_settings()
    settings = bn.Settings()
    settings.set_string_list(config.KEY_DISABLED_SIGNATURES, ["OpenSSL"])
    settings.set_string(config.KEY_SCAN_SOURCE, "raw")
    cfg, problems = read_config()
    assert problems == [] and cfg.disabled == ("OpenSSL",) and cfg.source == "raw"


def test_read_config_falls_back_when_settings_are_missing():
    cfg, problems = read_config()
    assert cfg == config.config_from_values({})[0]
    assert len(problems) == len(config.SETTINGS) and all("could not be read" in p for p in problems)


def test_load_signatures_without_a_file():
    result = load_signatures("")
    assert result.signatures is SIGNATURES and result.notes == () and not result.failed


def test_load_signatures_with_a_file_and_disabled_entries(tmp_path):
    path = tmp_path / "sigs.json"
    path.write_text(json.dumps({
        "format": "lib-fingerprint-signatures", "format_version": 2,
        "signatures": [
            {"name": "mylib", "error_strings": ["mylib error one", "mylib error two"]},
            {"name": "zlib", "disabled": True},
        ],
    }))
    result = load_signatures(str(path), ("category:media", "nosuch"))
    names = {sig.name for sig in result.signatures}
    assert "mylib" in names and "zlib" not in names and "FFmpeg libavcodec" not in names
    assert result.notes == (
        f"Loaded 1 custom signature(s) from {path}.",
        "Disabled signatures: category:media, zlib.",
        "These disabled entries match no signature: nosuch.",
    )
    assert not result.failed


@pytest.mark.parametrize("content", ["{", None, "big"])
def test_load_signatures_failures_are_reported(tmp_path, monkeypatch, content):
    path = tmp_path / "sigs.json"
    if content == "big":
        path.write_text("{}")
        monkeypatch.setattr(bn_adapter, "MAX_SIGNATURE_FILE_BYTES", 1)
    elif content is not None:
        path.write_text(content)
    result = load_signatures(str(path))
    assert result.failed and result.signatures is SIGNATURES
    (note,) = result.notes
    assert note.startswith(f"Custom signatures from {path} were NOT loaded (")
    assert note.endswith("); only the built-in signatures were used.")


# ------------------------------------------------------------------ ranges and chunks


def test_mapped_ranges_skip_zero_filled_tails_and_merge():
    view = bn.FakeBinaryView(
        bytes(0x100),
        segments=[
            bn.FakeSegment(0x1000, 0x100, 0, 0x80),
            bn.FakeSegment(0x1080, 0x80, 0x80, 0x10),  # adjacent: merged
            bn.FakeSegment(0x3000, 0x100, 0x100, 0),  # .bss only: skipped
        ],
    )
    assert mapped_ranges(view) == [(0x1000, 0x1090)]


def test_mapped_ranges_fall_back_to_full_segments_and_to_the_whole_view():
    memory = bn.FakeBinaryView(bytes(0x10), segments=[bn.FakeSegment(0x1000, 0x100, 0, 0)])
    assert mapped_ranges(memory) == [(0x1000, 0x1100)]
    flat = bn.FakeBinaryView(bytes(0x40), start=0x10)
    assert mapped_ranges(flat) == [(0x10, 0x50)]
    assert mapped_ranges(bn.FakeBinaryView(b"")) == []

    class Broken(bn.FakeBinaryView):
        @property
        def segments(self):
            raise RuntimeError("no segments")

    assert mapped_ranges(Broken(bytes(8), start=0)) == [(0, 8)]


def test_unmapped_file_ranges():
    raw = bn.FakeBinaryView(bytes(0x1000), start=0)
    view = bn.FakeBinaryView(
        b"",
        segments=[
            bn.FakeSegment(0x400000, 0x200, 0x100, 0x200),
            bn.FakeSegment(0x401000, 0x200, 0x200, 0x200),  # overlaps the first in the file
            bn.FakeSegment(0x402000, 0x100, 0x800, 0x100),
            bn.FakeSegment(0x403000, 0x100, 0, 0),  # no file data
        ],
    )
    assert unmapped_file_ranges(view, raw) == [(0, 0x100), (0x400, 0x800), (0x900, 0x1000)]
    covering = bn.FakeBinaryView(b"", segments=[bn.FakeSegment(0, 0x2000, 0, 0x2000)])
    assert unmapped_file_ranges(covering, raw) == []


def test_raw_view_and_view_name():
    view = elf_view()
    assert raw_view(view) is view.file.raw and view_name(view) == "app.elf"

    class NoFile:
        parent_view = "parent"

    assert raw_view(NoFile()) == "parent" and view_name(NoFile()) == "binary"


def test_iter_chunks_charges_only_new_bytes():
    view = bn.FakeBinaryView(bytes(range(256)) * 4, start=0)
    budget = _Budget(10_000)
    chunks = list(iter_chunks(view, [(0, 1024)], budget, chunk_size=400, overlap=100))
    assert [(start, len(data), fresh) for start, data, fresh in chunks] == [
        (0, 400, 400), (300, 400, 300), (600, 400, 300), (900, 124, 24),
    ]
    assert budget.remaining == 10_000 - 1024 and not budget.truncated


def test_iter_chunks_budget_truncation_and_holes():
    view = bn.FakeBinaryView(bytes(100), start=0)
    budget = _Budget(150)
    chunks = list(iter_chunks(view, [(0, 100), (1000, 1100), (2000, 2100)], budget, chunk_size=64, overlap=8))
    # The hole at 1000 reads nothing and is skipped, but its bytes count against the budget.
    assert [start for start, _data, _fresh in chunks] == [0, 56]
    assert budget.truncated
    with pytest.raises(ValueError):
        list(iter_chunks(view, [(0, 10)], _Budget(10), chunk_size=8, overlap=8))


# ------------------------------------------------------------------ scanning


def test_default_scan_covers_segments_and_unmapped_file_data():
    view = elf_view(ZLIB_TEXT)
    outcome = scan_view(view, SIGNATURES, run_config())
    report = outcome.report
    assert report.address_space == "virtual" and not outcome.cancelled and not outcome.truncated
    found = {m.lib: m for m in report.matches}
    assert found["zlib"].version == "1.3.1" and found["zlib"].first_offset == 0x400100
    rust = found["Rust standard library"]
    assert rust.version == "1.75.0" and rust.hits[0].space == "file"
    assert "at file offset 0x2100" in rust.evidence[0]
    assert any("byte(s) of file data that no segment maps were scanned too" in note for note in report.notes)
    # The zero-filled .bss tail is not read.
    assert all(address < 0x402000 for address, _size in view.read_calls)


def test_mapped_only_scan_misses_unmapped_data():
    outcome = scan_view(elf_view(ZLIB_TEXT), SIGNATURES, run_config(**{config.KEY_SCAN_SOURCE: "mapped"}))
    names = {m.lib for m in outcome.report.matches}
    assert "zlib" in names and "Rust standard library" not in names


def test_raw_scan_uses_file_offsets():
    outcome = scan_view(elf_view(ZLIB_TEXT), SIGNATURES, run_config(**{config.KEY_SCAN_SOURCE: "raw"}))
    report = outcome.report
    assert report.address_space == "file"
    zlib = next(m for m in report.matches if m.lib == "zlib")
    assert zlib.first_offset == 0x100


def test_raw_scan_without_a_raw_view_falls_back():
    view = bn.FakeBinaryView(ZLIB_TEXT, start=0x1000)
    outcome = scan_view(view, SIGNATURES, run_config(**{config.KEY_SCAN_SOURCE: "raw"}))
    assert outcome.report.address_space == "virtual"
    assert "No raw view is available; the mapped segments were scanned instead." in outcome.report.notes
    # mapped+unmapped without a raw view or segments scans just the view.
    plain = scan_view(view, SIGNATURES, run_config())
    assert [m.lib for m in plain.report.matches] == ["zlib"]


def test_scan_records_identity_settings_and_notes():
    view = elf_view(ZLIB_TEXT)
    outcome = scan_view(view, SIGNATURES, run_config(), notes=["Setting problem: x"])
    report = outcome.report
    assert report.sha256 == hashlib.sha256(bytes(view.file.raw.data)).hexdigest()
    assert (report.file_format, report.arch, report.tool_version) == ("ELF", "x86_64", "1.2.4")
    assert re.fullmatch(r"[0-9a-f]{64}", report.signature_digest)
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", report.created)
    assert dict(report.settings)["data"] == "mapped+unmapped"
    assert report.notes[0] == "Setting problem: x" and report.scope == "" and report.source == "app.elf"


def test_scan_uses_defined_symbols_only():
    view = elf_view()
    for address, name in ((0x400500, "sqlite3_open"), (0x400510, "sqlite3_step"), (0x400520, "sqlite3_close")):
        view.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, address, name))
    view.define_user_symbol(bn.Symbol(bn.SymbolType.ImportedFunctionSymbol, 0x400600, "png_read_info"))
    view.define_user_symbol(bn.Symbol(bn.SymbolType.ImportedFunctionSymbol, 0x400610, "png_create_read_struct"))
    view.define_user_symbol(bn.Symbol(bn.SymbolType.ImportedFunctionSymbol, 0x400620, "png_destroy_read_struct"))
    report = scan_view(view, SIGNATURES, run_config()).report
    names = [m.lib for m in report.matches]
    assert "SQLite" in names and "libpng" not in names  # imports mean dynamic linking
    assert "3 defined symbol(s) were matched against the signatures." in report.notes
    off = scan_view(view, SIGNATURES, run_config(**{config.KEY_USE_SYMBOLS: False})).report
    assert "SQLite" not in [m.lib for m in off.matches]


def test_symbol_reading_is_robust():
    class Odd:
        type = bn.SymbolType.FunctionSymbol
        raw_name = b"sqlite3_open"
        full_name = None
        short_name = "sqlite3_open"
        address = 0x10

    class Bad:
        type = bn.SymbolType.FunctionSymbol

        @property
        def address(self):
            raise RuntimeError("gone")

    class View:
        def get_symbols(self):
            return [Odd(), Bad()]

    assert list(bn_adapter._defined_symbols(View())) == [(0x10, ("sqlite3_open",))]

    class Failing:
        def get_symbols(self):
            raise RuntimeError("no symbols")

    assert list(bn_adapter._defined_symbols(Failing())) == []
    assert list(bn_adapter._defined_symbols(object())) == []


def test_pre_118_go_build_info_is_resolved_through_the_view():
    modinfo = extractors._MODINFO_START + format_modinfo("old.example/app", "v0.1.0").encode() + extractors._MODINFO_END
    version = b"go1.16.15"
    data = bytearray(0x2000)
    data[0x100 : 0x120] = build_go_pointer_header(0x401000, 0x401010)
    data[0x1000 : 0x1010] = (0x401800).to_bytes(8, "little") + len(version).to_bytes(8, "little")
    data[0x1010 : 0x1020] = (0x401900).to_bytes(8, "little") + len(modinfo).to_bytes(8, "little")
    data[0x1800 : 0x1800 + len(version)] = version
    data[0x1900 : 0x1900 + len(modinfo)] = modinfo
    view = bn.FakeBinaryView(bytes(data), start=0x400000, segments=[bn.FakeSegment(0x400000, 0x2000, 0, 0x2000)])
    report = scan_view(view, SIGNATURES, run_config()).report
    found = {m.lib: m for m in report.matches}
    assert found["Go runtime"].version == "1.16.15"
    assert found["old.example/app"].version == "v0.1.0"


GO_SIGNATURES = tuple(sig for sig in SIGNATURES if sig.extractor == "go-buildinfo")
STRINGS_AT = 0x100000  # view offset of the data segment: Go string headers, then the strings


def go_header_segments_view(version_length=len(b"go1.16.15")):
    """64 separate 512-byte segments of 16 pre-1.18 headers each, all pointing at one 1 MiB module text."""
    start = 0x400000
    version = b"go1.16.15" + b" " * (version_length - len(b"go1.16.15"))
    text = format_modinfo("old.example/app", "v0.1.0").encode() + b"#" * extractors.MAX_GO_STRING
    modinfo = (extractors._MODINFO_START + text)[: extractors.MAX_GO_STRING - 17] + b"\n" + extractors._MODINFO_END
    version_at, modinfo_at = STRINGS_AT + 0x100, STRINGS_AT + 0x100 + len(version)
    data = bytearray(modinfo_at + len(modinfo))
    data[STRINGS_AT : STRINGS_AT + 16] = (start + version_at).to_bytes(8, "little") + len(version).to_bytes(8, "little")
    data[STRINGS_AT + 16 : STRINGS_AT + 32] = (start + modinfo_at).to_bytes(8, "little") + len(modinfo).to_bytes(8, "little")
    data[version_at : version_at + len(version)] = version
    data[modinfo_at : modinfo_at + len(modinfo)] = modinfo
    headers = build_go_pointer_header(start + STRINGS_AT, start + STRINGS_AT + 16) * 16
    segments = []
    for number in range(64):
        data[0x1000 * number : 0x1000 * number + len(headers)] = headers
        segments.append(bn.FakeSegment(start + 0x1000 * number, len(headers), 0x1000 * number, len(headers)))
    segments.append(bn.FakeSegment(start + STRINGS_AT, len(data) - STRINGS_AT, STRINGS_AT, len(data) - STRINGS_AT))
    return bn.FakeBinaryView(bytes(data), start=start, segments=segments)


def large_reads(view):
    return [(address, size) for address, size in view.read_calls if size >= 64 << 10]


def test_go_pointer_headers_in_many_segments_cost_bounded_reads():
    view = go_header_segments_view()
    outcome = scan_view(view, GO_SIGNATURES, run_config())
    assert not outcome.cancelled
    report = outcome.report
    found = {m.lib: m for m in report.matches}
    assert found["Go runtime"].version == "1.16.15" and found["old.example/app"].version == "v0.1.0"
    cap = extractors.MAX_GO_BLOBS
    assert f"Go build info: only the first {cap} pre-1.18 headers are resolved" in report.stats.limited
    # The data segment is fed once; the 1 MiB module text is followed once, not once per header (1024 headers).
    assert len(large_reads(view)) <= 2
    resolved = [call for call in view.read_calls if call[0] == 0x400000 + STRINGS_AT + 16 and call[1] == 16]
    assert len(resolved) == 1


def test_an_oversized_go_version_is_never_read_through_the_view():
    view = go_header_segments_view(version_length=extractors.MAX_GO_STRING)
    report = scan_view(view, GO_SIGNATURES, run_config()).report
    version_at = 0x400000 + STRINGS_AT + 0x100
    assert [call for call in view.read_calls if call[0] == version_at] == []
    assert len(large_reads(view)) == 1  # the data segment feed only
    reason = f"Go version length {extractors.MAX_GO_STRING} exceeds {extractors.MAX_GO_VERSION}"
    assert any(note.endswith(reason) for note in report.stats.notes)


def test_cancel_during_go_pointer_resolution_stores_nothing(monkeypatch):
    view = go_header_segments_view()
    string_headers = {0x400000 + STRINGS_AT, 0x400000 + STRINGS_AT + 16}
    reads = []
    original = view.read

    def read(address, length):
        if address in string_headers and length == 16:  # a string header read by the resolution, not a feed
            reads.append(address)
        return original(address, length)

    view.read = read
    outcome = scan_view(view, GO_SIGNATURES, run_config(), should_cancel=lambda: bool(reads))
    assert outcome.cancelled and outcome.report.stats.cancelled and outcome.report.sha256 == ""
    assert reads == sorted(string_headers)  # one header was resolved, then the cancel was seen
    # Through the command: the Cancel button stops the resolution and the scan stores nothing.
    plugin._register_settings()
    plugin._RUNNING.clear()
    reads.clear()
    monkeypatch.setattr(plugin.ScanTask, "is_cancelled", lambda self: bool(reads))
    try:
        task = plugin.scan_binary(view)
    finally:
        plugin._RUNNING.clear()
    assert reads == sorted(string_headers)
    assert task.outcome.cancelled and METADATA_KEY not in view.metadata and view.reports == []
    assert not has_report(view)


def test_progress_and_cancellation():
    view = bn.FakeBinaryView(bytes(3 << 20), start=0)
    seen = []
    outcome = scan_view(view, SIGNATURES[:3], run_config(), progress=lambda done, total: seen.append((done, total)))
    assert seen[-1] == (3 << 20, 3 << 20) and [d for d, _t in seen] == sorted(d for d, _t in seen)
    assert outcome.report.stats.bytes_scanned == 3 << 20  # overlapping chunk bytes are not counted twice
    limited = []
    scan_view(view, SIGNATURES[:3], run_config(**{config.KEY_MAX_SCAN_MIB: 1}),
              progress=lambda done, total: limited.append((done, total)))
    assert limited[-1] == (1 << 20, 1 << 20)  # the total is the scan limit, so progress reaches 100%
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 2

    cancelled = scan_view(view, SIGNATURES, run_config(), should_cancel=cancel)
    assert cancelled.cancelled and cancelled.report.stats.cancelled and cancelled.report.sha256 == ""


def test_cancel_before_the_first_chunk():
    outcome = scan_view(bn.FakeBinaryView(bytes(64), start=0), SIGNATURES, run_config(), should_cancel=lambda: True)
    assert outcome.cancelled and outcome.report.matches == ()


def test_truncated_scan_is_noted():
    view = bn.FakeBinaryView(bytes(2 << 20), start=0)
    outcome = scan_view(view, SIGNATURES[:2], run_config(**{config.KEY_MAX_SCAN_MIB: 1}))
    assert outcome.truncated
    assert "Only the first 1 MiB were scanned (setting 'Maximum data to scan')." in outcome.report.notes


def test_scan_range():
    view = elf_view(ZLIB_TEXT)
    outcome = scan_range(view, 0x400100, 0x100, SIGNATURES, run_config())
    report = outcome.report
    assert report.scope == "selection 0x400100-0x400200" and report.address_space == "virtual"
    assert [m.lib for m in report.matches] == ["zlib"]
    assert "A selection scan always reads the selected addresses; the 'Data to scan' setting does not apply." in report.notes
    assert "Symbols are not used for a selection scan." in report.notes
    mapped = scan_range(view, 0x400100, 0x100, SIGNATURES, run_config(**{config.KEY_SCAN_SOURCE: "mapped"}))
    assert not any("Data to scan" in note for note in mapped.report.notes)
    empty = scan_range(view, 0x400100, 0, SIGNATURES, run_config())
    assert empty.report.matches == () and empty.report.scope == "selection 0x400100-0x400100"


def test_file_sha256_edge_cases(monkeypatch):
    assert file_sha256(bn.FakeBinaryView(b"x")) == ""  # no raw view
    view = elf_view()
    assert file_sha256(view, lambda: True) == ""
    monkeypatch.setattr(bn_adapter, "MAX_HASH_BYTES", 10)
    assert file_sha256(view) == ""

    class Short:
        start, end = 0, 10

        def read(self, address, size):
            return b"abc"

    class Holder:
        class file:
            raw = Short()

    monkeypatch.setattr(bn_adapter, "MAX_HASH_BYTES", 1 << 30)
    assert file_sha256(Holder()) == ""

    class BadRaw:
        @property
        def start(self):
            raise RuntimeError("gone")

    class Holder2:
        class file:
            raw = BadRaw()

    assert file_sha256(Holder2()) == ""


def test_text_attributes_are_bounded():
    class View:
        view_type = "V" * 100
        arch = None

    assert bn_adapter._text_attr(View(), "view_type") == "V" * 64
    assert bn_adapter._text_attr(View(), "arch", "name") == ""
    assert bn_adapter._text_attr(View(), "missing") == ""


# ------------------------------------------------------------------ stored reports


def sample_report(**changes):
    values = {
        "matches": (
            LibMatch("zlib", "1.3", 0.9, ("e",), ("1.3",), "compression",
                     (Hit("string", 0x400010, 5, "x"), Hit("constant", 0x2100, 8, "t", "file"), Hit("string", 0x9, 1, "y"))),
            LibMatch("golang.org/x/net", "v1", 0.95, ("dep",), ("v1",), "go-module", (Hit("buildinfo", 0x400020, 1, "b"),)),
        ),
        "source": "app.elf",
    }
    values.update(changes)
    return Report(**values)


def test_store_and_load_reports():
    view = elf_view()
    assert load_report(view) == (None, None) and not has_report(view)
    store_report(view, sample_report())
    assert view.metadata_persistent[METADATA_KEY] is True
    store_report(view, sample_report(scope="selection 0x1-0x2"), False, SELECTION_METADATA_KEY)
    assert view.metadata_persistent[SELECTION_METADATA_KEY] is False
    assert load_report(view)[0] == sample_report()
    assert load_report(view, SELECTION_METADATA_KEY)[0].scope == "selection 0x1-0x2"
    assert has_report(view) and has_report(view, SELECTION_METADATA_KEY)


def test_load_report_problems():
    view = elf_view()
    view.metadata[METADATA_KEY] = b"{"
    report, problem = load_report(view)
    assert report is None and problem.startswith("the stored report is damaged")
    view.metadata[METADATA_KEY] = 5
    assert load_report(view)[1] == "the stored report has an unexpected type (int)"
    view.metadata[METADATA_KEY] = to_json(sample_report()).encode()
    assert load_report(view)[0] == sample_report()

    class Failing:
        def query_metadata(self, key):
            raise RuntimeError("database closed")

    report, problem = load_report(Failing())
    assert report is None and problem.startswith("the stored report could not be read")
    assert not has_report(Failing())


def test_file_offset_to_address():
    view = elf_view()
    assert file_offset_to_address(view, 0x10) == 0x400010
    assert file_offset_to_address(view, 0x2100) is None

    class Failing:
        def get_address_for_data_offset(self, offset):
            raise RuntimeError("x")

    assert file_offset_to_address(Failing(), 1) is None

    class Plain:
        segments = [bn.FakeSegment(0x1000, 0x100, 0x200, 0x100)]

    assert file_offset_to_address(Plain(), 0x250) == 0x1050
    assert file_offset_to_address(Plain(), 0x50) is None


# ------------------------------------------------------------------ tags


def test_tag_report_in_one_undo_step_without_duplicates():
    view = elf_view()
    report = sample_report()
    first = tag_report(view, report)
    # 0x2100 (file) is not mapped and 0x9 is not a valid address; the Go module is not tagged.
    assert (first.added, first.skipped, first.duplicates) == (1, 2, 0)
    assert view.transactions == 1
    (address, tag, user) = view.tags[0]
    assert address == 0x400010 and tag.data == "zlib 1.3: string x" and user is True
    second = tag_report(view, report)
    assert (second.added, second.duplicates) == (0, 1) and len(view.tags) == 1
    assert count_tags(view) == 1


def test_tag_report_replaces_old_tags():
    view = elf_view()
    tag_report(view, sample_report())
    view.add_tag(0x400050, "Other", "not ours")
    other = view.create_tag_type("Other", "x")
    view.add_tag(0x400050, "Other", "not ours")
    result = tag_report(view, sample_report(), replace_existing=True)
    assert result.removed == 1 and result.added == 1
    assert sorted(tag.type.name for _a, tag, _u in view.tags) == [TAG_TYPE_NAME, other.name]


def test_tag_report_tags_referencing_functions():
    view = bn.FakeBinaryView(bytes(0x100), start=0x1000, functions=[(0x1080, "use_zlib")])
    view.code_refs = {0x1010: [0x1080, 0x1080, 0x10C0]}
    report = Report(matches=(LibMatch("zlib", "1.3", 0.9, ("e",), ("1.3",), "compression",
                                      (Hit("string", 0x1010, 5, "x"), Hit("symbol", 0x1020, 0, "inflate"))),))
    result = tag_report(view, report)
    assert result.functions == 2 and result.added == 4
    texts = sorted(tag.data for _a, tag, _u in view.tags)
    assert "zlib 1.3: function references string evidence at 0x1010" in texts
    again = tag_report(view, report)
    assert again.added == 0 and again.duplicates == 4
    plain = bn.FakeBinaryView(bytes(0x100), start=0x1000)
    plain.code_refs = {0x1010: [0x1080]}
    assert tag_report(plain, report, tag_functions=False).functions == 0


def test_tag_limit_counts_function_tags_too():
    view = bn.FakeBinaryView(bytes(0x100), start=0x1000)
    view.code_refs = {0x1010: [0x1080]}
    report = Report(matches=(LibMatch("zlib", None, 0.9, ("e",), (), "compression", (Hit("string", 0x1010, 5, "x"),)),))
    result = tag_report(view, report, limit=1)
    assert (result.added, result.skipped, result.functions) == (1, 1, 0)


def test_tag_report_in_file_offset_reports():
    view = elf_view()
    report = Report(matches=(LibMatch("zlib", None, 0.9, ("e",), (), "compression",
                                      (Hit("string", 0x10, 5, "x"), Hit("symbol", 0x400020, 0, "f", "virtual"))),),
                    address_space="file")
    result = tag_report(view, report)
    assert result.added == 2 and sorted(a for a, _t, _u in view.tags) == [0x400010, 0x400020]


def test_tag_report_limit_and_duplicate_hits():
    view = bn.FakeBinaryView(bytes(0x100), start=0x1000)
    hits = tuple(Hit("string", 0x1000 + i, 1, "x") for i in range(5)) + (Hit("constant", 0x1000, 8, "dup"),)
    report = Report(matches=(LibMatch("lib", None, 0.5, hits=hits),))
    result = tag_report(view, report, limit=3, tag_functions=False)
    assert (result.added, result.skipped) == (3, 2)


def test_remove_tags():
    view = elf_view()
    tag_report(view, sample_report())
    view.create_tag_type("Other", "x")
    view.add_tag(0x400030, "Other", "keep")
    assert remove_tags(view) == 1 and count_tags(view) == 0 and len(view.tags) == 1
    assert remove_tags(view) == 0


def test_tag_helpers_tolerate_missing_api():
    class Bare:
        pass

    assert bn_adapter._our_tags(Bare()) == [] and bn_adapter._existing_texts(Bare(), 0) == set()
    assert bn_adapter._referencing_functions(Bare(), 0) == []

    class Failing:
        def get_tags(self):
            raise RuntimeError("x")

        def get_tags_at(self, address):
            raise RuntimeError("x")

        def get_code_refs(self, address, max_items=None):
            raise RuntimeError("x")

    assert bn_adapter._our_tags(Failing()) == [] and bn_adapter._existing_texts(Failing(), 0) == set()
    assert bn_adapter._referencing_functions(Failing(), 0) == []
    assert bn_adapter._tag_type_name(object()) == ""


def test_valid_address_and_transaction_fallbacks():
    class Plain:
        start, end = 0x10, 0x20

    assert bn_adapter._valid_address(Plain(), 0x15) and not bn_adapter._valid_address(Plain(), 0x20)

    class Failing:
        def is_valid_offset(self, address):
            raise RuntimeError("x")

    assert not bn_adapter._valid_address(Failing(), 0)
    with bn_adapter._transaction(Plain()):
        pass


def test_long_tag_text_is_clipped():
    text = bn_adapter._tag_text(LibMatch("lib", "1", 0.5), "string", "x" * 400)
    assert len(text) == 240 and text.endswith("...")


def test_function_tagging_can_be_added_later():
    view = bn.FakeBinaryView(bytes(0x100), start=0x1000)
    view.code_refs = {0x1010: [0x1080]}
    report = Report(matches=(LibMatch("zlib", None, 0.9, ("e",), (), "compression", (Hit("string", 0x1010, 5, "x"),)),))
    assert tag_report(view, report, tag_functions=False).added == 1
    later = tag_report(view, report)
    assert (later.added, later.functions, later.duplicates) == (1, 1, 1)


def test_cancel_while_reading_symbols():
    view = elf_view()
    for index in range(5000):
        view.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 0x400000 + index, f"f{index}"))
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 3  # the chunk loop passes, then the symbol loop is stopped

    outcome = scan_view(view, SIGNATURES[:2], run_config(**{config.KEY_SCAN_SOURCE: "mapped"}), should_cancel=cancel)
    assert outcome.cancelled and outcome.report.stats.cancelled
    assert outcome.report.stats.bytes_scanned == 0x2000  # the data was scanned: the symbol loop was cancelled
    examined = list(bn_adapter._defined_symbols(view, lambda: False))
    assert len(examined) == 5000
    assert list(bn_adapter._defined_symbols(view, lambda: True)) == []


# ------------------------------------------------------------------ short reads (unreadable holes)


class HoleyView(bn.FakeBinaryView):
    """A view whose reads stop at an unreadable range, like Binary Ninja's (with ``get_next_valid_offset``)."""

    def __init__(self, data, hole, **kwargs):
        super().__init__(data, **kwargs)
        self.hole = hole

    def read(self, addr, length):
        self.read_calls.append((addr, length))
        low, high = self.hole
        if low <= addr < high or addr < self.start or addr >= self.end:
            return b""
        stop = min(addr + length, self.end, low if addr < low else self.end)
        return bytes(self.data[addr - self.start : stop - self.start])

    def get_next_valid_offset(self, addr):
        low, high = self.hole
        return high if low <= addr < high else addr


def test_a_selection_across_an_unreadable_gap_is_scanned():
    data = bytearray(0x3000)
    data[0x2100 : 0x2100 + len(ZLIB_TEXT)] = ZLIB_TEXT
    view = HoleyView(bytes(data), (0x401000, 0x402000), start=0x400000)
    outcome = scan_range(view, 0x400000, 0x3000, SIGNATURES, run_config())
    report = outcome.report
    # The data behind the hole was found and only the readable bytes count as scanned.
    assert [m.lib for m in report.matches] == ["zlib"] and report.matches[0].first_offset == 0x402100
    assert report.stats.bytes_scanned == 0x2000 and not outcome.cancelled
    # The read after the hole starts at the next readable address.
    assert (0x402000, 0x1000) in view.read_calls


def test_short_reads_never_yield_more_new_bytes_than_data():
    view = HoleyView(bytes(range(256)) * 16, (0x400, 0x800), start=0)
    chunks = list(iter_chunks(view, [(0, 0x1000)], _Budget(1 << 20), chunk_size=0x300, overlap=0x40))
    assert all(0 < fresh <= len(data) for _start, data, fresh in chunks)
    assert sum(fresh for _start, _data, fresh in chunks) == 0xC00  # every readable byte once
    assert [start for start, _data, _fresh in chunks][:3] == [0, 0x2C0, 0x800]


def test_a_range_starting_inside_a_hole_continues_at_the_next_readable_address():
    # Binary Ninja reads nothing at an unreadable start address; the readable bytes behind the hole are scanned.
    view = HoleyView(bytes(range(256)) * 16, (0x400, 0x800), start=0)
    chunks = list(iter_chunks(view, [(0x408, 0x1000)], _Budget(1 << 20), chunk_size=0x300, overlap=0x40))
    assert chunks[0][0] == 0x800
    assert sum(fresh for _start, _data, fresh in chunks) == 0x800  # every readable byte of the range once


def test_a_range_past_the_end_of_the_view_no_longer_fails():
    view = bn.FakeBinaryView(ZLIB_TEXT, start=0x1000)
    outcome = scan_range(view, 0x1000, 0x10000, SIGNATURES, run_config())
    assert [m.lib for m in outcome.report.matches] == ["zlib"]
    assert outcome.report.stats.bytes_scanned == len(ZLIB_TEXT)


# ------------------------------------------------------------------ notes and settings always fit a report


def test_long_disabled_lists_never_break_a_scan():
    names = [sig.name for sig in SIGNATURES] + ["category:crypto", "nosuch"]
    cfg = run_config(**{config.KEY_DISABLED_SIGNATURES: names})
    signature_set = load_signatures(cfg.custom_signatures, cfg.disabled)
    assert all(len(note) <= MAX_TEXT_LENGTH for note in signature_set.notes)
    assert signature_set.notes[0].startswith("Disabled signatures: ") and " more." in signature_set.notes[0]
    outcome = scan_view(elf_view(ZLIB_TEXT), signature_set.signatures, cfg, notes=signature_set.notes)
    assert all(len(note) <= MAX_TEXT_LENGTH for note in outcome.report.notes)


def test_a_long_custom_signature_path_never_breaks_a_scan(tmp_path):
    path = str(tmp_path.joinpath(*["d" * 100] * 6, "sigs.json"))
    assert len(path) > 600
    cfg = run_config(**{config.KEY_CUSTOM_SIGNATURES: path})
    signature_set = load_signatures(cfg.custom_signatures, cfg.disabled)
    assert signature_set.failed and all(len(note) <= MAX_TEXT_LENGTH for note in signature_set.notes)
    assert "were NOT loaded" in signature_set.notes[0]
    outcome = scan_view(elf_view(ZLIB_TEXT), signature_set.signatures, cfg, notes=signature_set.notes)
    report = outcome.report
    assert len(dict(report.settings)["custom signatures"]) <= MAX_DETAIL_VALUE
    assert all(len(note) <= MAX_TEXT_LENGTH for note in report.notes)
    assert "zlib" in [m.lib for m in report.matches]


def test_load_signatures_reads_only_regular_files(tmp_path):
    result = load_signatures(str(tmp_path))  # a directory
    assert result.failed and result.signatures is SIGNATURES
    assert "not a regular file" in result.notes[0]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs need a POSIX system")
def test_load_signatures_does_not_block_on_a_fifo(tmp_path):
    fifo = tmp_path / "sigs.json"
    os.mkfifo(fifo)
    result = load_signatures(str(fifo))
    assert result.failed and "not a regular file" in result.notes[0]


# ------------------------------------------------------------------ stored reports always load again


def big_report(matches: int, hits: int) -> Report:
    return Report(
        matches=tuple(
            LibMatch(f"lib{number}", "1.0", 0.9, ("evidence",), ("1.0",), "compression",
                     tuple(Hit("string", 0x400000 + index, 4, "x" * 40) for index in range(hits)))
            for number in range(matches)
        ),
        source="big.bin",
    )


def test_a_report_too_large_to_store_whole_keeps_fewer_hits(monkeypatch):
    monkeypatch.setattr(bn_adapter, "MAX_REPORT_BYTES", 100_000)
    report = big_report(4, 600)
    assert len(to_json(report)) > 100_000
    view = elf_view()
    assert store_report(view, report) is True
    loaded, problem = load_report(view)
    assert problem is None and loaded is not None
    assert [len(match.hits) for match in loaded.matches] == [bn_adapter.MAX_STORED_HITS] * 4
    assert [match.evidence for match in loaded.matches] == [match.evidence for match in report.matches]
    assert "were kept" in loaded.notes[-1]


def test_a_report_too_large_even_with_fewer_hits_is_not_stored(monkeypatch):
    monkeypatch.setattr(bn_adapter, "MAX_REPORT_BYTES", 2_000)
    view = elf_view()
    assert store_report(view, big_report(40, 70)) is False
    assert load_report(view) == (None, None) and not has_report(view)
    assert any(level == "warn" and "was not stored" in text for level, text in bn.LOG)


def test_a_report_from_a_newer_version_is_not_called_damaged():
    view = elf_view()
    document = json.loads(to_json(sample_report()))
    document["format_version"] = 99
    view.metadata[METADATA_KEY] = json.dumps(document)
    report, problem = load_report(view)
    assert report is None
    assert problem.startswith("the stored report was written by a newer version of Library Fingerprint")
    assert "damaged" not in problem


def test_tag_helpers_list_only_tags_of_an_existing_tag_type(monkeypatch):
    class NoType:
        def get_tag_type(self, name):
            return None

        def get_tags(self, auto=None):
            raise AssertionError("tags must not be listed when the tag type does not exist")

        tags_for_data_by_type = get_tags

    assert count_tags(NoType()) == 0 and remove_tags(NoType()) == 0
    view = elf_view()
    tag_report(view, sample_report())
    other = view.create_tag_type("Other", "x")
    view.tags.extend((0x400100 + i, bn.Tag(other, "not ours"), False) for i in range(50))
    listed = []
    monkeypatch.setattr(view, "get_tags", lambda auto=None: listed.append(auto) or [])
    assert count_tags(view) == 1 and listed == []  # only the tags of our type are listed
    monkeypatch.undo()
    # Without tags_for_data_by_type only user data tags are listed, not the auto tags of other analyses.
    monkeypatch.setattr(type(view), "tags_for_data_by_type", None)
    ours = view.get_tag_type(TAG_TYPE_NAME)
    view.tags.append((0x400040, bn.Tag(ours, "an auto tag"), False))
    assert count_tags(view) == 1
    assert remove_tags(view) == 1 and sum(1 for _a, tag, _u in view.tags if tag.type is ours) == 1
