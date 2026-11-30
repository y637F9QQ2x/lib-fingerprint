"""Version symbols read through Binary Ninja, and the cheap stored-report checks used by menus."""

from __future__ import annotations

import types

import binaryninja as bn

from lib_fingerprint import bn_adapter
from lib_fingerprint.bn_adapter import (
    INFO_SUFFIX,
    METADATA_KEY,
    SELECTION_METADATA_KEY,
    has_report,
    report_info,
    scan_view,
    store_report,
    version_texts,
)
from lib_fingerprint.core import config
from lib_fingerprint.core.models import Report
from lib_fingerprint.core.reporter import to_json
from lib_fingerprint.core.signatures import SIGNATURES

BASE = 0x400000


def run_config(**values):
    cfg, problems = config.config_from_values(values)
    assert problems == []
    return cfg


def image(blobs: dict[int, bytes], functions=(), size=0x2000, **view_args) -> bn.FakeBinaryView:
    data = bytearray(size)
    for address, blob in blobs.items():
        data[address - BASE : address - BASE + len(blob)] = blob
    return bn.FakeBinaryView(bytes(data), start=BASE, functions=list(functions), **view_args)


def ptr(value: int, size: int = 8, order: str = "little") -> bytes:
    return value.to_bytes(size, order)


def found(report):
    return {match.lib: match for match in report.matches}


def test_function_returning_a_version_string():
    view = image({0x400800: b"1.5.7\x00"}, functions=[(0x400500, "ZSTD_versionString")])
    view.refs_from = {0x400504: [0x400800, 0x400600]}  # the string and some other reference
    report = scan_view(view, SIGNATURES, run_config()).report
    zstd = found(report)["Zstandard"]
    assert zstd.version == "1.5.7"
    assert zstd.evidence[0] == 'version 1.5.7 from the version function ZSTD_versionString (returns "1.5.7") at 0x400500'
    assert "1 version(s) were read from what version functions return." in report.notes
    address, function, length = view.refs_from_calls[0]
    assert address == 0x400500 and function.start == 0x400500 and length == 16


def test_function_returning_a_structure_that_points_to_the_version():
    # nghttp2_version() returns &version: {int age; int num; const char *version_str; const char *proto_str}
    struct = (1).to_bytes(4, "little") + (0x014400).to_bytes(4, "little") + ptr(0x400900) + ptr(0x400910)
    view = image({0x400800: struct, 0x400900: b"1.68.0\x00", 0x400910: b"h2\x00"},
                 functions=[(0x400500, "nghttp2_version")])
    view.refs_from = {0x400500: [0x400800]}
    assert found(scan_view(view, SIGNATURES, run_config()).report)["nghttp2"].version == "1.68.0"


def test_data_symbols_hold_or_point_to_the_version():
    view = image({0x400900: ptr(0x400a00), 0x400a00: b"21304\x00", 0x400b00: b"3.50.4\x00"})
    view.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, 0x400900, "xmlParserVersion"))
    view.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, 0x400b00, "sqlite3_version"))
    libs = found(scan_view(view, SIGNATURES, run_config()).report)
    assert libs["libxml2"].version == "2.13.4" and libs["SQLite"].version == "3.50.4"


def test_big_endian_32_bit_pointers():
    view = image({0x400900: ptr(0x400a00, 4, "big"), 0x400a00: b"6.3.0\x00"})
    view.address_size = 4
    view.endianness = bn.Endianness.BigEndian
    view.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, 0x400900, "__gmp_version"))
    assert found(scan_view(view, SIGNATURES, run_config()).report)["GMP"].version == "6.3.0"


def test_imported_version_functions_and_disabled_symbols_are_ignored():
    view = image({0x400800: b"1.5.7\x00"})
    view.define_user_symbol(bn.Symbol(bn.SymbolType.ImportedFunctionSymbol, 0x400500, "ZSTD_versionString"))
    view.refs_from = {0x400500: [0x400800]}
    assert "Zstandard" not in found(scan_view(view, SIGNATURES, run_config()).report)
    own = image({0x400800: b"1.5.7\x00"}, functions=[(0x400500, "ZSTD_versionString")])
    own.refs_from = {0x400500: [0x400800]}
    off = scan_view(own, SIGNATURES, run_config(**{config.KEY_USE_SYMBOLS: False})).report
    assert "Zstandard" not in found(off) and own.refs_from_calls == []


def test_version_texts_are_robust_against_host_failures():
    class Function:
        start = 0x10

        @property
        def total_bytes(self):
            raise RuntimeError("not analysed")

    class View:
        address_size = 8
        endianness = bn.Endianness.LittleEndian

        def __init__(self):
            self.lengths = []

        def get_function_at(self, address):
            return Function() if address == 0x10 else None

        def get_code_refs_from(self, address, func=None, arch=None, length=None):
            self.lengths.append(length)
            return [0x100, "junk", 0x100, 0x200, 0x300]

        def read(self, address, size):
            if address == 0x200:
                raise RuntimeError("unreadable")
            if address == 0x100:
                return b"2.1.12-stable\x00"
            if address == 0x300:
                return b"\xff\xfe not text"
            return b""

    view = View()
    texts = list(version_texts(view, [(0x10, "event_get_version", "FunctionSymbol"),
                                      (0x20, "event_get_version", "FunctionSymbol")]))
    assert texts == [(0x10, "event_get_version", "2.1.12-stable")]
    assert view.lengths == [256]  # unknown function size: a short window

    class Failing:
        def get_function_at(self, address):
            raise RuntimeError("closing")

        get_code_refs_from = None

    assert list(version_texts(Failing(), [(0x10, "ZSTD_versionString", "FunctionSymbol")])) == []
    assert bn_adapter._function_refs(object(), 0x10) == []


def test_string_and_pointer_readers():
    view = image({0x400100: b"x" * 200, 0x400300: b"ok\x00", 0x400400: b"\x00"})
    assert bn_adapter._c_string(view, 0x400100) is None  # longer than 128 characters
    assert bn_adapter._c_string(view, 0x400300) == "ok"
    assert bn_adapter._c_string(view, 0x400400) is None  # empty
    assert bn_adapter._c_string(view, 0) is None and bn_adapter._c_string(view, True) is None
    view.address_size = 3
    assert bn_adapter._pointer(view, 0x400300) is None and bn_adapter._texts_at(view, 0x400400) == []

    class Broken:
        address_size = 8

        def read(self, address, size):
            return "not bytes"

    assert bn_adapter._pointer(Broken(), 0) is None and bn_adapter._c_string(Broken(), 8) is None


def test_scan_reads_at_most_the_version_symbol_limit(monkeypatch):
    monkeypatch.setattr(bn_adapter, "MAX_VERSION_SYMBOLS", 1)
    view = image({0x400800: b"1.5.7\x00", 0x400810: b"1.9.4\x00"},
                 functions=[(0x400500, "ZSTD_versionString"), (0x400600, "LZ4_versionString")])
    view.refs_from = {0x400500: [0x400800], 0x400600: [0x400810]}
    libs = found(scan_view(view, SIGNATURES, run_config()).report)
    assert ("Zstandard" in libs) != ("LZ4" in libs)


# ------------------------------------------------------------------ stored-report checks


class CountingView(bn.FakeBinaryView):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.queries: list[str] = []

    def query_metadata(self, key):
        self.queries.append(key)
        return super().query_metadata(key)


def test_store_report_writes_a_small_info_entry():
    view = CountingView(b"", start=BASE)
    report = Report(source="x", created="2026-11-30T00:00:00Z", scope="selection 0x1-0x2")
    store_report(view, report, False, SELECTION_METADATA_KEY)
    assert view.metadata[SELECTION_METADATA_KEY + INFO_SUFFIX] == "2026-11-30T00:00:00Z\tselection 0x1-0x2"
    assert view.metadata_persistent[SELECTION_METADATA_KEY + INFO_SUFFIX] is False
    assert report_info(view, SELECTION_METADATA_KEY) == ("2026-11-30T00:00:00Z", "selection 0x1-0x2")
    for _ in range(5):
        assert has_report(view, SELECTION_METADATA_KEY)
    # Menu checks never copy the report itself.
    assert SELECTION_METADATA_KEY not in view.queries


def test_a_report_from_an_older_version_is_looked_up_once():
    view = CountingView(b"", start=BASE)
    view.metadata[METADATA_KEY] = to_json(Report(source="old"))  # no info entry
    for _ in range(4):
        assert has_report(view) and report_info(view) == ("", "")
    assert view.queries.count(METADATA_KEY) == 1


def test_missing_reports_are_not_remembered():
    view = CountingView(b"", start=BASE)
    assert not has_report(view)
    store_report(view, Report(source="new"))
    assert has_report(view)
    view.metadata[METADATA_KEY + INFO_SUFFIX] = b"2026-01-01T00:00:00Z\t"
    assert report_info(view) == ("2026-01-01T00:00:00Z", "")


def test_presence_cache_is_bounded(monkeypatch):
    monkeypatch.setattr(bn_adapter, "_MAX_PRESENT", 2)
    monkeypatch.setattr(bn_adapter, "_PRESENT", {})
    for _ in range(3):
        view = bn.FakeBinaryView(b"", start=BASE)
        view.metadata[METADATA_KEY] = "{}"
        assert has_report(view)
    assert len(bn_adapter._PRESENT) <= 2


def test_cache_key_without_file_metadata():
    class NoFile:
        pass

    class NoSession:
        class file:
            pass

    assert bn_adapter._cache_key(NoFile(), "k")[0][0] == "view"
    assert bn_adapter._cache_key(NoSession(), "k")[0][0] == "file"


def test_numeric_version_functions():
    view = image({}, functions=[(0x400500, "BrotliDecoderVersion"), (0x400600, "WebPGetDecoderVersion")])
    brotli, webp = view.functions
    brotli.constants = {0x400500: [(0x400900, True), (0x1001000, False)], 0x400505: [(0x1001000, False)]}
    webp.constants = {0x400600: [(0x010401, False)]}
    report = scan_view(view, SIGNATURES, run_config()).report
    libs = found(report)
    assert libs["Brotli"].version == "1.1.0" and libs["libwebp"].version == "1.4.1"
    assert libs["Brotli"].evidence[0] == (
        "version 1.1.0 from the version function BrotliDecoderVersion (returns 0x1001000) at 0x400500"
    )
    assert "2 version(s) were read from what version functions return." in report.notes


def test_version_numbers_are_robust():
    class Function:
        def __init__(self, fail):
            self.fail = fail

        @property
        def instructions(self):
            if self.fail:
                raise RuntimeError("no basic blocks")
            for address in range(100):
                yield [], address

        def get_constants_referenced_by(self, address):
            return [types.SimpleNamespace(value=address + 1, pointer=False), types.SimpleNamespace(value="x")]

    class View:
        def get_function_at(self, address):
            return None if address == 3 else Function(address == 2)

    records = [(1, "ZSTD_versionNumber", "FunctionSymbol"), (2, "ZSTD_versionNumber", "FunctionSymbol"),
               (3, "ZSTD_versionNumber", "FunctionSymbol"), (4, "ZSTD_versionNumber", "DataSymbol")]
    values = list(bn_adapter.version_numbers(View(), records))
    assert [value for _a, _s, value in values] == list(range(1, bn_adapter.MAX_VERSION_INSTRUCTIONS + 1))
    assert list(bn_adapter.version_numbers(object(), records)) == []
