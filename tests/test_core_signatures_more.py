"""Catalogue integrity of the new signature fields, selection by name/category, and end-to-end detections."""

from __future__ import annotations

import pytest

from lib_fingerprint.core.constants import AES_SBOX, CRC64_XZ_TABLE, pack_words
from lib_fingerprint.core.models import fill_template
from lib_fingerprint.core.scanner import ScanOptions, Scanner, scan
from lib_fingerprint.core.signatures import SIGNATURES, get_signature, select_signatures, signature_names


# ------------------------------------------------------------------ catalogue integrity


def test_catalogue_size_and_new_libraries():
    assert len(SIGNATURES) >= 120
    names = set(signature_names())
    for name in (
        "zlib-ng", "liblzma", "LZMA SDK", "libdeflate", "Snappy", "libsodium", "libuv", "libxslt", "Jansson",
        "cJSON", "LAME", "libogg", "libtheora", "x265", "Dear ImGui", "Microsoft Visual C++ runtime",
        "GNU libstdc++", "FreeRTOS", "Zephyr", "U-Boot", "ESP-IDF", "FatFs", "Linux kernel",
    ):
        assert name in names, name


def test_supersedes_name_existing_signatures():
    names = {sig.name for sig in SIGNATURES}
    pairs = {(sig.name, other) for sig in SIGNATURES for other in sig.supersedes}
    assert all(other in names for _name, other in pairs)
    assert {
        ("libjpeg-turbo", "libjpeg"), ("LuaJIT", "Lua"), ("LibreSSL", "OpenSSL"), ("BoringSSL", "OpenSSL"),
        ("AWS-LC", "OpenSSL"), ("AWS-LC", "BoringSSL"), ("zlib-ng", "zlib"),
    } <= pairs


def test_sbom_templates_produce_valid_identifiers():
    for sig in SIGNATURES:
        if sig.cpe:
            filled = fill_template(sig.cpe, "1.2.3")
            assert filled.count(":") == 12 and ":1.2.3:" in filled, sig.name
        if sig.purl:
            assert fill_template(sig.purl, "1.2.3").endswith("@1.2.3"), sig.name
    assert get_signature("OpenSSL").cpe.startswith("cpe:2.3:a:openssl:openssl:")
    assert get_signature("Linux kernel").cpe.startswith("cpe:2.3:o:linux:linux_kernel:")
    # Library versions that are not product versions get no CPE.
    for name in ("FFmpeg libavutil", "FFmpeg libavcodec", "ICU"):
        assert get_signature(name).cpe == ""


def test_symbol_lists_do_not_include_dynamic_import_noise():
    # Very short or generic prefixes would match unrelated code.
    for sig in SIGNATURES:
        for prefix in sig.symbol_prefixes:
            assert len(prefix) >= 3, (sig.name, prefix)
            assert prefix not in ("str", "mem", "get", "set", "is_", "g_", "f_"), (sig.name, prefix)


def test_short_generic_strings_are_terminated():
    expected = {
        "PCRE": "nothing to repeat",
        "Opus": "corrupted stream",
        "cairo": "no current point",
        "Ruby": "stack level too deep",
        "libssh": "Socket error: disconnected",
    }
    for name, text in expected.items():
        assert text in get_signature(name).terminated_strings


def test_wide_text_signatures():
    assert get_signature("Microsoft Visual C++ runtime").encodings == ("ascii", "utf16le")
    assert get_signature("SQLite").encodings == ("ascii", "utf16le")


# ------------------------------------------------------------------ select_signatures


def test_select_by_name_and_category():
    kept, unknown = select_signatures(SIGNATURES, ["openssl", "category:media", "  ", "nosuch", "category:nosuch"])
    names = {sig.name for sig in kept}
    assert "OpenSSL" not in names and "zlib" in names
    assert not any(sig.category == "media" for sig in kept)
    assert unknown == ("nosuch", "category:nosuch")
    assert select_signatures(SIGNATURES, []) == (SIGNATURES, ())


# ------------------------------------------------------------------ end-to-end detections with the built-ins


def test_zlib_ng_absorbs_zlib():
    data = (
        b"\x00 deflate 1.3.1.zlib-ng Copyright 1995-2024 Jean-loup Gailly and Mark Adler \x00"
        b"incorrect header check\x00invalid distance too far back\x00too many length or distance symbols\x00"
    )
    scanner = Scanner(SIGNATURES)
    scanner.feed(data)
    names = [m.lib for m in scanner.results()]
    assert "zlib-ng" in names and "zlib" not in names
    assert any(note.startswith("zlib was not reported") for note in scanner.stats.notes)


def test_luajit_absorbs_lua_and_turbo_absorbs_libjpeg():
    data = (
        b"LuaJIT 2.1.0-beta3\x00table index is nil\x00attempt to compare two %s values\x00"
        b"libjpeg-turbo version 3.0.2 (build 20240124)\x00Bogus marker length\x00"
        b"Invalid JPEG file structure: two SOI markers\x00"
    )
    names = {m.lib for m in scan(data, SIGNATURES)}
    assert {"LuaJIT", "libjpeg-turbo"} <= names and not {"Lua", "libjpeg"} & names


def test_sqlite_source_id_and_bare_version():
    data = (
        b"\x002023-05-16 12:36:15 831d0fb2836b71c9bc51067c49fee4b8f18047814f2ff22d817d25195cf350b0\x00"
        b"3.42.0\x00"
    )
    (match,) = scan(data, SIGNATURES)
    assert (match.lib, match.version) == ("SQLite", "3.42.0")
    assert match.detail("source id").startswith("2023-05-16 12:36:15 831d0fb2")
    # The release comes from the check-in the source id names; the bare string agrees with it.
    assert any("names the check-in of the SQLite 3.42.0 release" in line for line in match.evidence)
    assert match.cpe == "cpe:2.3:a:sqlite:sqlite:3.42.0:*:*:*:*:*:*:*"


def test_source_paths_name_built_in_libraries():
    data = b"/build/libpng-1.6.40/pngrutil.c\x00C:\\vcpkg\\buildtrees\\zstd\\src\\v1.5.5-a1b2c3d4e5.clean\\lib\\x.c\x00"
    found = {m.lib: m.version for m in scan(data, SIGNATURES)}
    assert found == {"libpng": "1.6.40", "Zstandard": "1.5.5"}


def test_rust_crate_paths_do_not_name_c_libraries():
    data = b"registry\\src\\index.crates.io-1949cf8c6b5b557f\\bzip2-0.6.1\\src\\lib.rs\x00"
    matches = scan(data, SIGNATURES)
    assert [(m.lib, m.category) for m in matches] == [("bzip2", "rust-crate")]


def test_symbols_detect_built_in_libraries():
    scanner = Scanner(SIGNATURES)
    scanner.add_symbols(
        [
            (0x1000, ("sqlite3_open",)),
            (0x1010, ("sqlite3_prepare_v2",)),
            (0x1020, ("sqlite3_step",)),
            (0x2000, ("_inflateInit2_",)),
            (0x2010, ("inflateEnd",)),
            (0x2020, ("zlibVersion",)),
            (0x3000, ("png_create_read_struct",)),
        ]
    )
    names = [m.lib for m in scanner.results()]
    assert sorted(names) == ["SQLite", "zlib"]  # one libpng symbol is not enough


def test_liblzma_crc64_table_is_a_constant():
    table = pack_words(CRC64_XZ_TABLE[:4], 8)
    assert table in get_signature("liblzma").constants
    found = scan(table, SIGNATURES, ScanOptions(constants_alone=True))
    assert [m.lib for m in found] == ["liblzma"]


def test_crypto_constants_alone_become_one_unattributed_entry():
    found = scan(bytes(AES_SBOX), SIGNATURES, ScanOptions(constants_alone=True))
    assert [m.lib for m in found] == ["Unattributed AES implementation"]


def test_msvc_runtime_message_in_utf16():
    data = b"\x00\x00" + "Microsoft Visual C++ Runtime Library".encode("utf-16-le") + b"\x00\x00"
    (match,) = scan(data, SIGNATURES)
    assert match.lib == "Microsoft Visual C++ runtime" and match.evidence[0].endswith("(UTF-16LE)")


@pytest.mark.parametrize(
    "text,name,version",
    [
        (b"Linux version 6.1.0-13-amd64 (debian-kernel@lists.debian.org) (gcc-12", "Linux kernel", "6.1.0"),
        (b"U-Boot 2023.01 (Jan 10 2023 - 12:00:00 +0000)", "U-Boot", "2023.01"),
        (b"*** Booting Zephyr OS build zephyr-v3.5.0 ***", "Zephyr", "3.5.0"),
        (b"LAME3.100", "LAME", "3.100"),
    ],
)
def test_embedded_banners(text, name, version):
    matches = {m.lib: m.version for m in scan(b"\x00" + text + b"\x00", SIGNATURES)}
    assert matches.get(name) == version
