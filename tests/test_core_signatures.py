from __future__ import annotations

import re

import pytest

from lib_fingerprint.core import signatures as signatures_module
from lib_fingerprint.core.constants import (
    AES_INV_SBOX,
    AES_SBOX,
    AES_TE0,
    CRC32_MSB_TABLE,
    CRC32_TABLE,
    CRC64_XZ_TABLE,
    DEFLATE_DIST_CODE,
    DEFLATE_LENGTH_CODE,
    SHA256_K,
    SHA512_K,
    pack_words,
)
from lib_fingerprint.core.errors import SignatureError
from lib_fingerprint.core.extractors import GO_BUILDINFO_MAGIC
from lib_fingerprint.core.models import CATEGORIES, EXTRACTORS, LibSignature, VersionPattern
from lib_fingerprint.core.scanner import ScanOptions, scan, score
from lib_fingerprint.core.signatures import SIGNATURES, get_signature, merge_signatures, signature_names


def make_sig(name, **changes):
    values = {"name": name, "error_strings": (f"{name}: first failure", f"{name}: second failure")}
    values.update(changes)
    return LibSignature(**values)


def find_version(sig_name, text):
    """Version reported by the first pattern of ``sig_name`` that matches ``text`` (scanner-style)."""
    sig = get_signature(sig_name)
    for pattern in sig.version_patterns:
        # The scanner only evaluates a regex near its anchor, so a usable banner must contain it.
        if pattern.effective_anchor.encode("ascii") not in text:
            continue
        match = pattern.compile().search(text)
        if match is not None:
            return pattern, pattern.version_from(match)
    return None, None


def by_label(sig):
    return dict(zip(sig.constant_labels, sig.constants))


# ------------------------------------------------------------------ the built-in table


def test_module_exports():
    assert signatures_module.__all__ == [
        "SIGNATURES", "get_signature", "merge_signatures", "select_signatures", "signature_names",
    ]


def test_built_in_signatures_are_well_formed():
    assert isinstance(SIGNATURES, tuple) and len(SIGNATURES) >= 90
    names = [sig.name.casefold() for sig in SIGNATURES]
    assert len(set(names)) == len(names), "names must be unique case-insensitively"
    for sig in SIGNATURES:
        assert isinstance(sig, LibSignature)
        assert sig.category in CATEGORIES and sig.category not in ("go-module", "rust-crate")
        assert sig.extractor in EXTRACTORS
        assert 0.0 < sig.confidence_weight <= 1.0
        # Every constant carries a label (the helper never builds unlabelled constants).
        assert len(sig.constant_labels) == len(sig.constants)
        assert all(label for label in sig.constant_labels)
        assert all(isinstance(pattern, VersionPattern) for pattern in sig.version_patterns)


def test_built_in_table_is_accepted_by_the_scanner():
    # Constructing a scanner validates types, duplicate names and the signature cap.
    assert scan(b"", SIGNATURES) == []


def test_well_known_entries_and_categories():
    expected = {
        "zlib": "compression",
        "OpenSSL": "crypto",
        "libcurl": "network",
        "Expat": "text",
        "SQLite": "database",
        "libpng": "image",
        "FFmpeg libavcodec": "media",
        "Qt": "ui",
        "glibc": "system",
        "Go runtime": "runtime",
        "GMP": "other",
        "NSPR": "system",
        "libidn2": "text",
        "Fontconfig": "ui",
    }
    for name, category in expected.items():
        assert get_signature(name).category == category


def test_weights_and_extractors():
    assert get_signature("BoringSSL").confidence_weight == pytest.approx(0.9)
    others = [sig for sig in SIGNATURES if sig.name != "BoringSSL"]
    assert all(sig.confidence_weight == 1.0 for sig in others)
    with_extractor = [sig.name for sig in SIGNATURES if sig.extractor]
    assert with_extractor == ["zlib-ng", "SQLite", "ESP-IDF", "Go runtime", "Rust standard library"]
    assert get_signature("zlib-ng").extractor == "zlib-ng-compat"
    assert get_signature("SQLite").extractor == "sqlite-source-id"
    assert get_signature("Go runtime").extractor == "go-buildinfo"
    assert get_signature("Rust standard library").extractor == "rust-toolchain"
    assert get_signature("ESP-IDF").extractor == "esp-app-desc"


def test_string_only_signatures_have_two_strings():
    for name in ("Zstandard", "LZ4", "Brotli", "libzip", "c-ares", "nghttp2", "libxml2", "musl"):
        sig = get_signature(name)
        assert sig.version_patterns == () and sig.constants == ()
        assert len(sig.error_strings) >= 2


def test_version_only_signatures():
    for name in ("Dropbear", "MiniUPnPc", "libpcap", "Npcap", "WinPcap", "libvorbis", "libvpx", "libaom"):
        sig = get_signature(name)
        assert sig.error_strings == () and sig.constants == ()
        assert any(not pattern.weak for pattern in sig.version_patterns)


def test_weak_patterns_are_paired_with_other_evidence():
    weak_libs = sorted(sig.name for sig in SIGNATURES if any(p.weak for p in sig.version_patterns))
    assert weak_libs == sorted(
        ["bzip2", "libevent", "PCRE2", "PCRE", "libjpeg", "CPython", "Go runtime", "SQLite", "jemalloc", "zlib-ng",
         "Tcl"]
    )
    for name in weak_libs:
        sig = get_signature(name)
        assert len(sig.error_strings) >= 2 or sig.extractor


def test_perl_template_pattern():
    (pattern,) = get_signature("Perl").version_patterns
    assert pattern.template == "{1}.{2}.{3}"


@pytest.mark.parametrize(
    "name,anchors",
    [
        ("Mbed TLS", ["bed TLS ", "PolarSSL "]),
        ("libssh", ["SSH-2.0-libssh", " (c) 2003-"]),
        ("bzip2", ["1.0."]),
        ("libevent", ["-stable"]),
        ("PCRE2", ["10."]),
        ("PCRE", ["8."]),
        ("libjpeg", ["-19", "-20"]),
        ("Go runtime", ["go1."]),
        ("CPython", ["tags/v"]),
        ("zlib", ["deflate ", "inflate "]),
    ],
)
def test_effective_anchors(name, anchors):
    assert [p.effective_anchor for p in get_signature(name).version_patterns] == anchors


# ------------------------------------------------------------------ constants


def test_crc32_constants():
    zlib = by_label(get_signature("zlib"))
    assert set(zlib) == {
        "CRC-32 table (little-endian)",
        "CRC-32 table (big-endian)",
        "DEFLATE distance code table",
        "DEFLATE length code table",
    }
    little = zlib["CRC-32 table (little-endian)"]
    big = zlib["CRC-32 table (big-endian)"]
    assert len(little) == len(big) == 32
    # CRC-32 (reflected 0xEDB88320) table: 0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA, ...
    assert little.startswith(bytes.fromhex("00000000" "96300777" "2c610eee" "ba510999"))
    assert big.startswith(bytes.fromhex("00000000" "77073096" "ee0e612c" "990951ba"))
    assert little == pack_words(CRC32_TABLE[:8], 4)


def test_deflate_code_tables():
    zlib = by_label(get_signature("zlib"))
    # zlib's _dist_code starts 0 1 2 3 4 4 5 5 6 6 6 6 7 7 7 7 8*8 9*8 ...
    assert zlib["DEFLATE distance code table"] == bytes([0, 1, 2, 3, 4, 4, 5, 5] + [6] * 4 + [7] * 4 + [8] * 8 + [9] * 8)
    # _length_code starts 0 1 2 3 4 5 6 7 8 8 9 9 10 10 11 11 12*4 13*4 14*4 15*4
    assert zlib["DEFLATE length code table"] == bytes(list(range(8)) + [8, 8, 9, 9, 10, 10, 11, 11] + sum(([c] * 4 for c in range(12, 16)), []))


def test_miniz_has_only_the_little_endian_crc_table():
    miniz = get_signature("miniz")
    assert miniz.constant_labels == ("CRC-32 table (little-endian)",)
    assert miniz.constants[0] == by_label(get_signature("zlib"))["CRC-32 table (little-endian)"]


def test_bzip2_constants():
    bz = by_label(get_signature("bzip2"))
    # Only the computed CRC table: bzip2's block randomisation table can only be copied from its
    # source code, so it is not used (see lib_fingerprint/core/PROVENANCE.md).
    assert list(bz) == [
        "bzip2 CRC-32 table (little-endian)",
        "bzip2 CRC-32 table (big-endian)",
    ]
    # MSB-first CRC-32 (polynomial 0x04C11DB7): 0x00000000, 0x04C11DB7, 0x09823B6E, ...
    assert bz["bzip2 CRC-32 table (big-endian)"].startswith(bytes.fromhex("00000000" "04c11db7" "09823b6e"))
    assert bz["bzip2 CRC-32 table (big-endian)"] == pack_words(CRC32_MSB_TABLE[:8], 4, big_endian=True)
    assert all(len(value) == 32 for value in bz.values())


def _computed_tables() -> dict[str, bytes]:
    """Every lookup table a built-in signature may use, built from the specifications in :mod:`.constants`."""
    tables: dict[str, bytes] = {}
    for label, words, width, count in (
        ("CRC-32 table", CRC32_TABLE, 4, 8),
        ("CRC-64/XZ table", CRC64_XZ_TABLE, 8, 4),
        ("bzip2 CRC-32 table", CRC32_MSB_TABLE, 4, 8),
        ("AES T-table Te0", AES_TE0, 4, 8),
        ("SHA-256 round constants", SHA256_K, 4, 8),
        ("SHA-512 round constants", SHA512_K, 8, 4),
    ):
        tables[f"{label} (little-endian)"] = pack_words(words[:count], width)
        tables[f"{label} (big-endian)"] = pack_words(words[:count], width, big_endian=True)
    tables["AES S-box"] = bytes(AES_SBOX[:32])
    tables["AES inverse S-box"] = bytes(AES_INV_SBOX[:32])
    tables["DEFLATE distance code table"] = DEFLATE_DIST_CODE[:32]
    tables["DEFLATE length code table"] = DEFLATE_LENGTH_CODE[:32]
    return tables


def test_every_built_in_table_is_computed_from_a_specification():
    # Licence hygiene: no built-in constant is a table copied from a library's source code.
    tables = _computed_tables()
    for sig in SIGNATURES:
        for label, value in zip(sig.constant_labels, sig.constants):
            assert tables.get(label) == value, (sig.name, label)


def test_no_built_in_text_is_copied_library_data():
    # Brotli's static dictionary is data that can only be copied; no excerpt of it is used.
    for sig in SIGNATURES:
        for text in sig.error_strings:
            assert "timedownlife" not in text, sig.name


def test_crypto_constants_shared_by_crypto_libraries():
    openssl = get_signature("OpenSSL")
    labels = openssl.constant_labels
    assert labels == (
        "AES S-box",
        "AES inverse S-box",
        "AES T-table Te0 (little-endian)",
        "AES T-table Te0 (big-endian)",
        "SHA-256 round constants (little-endian)",
        "SHA-256 round constants (big-endian)",
        "SHA-512 round constants (little-endian)",
        "SHA-512 round constants (big-endian)",
    )
    table = by_label(openssl)
    assert table["AES S-box"] == bytes(AES_SBOX[:32])
    assert table["AES S-box"][:8] == bytes.fromhex("637c777bf26b6fc5")
    assert table["AES inverse S-box"][:8] == bytes.fromhex("52096ad53036a538")
    assert table["AES T-table Te0 (big-endian)"][:4] == bytes.fromhex("c66363a5")
    assert table["AES T-table Te0 (little-endian)"][:4] == bytes.fromhex("a56363c6")
    assert table["SHA-256 round constants (big-endian)"][:8] == bytes.fromhex("428a2f9871374491")
    assert table["SHA-256 round constants (little-endian)"] == pack_words(SHA256_K[:8], 4)
    # Four 64-bit words, 0x428a2f98d728ae22 first.
    assert table["SHA-512 round constants (big-endian)"][:8] == bytes.fromhex("428a2f98d728ae22")
    assert table["SHA-512 round constants (little-endian)"][:8] == bytes.fromhex("22ae28d7982f8a42")
    assert all(len(value) == 32 for value in table.values())
    for name in ("LibreSSL", "BoringSSL", "AWS-LC", "Mbed TLS", "wolfSSL", "GnuTLS", "Libgcrypt", "Botan",
                 "Crypto++", "LibTomCrypt", "NSS"):
        assert get_signature(name).constants == openssl.constants, name


def test_go_runtime_has_no_magic_constant():
    # The bare magic also occurs as data in programs that read build information; only a
    # valid, aligned header (decoded by the extractor) is evidence.
    go = get_signature("Go runtime")
    assert go.constants == () and go.constant_labels == ()
    assert scan(b"\x00" * 16 + GO_BUILDINFO_MAGIC + b"\x00" * 64, SIGNATURES) == []


def test_non_crypto_libraries_have_no_crypto_constants():
    aes = bytes(AES_SBOX[:32])
    holders = {sig.name for sig in SIGNATURES if aes in sig.constants}
    assert all(get_signature(name).category == "crypto" for name in holders)
    assert "GMP" not in holders and "NSPR" not in holders


# ------------------------------------------------------------------ version patterns on real banners


SQLITE_SOURCE_ID = b"2023-05-16 12:36:15 831d0fb2836b71c9bc51067c49fee4b8f18047814f2ff22d817d25195cf350b0"

BANNERS = [
    ("zlib", b"\0deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler ", "1.3.1"),
    ("zlib", b" inflate 1.2.11 Copyright 1995-2017 Mark Adler ", "1.2.11"),
    ("zlib", b"deflate 1.2.13.1-motley Copyright 1995-2022 Jean-loup Gailly", "1.2.13.1-motley"),
    ("bzip2", b"1.0.8, 13-Jul-2019", "1.0.8"),
    ("bzip2", b"\x001.0.6b, 6-Sept-2010 1.0.6, 6-Sep-2010", "1.0.6"),
    ("libarchive", b"libarchive 3.7.2 zlib/1.2.13", "3.7.2"),
    ("OpenSSL", b"OpenSSL 3.0.13 30 Jan 2024", "3.0.13"),
    ("OpenSSL", b"OpenSSL 1.1.1w  11 Sep 2023", "1.1.1w"),
    ("OpenSSL", b"OpenSSL 1.0.2k-fips  26 Jan 2017", "1.0.2k-fips"),
    ("LibreSSL", b"LibreSSL 3.8.2", "3.8.2"),
    ("AWS-LC", b"AWS-LC 1.21.0", "1.21.0"),
    ("Mbed TLS", b"mbed TLS 2.28.8", "2.28.8"),
    ("Mbed TLS", b"Mbed TLS 3.6.0", "3.6.0"),
    ("Mbed TLS", b"PolarSSL 1.3.9", "1.3.9"),
    ("wolfSSL", b"wolfSSL 5.6.6", "5.6.6"),
    ("GnuTLS", b"GnuTLS 3.8.3", "3.8.3"),
    ("Libgcrypt", b"This is Libgcrypt 1.10.3 - The GNU Crypto Library", "1.10.3"),
    ("Botan", b"Botan 3.2.0 (release, dated 20231009)", "3.2.0"),
    ("LibTomCrypt", b"LibTomCrypt 1.18.2 (www.libtom.net)", "1.18.2"),
    ("LibTomCrypt", b"LibTomCrypt 1.17 ", "1.17"),
    ("NSS", b"Version: NSS 3.98 Basic ECC", "3.98"),
    ("libcurl", b"libcurl/8.5.0 OpenSSL/3.0.13", "8.5.0"),
    ("libcurl", b"libcurl/8.6.0-DEV", "8.6.0-DEV"),
    ("libssh2", b"SSH-2.0-libssh2_1.11.0\r\n", "1.11.0"),
    ("libssh", b"SSH-2.0-libssh_0.10.6", "0.10.6"),
    ("libssh", b"SSH-2.0-libssh-0.9.6", "0.9.6"),
    ("libssh", b"0.10.6 (c) 2003-2023 Aris Adamantiadis", "0.10.6"),
    ("OpenSSH", b"OpenSSH_9.6p1 Ubuntu-3ubuntu13", "9.6p1"),
    ("OpenSSH", b"OpenSSH_for_Windows_8.1p1, LibreSSL 3.0.2", "8.1p1"),
    ("OpenSSH", b"OpenSSH_7.4 ", "7.4"),
    ("Dropbear", b"SSH-2.0-dropbear_2022.83", "2022.83"),
    ("lwIP", b"lwIP/2.1.3", "2.1.3"),
    ("libevent", b"2.1.12-stable", "2.1.12"),
    ("MiniUPnPc", b"MiniUPnPc/2.2.5", "2.2.5"),
    ("libpcap", b"libpcap version 1.10.4 (with TPACKET_V3)", "1.10.4"),
    ("Npcap", b"Npcap version 1.79, based on libpcap version 1.10.4", "1.79"),
    ("WinPcap", b"WinPcap version 4.1.3 (packet.dll version 4.1.0.2980)", "4.1.3"),
    ("Expat", b"expat_2.6.0", "2.6.0"),
    ("PCRE2", b"10.42 2022-12-11", "10.42"),
    ("PCRE", b"8.45 2021-06-15", "8.45"),
    ("ICU", b"icudt74l", "74"),
    ("ICU", b"icudt58b", "58"),
    ("Berkeley DB", b"Berkeley DB 5.3.28: (September  9, 2013)", "5.3.28"),
    ("LMDB", b"LMDB 0.9.31: (July 10, 2023)", "0.9.31"),
    ("libpng", b"libpng version 1.6.43", "1.6.43"),
    ("libjpeg", b"9f  14-Jan-2024", "9f"),
    ("libjpeg", b"6b  27-Mar-1998", "6b"),
    ("libjpeg-turbo", b"libjpeg-turbo version 3.0.2 (build 20240124)", "3.0.2"),
    ("libtiff", b"LIBTIFF, Version 4.6.0\nCopyright (c) 1988-1996 Sam Leffler", "4.6.0"),
    ("pixman", b"/build/pixman-0.42.2/pixman/pixman.c", "0.42.2"),
    ("pixman", b"C:\\src\\pixman-0.40.0\\pixman\\pixman.c", "0.40.0"),
    ("Opus", b"libopus 1.4", "1.4"),
    ("FLAC", b"reference libFLAC 1.4.3 20230623", "1.4.3"),
    ("libvorbis", b"Xiph.Org libVorbis 1.3.7", "1.3.7"),
    ("libvpx", b"WebM Project VP9 Encoder v1.14.0", "1.14.0"),
    ("libvpx", b"WebM Project VP8 Decoder v1.13.1", "1.13.1"),
    ("libaom", b"AOMedia Project AV1 Decoder v3.8.1", "3.8.1"),
    ("libaom", b"AOMedia Project AV1 Encoder 3.7.0", "3.7.0"),
    ("FFmpeg libavutil", b"Lavu58.29.100", "58.29.100"),
    ("FFmpeg libavcodec", b"Lavc60.31.102", "60.31.102"),
    ("FFmpeg libavformat", b"Lavf60.16.100", "60.16.100"),
    ("Qt", b"Qt 6.6.1 (x86_64-little_endian-llp64 shared (dynamic) release build; by MSVC 2019)", "6.6.1"),
    ("libusb", b"../libusb-1.0.27/libusb/core.c", "1.0.27"),
    ("ncurses", b"ncurses 6.4.20230520", "6.4"),
    ("glibc", b"GNU C Library (Ubuntu GLIBC 2.39-0ubuntu8) stable release version 2.39.", "2.39"),
    ("BusyBox", b"BusyBox v1.36.1 (2023-11-07 18:53:09 UTC)", "1.36.1"),
    ("OpenCV", b"General configuration for OpenCV 4.9.0 =====", "4.9.0"),
    ("Lua", b"$LuaVersion: Lua 5.4.6  Copyright (C) 1994-2023 Lua.org, PUC-Rio $", "5.4.6"),
    ("Lua", b"Lua 5.3  Copyright (C) 1994-2018 Lua.org, PUC-Rio", "5.3"),
    ("LuaJIT", b"LuaJIT 2.1.0-beta3", "2.1.0-beta3"),
    ("CPython", b"tags/v3.12.1:2305ca5", "3.12.1"),
    ("Perl", b"This is perl 5, version 38, subversion 2 (v5.38.2)", "5.38.2"),
    ("Ruby", b"ruby 3.3.0p0 (2023-12-25 revision 5124f9ac75)", "3.3.0"),
    ("Ruby", b"ruby 2.7.8 (2023-03-30", "2.7.8"),
    ("mruby", b"mruby 3.2.0 (2023-02-24)", "3.2.0"),
    ("Go runtime", b"\x00go1.22.1\x00", "1.22.1"),
    ("Go runtime", b" go1.9 ", "1.9"),
    ("Rust standard library", b"rustc version 1.75.0 (82e1608df 2023-12-21)", "1.75.0"),
    ("zlib-ng", b" deflate 2.1.6 Copyright 1995-2024 Jean-loup Gailly and Mark Adler ", "2.1.6"),
    ("zlib-ng", b" inflate 2.2.2 Copyright 1995-2024 Mark Adler ", "2.2.2"),
    ("zlib-ng", b"\x001.3.1.zlib-ng\x00", "1.3.1.zlib-ng"),
    ("jemalloc", b"\x005.3.0-0-g54eaed1d8b56b1aa528be3bdd1877e59c56fa90c\x00", "5.3.0"),
    ("SQLite", SQLITE_SOURCE_ID + b"\x00", SQLITE_SOURCE_ID.decode()),
    ("SQLite", b"\x003.42.0\x00", "3.42.0"),
    # tcl86t.dll of CPython 3.14: TCL_PATCH_LEVEL 20 bytes before "tcl_patchLevel", TCL_VERSION after it.
    ("Tcl", b"pointerSize\x008.6.15\x00\x00\x00\x00\x00\x00tcl_patchLevel\x00\x008.6\x00\x00\x00", "8.6.15"),
    ("Tcl", b"tcl_patchLevel\x00\x009.0.1\x00tcl_version\x00", "9.0.1"),
    ("SDL", b"SDL-release-2.28.5-0-g15ead9a40", "2.28.5"),
    ("libtheora", b"Xiph.Org libtheora 1.1 20090822 (Thusnelda)", "1.1"),
    ("libtheora", b"Xiph.Org libtheora 1.2.0alpha 20100924 (Ptalarbvorm)", "1.2.0alpha"),
    ("LAME", b"LAME3.100", "3.100"),
    ("LAME", b"LAME3.99r", "3.99"),
    ("FreeRTOS", b"FreeRTOS Kernel V10.4.3", "10.4.3"),
    ("Zephyr", b"*** Booting Zephyr OS build zephyr-v3.5.0 ***", "3.5.0"),
    ("Zephyr", b"*** Booting Zephyr OS build v3.6.0-1234-gabcdef ***", "3.6.0"),
    ("U-Boot", b"U-Boot 2023.01 (Jan 10 2023 - 12:00:00 +0000)", "2023.01"),
    ("U-Boot", b"U-Boot SPL 2022.04-rc3-dirty (Apr", "2022.04-rc3"),
    ("Linux kernel", b"Linux version 6.1.0-13-amd64 (debian-kernel@lists.debian.org) (gcc-12", "6.1.0"),
]


@pytest.mark.parametrize("name,text,expected", BANNERS, ids=[f"{n}-{e}" for n, _t, e in BANNERS])
def test_version_patterns_on_real_banners(name, text, expected):
    pattern, version = find_version(name, text)
    assert pattern is not None, f"no {name} pattern matched {text!r}"
    assert version == expected


def test_every_signature_with_patterns_has_a_banner_test():
    covered = {name for name, _text, _version in BANNERS}
    with_patterns = {sig.name for sig in SIGNATURES if sig.version_patterns}
    assert with_patterns == covered


@pytest.mark.parametrize(
    "name,text",
    [
        ("zlib", b"deflate 2.0.0 Copyright 1995-2024"),  # zlib versions start with 1.
        ("zlib", b"deflate 1.3.1 Copyright 2024"),  # needs a year range
        ("bzip2", b"11.0.8, 13-Jul-2019"),  # preceded by a digit
        ("bzip2", b"v.1.0.8, 13-Jul-2019"),  # preceded by a dot
        ("OpenSSL", b"OpenSSL 3.0.13"),  # build date missing
        ("OpenSSL", b"OpenSSL 3.0.13 30 jan 2024"),  # month must be capitalised
        ("OpenSSH", b"OpenSSH_2.5*"),  # wildcard in compat tables, not a version
        ("OpenSSH", b"OpenSSH_6.6.1"),  # followed by a further component
        ("Dropbear", b"SSH-2.0-dropbear_0.52"),  # dropbear uses YYYY.NN
        ("libevent", b"3.0.1-stable"),
        ("PCRE2", b"110.42 2022-12-11"),
        ("PCRE", b"8.45 1999-06-15"),
        ("libjpeg", b"9f 14-Jan-2024"),  # exactly two spaces
        ("libjpeg", b"x9f  14-Jan-2024"),
        ("Go runtime", b"cargo1.22"),  # preceded by a word character
        ("Go runtime", b"go1.22.1.4"),  # followed by more dotted text
        ("Go runtime", b"go1.22x"),
        ("CPython", b"tags/v2.7.18"),
        ("ncurses", b"ncurses 6.4"),  # patch date missing
        ("Lua", b"Lua 5.4.6 Copyright (C) 1994-2023 Lua.org"),  # one space only
        ("Botan", b"Botan 3.2.0"),
        ("Qt", b"Qt 6.6.1"),
        ("mruby", b"mruby 3.2.0"),
        ("Berkeley DB", b"Berkeley DB 5.3.28"),
        ("ICU", b"icudt74x"),
        ("SQLite", b"\x00x3.42.0\x00"),  # the bare version must be a whole string
        ("SQLite", b"\x003.42.0 \x00"),
        ("SQLite", b"2023-05-16 12:36:15 831d0fb2"),  # hash too short
        ("LAME", b"LAME3.x"),
        ("U-Boot", b"U-Boot 2023.01.5.4"),
        ("Linux kernel", b"Linux version 6.1"),
        ("zlib-ng", b"deflate 1.3.1 Copyright 1995-2024"),  # plain zlib
        ("SDL", b"SDL-2.28.5"),
        ("Tcl", b"tcl_patchLevel\x00\x008.6\x00"),  # TCL_VERSION alone is not a patch level
        ("Tcl", b"tcl_patchLevel\x00\x0018.6.15\x00"),  # preceded by a digit
        ("Tcl", b"tcl_patchLevel\x00\x008.6.15b\x00"),  # not a whole string
        ("Tcl", b"tcl_patchLevel\x00\x007.6.1\x00"),  # not a Tcl 8.4+ or 9 patch level
    ],
)
def test_version_patterns_reject_lookalikes(name, text):
    assert find_version(name, text) == (None, None)


def test_perl_template_joins_three_groups():
    pattern, version = find_version("Perl", b"This is perl 5, version 8, subversion 9 built for")
    assert pattern.template and version == "5.8.9"


# ------------------------------------------------------------------ end-to-end with the scanner


def test_scan_finds_zlib_version_and_strings():
    data = (
        b"\x00" * 16
        + b"deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler\x00"
        + b"incorrect header check\x00invalid distance too far back\x00"
    )
    matches = {m.lib: m for m in scan(data, SIGNATURES)}
    assert set(matches) == {"zlib"}
    zlib = matches["zlib"]
    assert zlib.version == "1.3.1" and zlib.category == "compression"
    assert zlib.first_offset == 16
    # A strong version plus two distinct error strings, at full weight.
    assert zlib.confidence == score(strong=True, weak=False, strings=2, constants=0) == 0.744
    assert len(zlib.hits) == 3


def test_scan_string_only_library():
    data = b"ERROR_blockMode_invalid\x00ERROR_frameType_unknown\x00"
    matches = scan(data, SIGNATURES)
    assert [m.lib for m in matches] == ["LZ4"]
    assert matches[0].version is None


def test_scan_weak_version_alone_is_not_reported():
    assert scan(b"\x001.0.8, 13-Jul-2019\x00", SIGNATURES) == []
    data = b"1.0.8, 13-Jul-2019\x00bzip2/libbzip2: internal error number\x00This is a bug in bzip2/libbzip2\x00"
    (match,) = scan(data, SIGNATURES)
    assert (match.lib, match.version) == ("bzip2", "1.0.8")


def test_scan_constants_alone_only_when_enabled():
    data = b"\x11" * 8 + by_label(get_signature("zlib"))["DEFLATE distance code table"] + b"\x22" * 8
    assert scan(data, SIGNATURES) == []
    matches = scan(data, SIGNATURES, ScanOptions(constants_alone=True))
    assert [m.lib for m in matches] == ["zlib"]


def test_scan_boringssl_weight_caps_confidence():
    data = b"error:%08x:%s:OPENSSL_internal:%s\x00fipsmodule\x00"
    (match,) = scan(data, SIGNATURES)
    assert match.lib == "BoringSSL"
    assert match.confidence == score(strong=False, weak=False, strings=2, constants=0, weight=0.9)
    assert match.confidence < score(strong=False, weak=False, strings=2, constants=0)


# ------------------------------------------------------------------ signature_names


def test_signature_names_default_order():
    names = signature_names()
    assert names == tuple(sig.name for sig in SIGNATURES)
    assert names[0] == "zlib" and names[-1] == "Rust standard library"
    assert isinstance(names, tuple)


def test_signature_names_custom_iterable():
    sigs = [make_sig("alpha"), make_sig("beta")]
    assert signature_names(sigs) == ("alpha", "beta")
    assert signature_names(iter(sigs)) == ("alpha", "beta")
    assert signature_names([]) == ()


# ------------------------------------------------------------------ get_signature


@pytest.mark.parametrize("query", ["zlib", "ZLIB", "Zlib", "zLiB"])
def test_get_signature_is_case_insensitive(query):
    assert get_signature(query) is SIGNATURES[0]


def test_get_signature_names_with_punctuation():
    assert get_signature("{FMT}").name == "{fmt}"
    assert get_signature("crypto++").name == "Crypto++"
    assert get_signature("nlohmann/JSON").name == "nlohmann/json"
    assert get_signature("mysql client library").name == "MySQL client library"


def test_get_signature_unknown_raises_key_error():
    with pytest.raises(KeyError) as info:
        get_signature("not-a-library")
    assert info.value.args == ("not-a-library",)
    with pytest.raises(KeyError):
        get_signature("")
    with pytest.raises(KeyError):
        get_signature(" zlib")  # no stripping
    with pytest.raises(KeyError):
        get_signature("zlib", [])


def test_get_signature_non_string_name():
    # The name is converted with str(); the KeyError carries the original object.
    with pytest.raises(KeyError) as info:
        get_signature(42)  # type: ignore[arg-type]
    assert info.value.args == (42,)
    assert get_signature(1234, [make_sig("1234")]).name == "1234"  # type: ignore[arg-type]


def test_get_signature_custom_list_returns_first_match():
    first = make_sig("Dup")
    second = make_sig("dup", error_strings=("dup: other failure", "dup: second problem"))
    assert get_signature("DUP", [first, second]) is first
    assert get_signature("dup", iter([second])) is second


def test_get_signature_casefold_not_lower():
    # casefold maps the German sharp s to "ss"; names are ASCII, so a query using it still finds them.
    sig = make_sig("strasse")
    assert get_signature("STRA\u00dfE", [sig]) is sig


# ------------------------------------------------------------------ merge_signatures


def test_merge_appends_new_signatures():
    extra = make_sig("customlib")
    merged = merge_signatures(SIGNATURES, [extra])
    assert isinstance(merged, tuple)
    assert merged[:-1] == SIGNATURES and merged[-1] is extra


def test_merge_replaces_same_name_case_insensitively():
    replacement = make_sig("OPENSSL", category="crypto")
    merged = merge_signatures(SIGNATURES, [replacement])
    assert len(merged) == len(SIGNATURES)
    assert get_signature("openssl", merged) is replacement
    assert merged[-1] is replacement
    original = get_signature("OpenSSL")
    assert original not in merged
    # The other built-ins keep their order.
    assert [s.name for s in merged[:-1]] == [s.name for s in SIGNATURES if s.name != "OpenSSL"]


def test_merge_with_no_extras_returns_base():
    assert merge_signatures(SIGNATURES, []) == SIGNATURES
    assert merge_signatures([], []) == ()


def test_merge_accepts_generators():
    base = (make_sig("a1"), make_sig("b2"), make_sig("c3"))
    extra = (make_sig("B2", error_strings=("b2: replaced one", "b2: replaced two")), make_sig("d4"))
    merged = merge_signatures(iter(base), (sig for sig in extra))
    assert signature_names(merged) == ("a1", "c3", "B2", "d4")
    assert merged[2] is extra[0]


def test_merge_preserves_extra_order():
    extra = [make_sig("zeta"), make_sig("alpha"), make_sig("mid")]
    assert signature_names(merge_signatures([], extra)) == ("zeta", "alpha", "mid")


def test_merge_does_not_deduplicate_the_base():
    # Only ``extra`` is validated; duplicates already in ``base`` are left for the scanner to reject.
    base = [make_sig("dup"), make_sig("DUP")]
    assert signature_names(merge_signatures(base, [make_sig("new")])) == ("dup", "DUP", "new")
    assert signature_names(merge_signatures(base, [make_sig("Dup")])) == ("Dup",)


@pytest.mark.parametrize("bad", ["zlib", b"bytes", None, 5, {"name": "x"}, VersionPattern(r"lib (\d)")])
def test_merge_rejects_non_signatures(bad):
    with pytest.raises(SignatureError, match="must be LibSignature objects"):
        merge_signatures(SIGNATURES, [make_sig("ok"), bad])


def test_merge_rejects_non_signature_before_touching_base():
    def exploding_base():
        raise AssertionError("base must not be consumed")
        yield  # pragma: no cover

    with pytest.raises(SignatureError):
        merge_signatures(exploding_base(), ["not a signature"])


@pytest.mark.parametrize("second", ["customlib", "CustomLib", "CUSTOMLIB"])
def test_merge_rejects_duplicate_extra_names(second):
    extra = [make_sig("customlib"), make_sig(second)]
    with pytest.raises(SignatureError, match=re.escape(f"duplicate signature name {second!r}")):
        merge_signatures(SIGNATURES, extra)


def test_merged_table_scans():
    custom = make_sig(
        "examplelib",
        version_patterns=(VersionPattern(r"examplelib v(\d+\.\d+)"),),
        category="other",
    )
    merged = merge_signatures(SIGNATURES, [custom])
    (match,) = scan(b"\x00examplelib v4.2\x00", merged)
    assert (match.lib, match.version) == ("examplelib", "4.2")
