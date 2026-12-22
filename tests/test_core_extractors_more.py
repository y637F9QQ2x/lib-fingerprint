"""Go pointer format and sentinels, Rust git/vendor/toolchain paths, source paths and ESP-IDF descriptors."""

from __future__ import annotations

import os
import struct
import time

import pytest

from lib_fingerprint.core import extractors
from lib_fingerprint.core.byteio import encode_uvarint
from lib_fingerprint.core.errors import ParseError
from lib_fingerprint.core.extractors import (
    ESP_APP_DESC_MAGIC,
    GO_BUILDINFO_MAGIC,
    GO_HEADER_SIZE,
    MAX_GO_STRING,
    MAX_GO_VERSION,
    GoHeader,
    GoModule,
    build_go_buildinfo,
    build_go_pointer_header,
    find_esp_app_descs,
    find_go_modinfo_sentinels,
    find_rust_crates,
    find_rustc_commits,
    find_source_paths,
    format_modinfo,
    parse_go_header,
    resolve_pointer_buildinfo,
    scan_go,
    sqlite_tarball_version,
)

MODINFO = format_modinfo("example.com/old", "v0.9.0", [("github.com/pkg/errors", "v0.9.1")], [("GOOS", "linux")])


def wrapped(text: str) -> bytes:
    return extractors._MODINFO_START + text.encode() + extractors._MODINFO_END


class Memory:
    """A sparse virtual address space for ``resolve_pointer_buildinfo``."""

    def __init__(self, blocks: dict[int, bytes]) -> None:
        self.blocks = blocks
        self.calls: list[tuple[int, int]] = []

    def read(self, address: int, size: int) -> bytes:
        self.calls.append((address, size))
        for start, data in self.blocks.items():
            if start <= address and address + size <= start + len(data):
                return data[address - start : address - start + size]
        return b""


def go_string_header(pointer: int, length: int, size: int = 8, big: bool = False) -> bytes:
    order = "big" if big else "little"
    return pointer.to_bytes(size, order) + length.to_bytes(size, order)


def pointer_memory(version: bytes = b"go1.16.5", modinfo: bytes | None = None, size: int = 8, big: bool = False):
    modinfo = wrapped(MODINFO) if modinfo is None else modinfo
    memory = Memory(
        {
            0x5000: go_string_header(0x6000, len(version), size, big),
            0x5100: go_string_header(0x7000, len(modinfo), size, big),
            0x6000: version,
            0x7000: modinfo,
        }
    )
    header = build_go_pointer_header(0x5000, 0x5100, pointer_size=size, big_endian=big)
    return memory, header


# ------------------------------------------------------------------ headers


@pytest.mark.parametrize("size", [4, 8])
@pytest.mark.parametrize("big", [False, True])
def test_pointer_header_round_trip(size, big):
    raw = build_go_pointer_header(0x1234, 0x5678, pointer_size=size, big_endian=big)
    assert len(raw) == GO_HEADER_SIZE and raw.startswith(GO_BUILDINFO_MAGIC)
    assert parse_go_header(raw) == GoHeader(size, big, False, 0x1234, 0x5678)


def test_inline_header_has_no_pointers():
    assert parse_go_header(build_go_buildinfo("go1.21.0", "")) == GoHeader(8, False, True)


@pytest.mark.parametrize("flags", [0x04, 0x80, 0xFF])
def test_header_rejects_unknown_flags(flags):
    raw = GO_BUILDINFO_MAGIC + bytes([8, flags]) + bytes(16)
    with pytest.raises(ParseError, match="unknown flags"):
        parse_go_header(raw)


def test_header_errors():
    with pytest.raises(ParseError, match="magic"):
        parse_go_header(b"\x00" * 32)
    with pytest.raises(ParseError, match="pointer size 3"):
        parse_go_header(GO_BUILDINFO_MAGIC + b"\x03\x00" + bytes(16))
    with pytest.raises(ParseError):  # pointer format, but the pointers are cut off
        parse_go_header(GO_BUILDINFO_MAGIC + b"\x08\x00" + bytes(4))


@pytest.mark.parametrize("pointers", [(-1, 0), (0, 1 << 32), (1.5, 0)])
def test_pointer_header_builder_rejects_bad_pointers(pointers):
    with pytest.raises(ParseError):
        build_go_pointer_header(*pointers, pointer_size=4)


def test_pointer_header_builder_rejects_pointer_size():
    with pytest.raises(ParseError, match="pointer size"):
        build_go_pointer_header(0, 0, pointer_size=2)


# ------------------------------------------------------------------ scan_go


def test_scan_go_sorts_headers_by_kind_and_requires_alignment():
    inline = build_go_buildinfo("go1.22.1", format_modinfo("a.io/b", "v1.0.0"))
    pointer = build_go_pointer_header(0x1000, 0x2000)
    broken = GO_BUILDINFO_MAGIC + b"\x08\x02" + bytes(16) + b"\xff" * 16  # inline flag, varint overflow
    data = bytearray(0x200)
    data[0x10 : 0x10 + len(inline)] = inline
    data[0x100 : 0x100 + len(pointer)] = pointer
    data[0x180 : 0x180 + len(broken)] = broken
    data[0x1C3 : 0x1C3 + 16] = GO_BUILDINFO_MAGIC + b"\x08\x02"  # misaligned: ignored entirely
    result = scan_go(bytes(data), base=0x400000)
    assert [info.offset for info in result.infos] == [0x400010]
    assert result.infos[0].go_version == "1.22.1"
    assert result.infos[0].modinfo_offset == 0x400010 + GO_HEADER_SIZE + 1 + 8 + 1
    assert result.pointer_headers == [(0x400100, GoHeader(8, False, False, 0x1000, 0x2000))]
    assert result.rejected == [0x400180]


def test_scan_go_alignment_uses_the_absolute_offset():
    blob = build_go_buildinfo("go1.21.0", "")
    # The blob sits at buffer offset 8: aligned only when the buffer starts 8 bytes after a boundary.
    data = bytes(8) + blob
    assert scan_go(data, base=0x1000).infos == []
    assert [info.offset for info in scan_go(data, base=0x1008).infos] == [0x1010]
    assert [info.offset for info in scan_go(data, base=0x1FF8).infos] == [0x2000]


def test_scan_go_ignores_bare_magic_and_respects_the_limit():
    # A program that embeds debug/buildinfo contains the magic as data (no valid header behind it).
    assert scan_go(GO_BUILDINFO_MAGIC + b"\x00\x00" + bytes(32)).infos == []
    assert scan_go(GO_BUILDINFO_MAGIC + b"\x00\x00").rejected == []
    blob = build_go_buildinfo("go1.21.0", "")
    blob += bytes(-len(blob) % 16)
    result = scan_go(blob * 5, limit=3)
    assert len(result.infos) == 3


# ------------------------------------------------------------------ resolve_pointer_buildinfo


@pytest.mark.parametrize("size", [4, 8])
@pytest.mark.parametrize("big", [False, True])
def test_resolve_pointer_buildinfo(size, big):
    memory, raw = pointer_memory(size=size, big=big)
    info = resolve_pointer_buildinfo(0x9000, parse_go_header(raw), memory.read)
    assert info.source == "pointer" and info.offset == 0x9000 and info.length == GO_HEADER_SIZE
    assert info.go_version == "1.16.5" and info.raw_go_version == "go1.16.5"
    assert info.main == GoModule("example.com/old", "v0.9.0", "v0.9.0", "main")
    assert info.deps == (GoModule("github.com/pkg/errors", "v0.9.1", "v0.9.1", "dep", "", "h1:"),)
    assert info.settings == (("GOOS", "linux"),)
    assert info.modinfo_offset == 0x7000
    assert memory.calls[0] == (0x5000, 2 * size)


def test_resolve_pointer_buildinfo_without_modules():
    memory, raw = pointer_memory(modinfo=b"")
    info = resolve_pointer_buildinfo(0, parse_go_header(raw), memory.read)
    assert info.main is None and info.deps == () and info.modinfo_offset is None
    assert info.go_version == "1.16.5"


def test_resolve_pointer_buildinfo_errors():
    memory, raw = pointer_memory()
    header = parse_go_header(raw)
    with pytest.raises(ParseError, match="inline format"):
        resolve_pointer_buildinfo(0, GoHeader(8, False, True), memory.read)
    with pytest.raises(ParseError, match="Go version string header at 0x5000 is not readable"):
        resolve_pointer_buildinfo(0, header, Memory({}).read)

    def broken(address, size):
        raise RuntimeError("unmapped")

    with pytest.raises(ParseError, match=r"could not be read \(RuntimeError\)"):
        resolve_pointer_buildinfo(0, header, broken)
    with pytest.raises(ParseError, match="not readable"):
        resolve_pointer_buildinfo(0, header, lambda address, size: "not bytes")
    huge = Memory({0x5000: go_string_header(0x6000, MAX_GO_STRING + 1)})
    with pytest.raises(ParseError, match="exceeds"):
        resolve_pointer_buildinfo(0, header, huge.read)
    bad_text = Memory({0x5000: go_string_header(0x6000, 2), 0x6000: b"\xff\xfe"})
    with pytest.raises(ParseError, match="UTF-8"):
        resolve_pointer_buildinfo(0, header, bad_text.read)


@pytest.mark.parametrize("length", [MAX_GO_VERSION + 1, MAX_GO_STRING, 2**32 - 1, 2**64 - 1])
def test_an_oversized_pointer_version_is_rejected_before_it_is_read(length):
    # runtime.buildVersion is short: a crafted length must not make the host read (and keep) up to 1 MiB.
    memory, raw = pointer_memory()
    memory.blocks[0x5000] = go_string_header(0x6000, length)
    memory.blocks[0x6000] = b"g" * (MAX_GO_VERSION + 1)
    with pytest.raises(ParseError, match=f"Go version length {length} exceeds {MAX_GO_VERSION}"):
        resolve_pointer_buildinfo(0, parse_go_header(raw), memory.read)
    assert memory.calls == [(0x5000, 16)]  # only the string header was read


def test_a_pointer_version_of_the_maximum_length_decodes():
    version = b"go1.16.5" + b" " * (MAX_GO_VERSION - len(b"go1.16.5"))
    # The module text keeps the larger limit: it may be much longer than a version.
    deps = [(f"github.com/example/dependency-{number:02d}", f"v1.2.{number}") for number in range(40)]
    modinfo = wrapped(format_modinfo("example.com/old", "v0.9.0", deps))
    assert len(modinfo) > MAX_GO_VERSION
    memory, raw = pointer_memory(version=version, modinfo=modinfo)
    info = resolve_pointer_buildinfo(0, parse_go_header(raw), memory.read)
    assert info.go_version == "1.16.5" and len(info.raw_go_version) == MAX_GO_VERSION
    assert info.main == GoModule("example.com/old", "v0.9.0", "v0.9.0", "main")
    assert [dep.path for dep in info.deps] == [path for path, _version in deps]
    assert (0x6000, MAX_GO_VERSION) in memory.calls and (0x7000, len(modinfo)) in memory.calls


def test_an_oversized_inline_version_is_rejected():
    inline_header = GO_BUILDINFO_MAGIC + bytes([8, extractors.GO_FLAG_INLINE]) + bytes(16)
    assert len(inline_header) == GO_HEADER_SIZE
    too_long = inline_header + encode_uvarint(MAX_GO_VERSION + 1) + b"g" * (MAX_GO_VERSION + 1) + encode_uvarint(0)
    with pytest.raises(ParseError, match=f"Go version length {MAX_GO_VERSION + 1} exceeds {MAX_GO_VERSION}"):
        extractors.parse_go_buildinfo(too_long)
    longest = "go1.21.5" + " " * (MAX_GO_VERSION - len("go1.21.5"))
    info = extractors.parse_go_buildinfo(build_go_buildinfo(longest, format_modinfo("a.io/b", "v1.0.0")))
    assert info.go_version == "1.21.5" and info.raw_go_version == longest
    assert info.main == GoModule("a.io/b", "v1.0.0", "v1.0.0", "main")
    # scan_go lists the oversized blob as an undecodable header instead of decoding it.
    data = too_long + bytes(-len(too_long) % 16)
    result = scan_go(data)
    assert result.infos == [] and result.rejected == [0]


# ------------------------------------------------------------------ module information sentinels


def test_find_go_modinfo_sentinels():
    data = b"\x00" * 20 + wrapped(MODINFO) + b"\x00" * 7 + wrapped("path\tcmd/x\n")
    found = find_go_modinfo_sentinels(data, base=0x100)
    assert [info.offset for info in found] == [0x114, 0x114 + len(wrapped(MODINFO)) + 7]
    first = found[0]
    assert first.source == "modinfo" and first.go_version is None and first.raw_go_version == ""
    assert first.modinfo_offset == first.offset and first.length == len(wrapped(MODINFO))
    assert first.main.path == "example.com/old" and first.deps[0].path == "github.com/pkg/errors"
    assert found[1].main == GoModule("cmd/x", None, "", "main")


def test_find_go_modinfo_sentinels_skips_unusable_text():
    start, end = extractors._MODINFO_START, extractors._MODINFO_END
    assert find_go_modinfo_sentinels(start + b"no end marker") == []
    assert find_go_modinfo_sentinels(start + b"\xff\xfe\n" + end) == []  # not UTF-8
    assert find_go_modinfo_sentinels(start + b"build\tGOOS=linux\n" + end) == []  # no module
    assert len(find_go_modinfo_sentinels(wrapped(MODINFO) * 5, limit=2)) == 2


# ------------------------------------------------------------------ Rust paths


def test_crate_versions_with_build_metadata():
    data = (
        b"/opt/rs/.cargo/registry/src/index.crates.io-6f17d22bba15001f/wasi-0.11.0+wasi-snapshot-preview1/src/lib.rs\x00"
        b"C:\\cargo\\registry\\src\\index.crates.io-1949cf8c6b5b557f\\wasi-0.13.3+wasi-0.2.2\\src\\lib.rs\x00"
    )
    crates, truncated = find_rust_crates(data)
    assert not truncated
    assert [(c.name, c.version, c.source) for c in crates] == [
        ("wasi", "0.11.0+wasi-snapshot-preview1", "registry"),
        ("wasi", "0.13.3+wasi-0.2.2", "registry"),
    ]


def test_git_and_vendored_crates():
    data = (
        b"/work/.cargo/git/checkouts/tokio-a1b2c3d4e5f60718/7d4a9f2/tokio/src/lib.rs\x00"
        b"/build/vendor/serde_json/src/de.rs\x00"
        b"/build/vendor/libc-0.2.150/src/unix/mod.rs\x00"
        b"/build/vendor/libc-0.2.150/src/lib.rs\x00"
        b"/go/src/app/vendor/github.com/x/y.go\x00"  # a Go vendor directory: no .rs file
    )
    crates, _ = find_rust_crates(data, base=0x1000)
    found = {(c.name, c.version, c.source, c.revision, c.count) for c in crates}
    assert found == {
        ("tokio", "7d4a9f2", "git", "7d4a9f2", 1),
        ("serde_json", None, "vendored", "", 1),
        ("libc", "0.2.150", "vendored", "", 2),
    }
    libc = next(c for c in crates if c.name == "libc")
    assert libc.offsets == (0x1000 + data.index(b"vendor/libc"), 0x1000 + data.rindex(b"vendor/libc"))


def test_git_revision_is_the_version_even_without_digits():
    # A git checkout is identified by its revision (crate@rev), whatever hex digits it has.
    crates, _ = find_rust_crates(b"git/checkouts/foo-0123456789abcdef/abcdefa/src/lib.rs")
    assert [(c.name, c.version, c.revision) for c in crates] == [("foo", "abcdefa", "abcdefa")]


def test_rust_occurrence_offsets_are_capped():
    path = b"registry/src/x/a-1.0.0/"
    crates, _ = find_rust_crates(path * (extractors.MAX_OCCURRENCES + 10))
    assert crates[0].count == extractors.MAX_OCCURRENCES + 10
    assert len(crates[0].offsets) == extractors.MAX_OCCURRENCES


def test_find_rustc_commits():
    commit = "ed61e7d7e242494fb7057f2657300d9e77bb4fcb"
    data = (f"/rustc/{commit}/library/core/src/panicking.rs\x00" * 3 + f"\\rustc\\{commit[::-1]}\\src\\x").encode()
    commits = find_rustc_commits(data, base=0x10)
    assert [(c.commit, c.count, c.offset) for c in commits] == [(commit, 3, 0x10), (commit[::-1], 1, 0x10 + data.index(b"\\rustc"))]
    assert len(find_rustc_commits(data, limit=1)) == 1
    assert find_rustc_commits(b"/rustc/notahash/library/") == []


# ------------------------------------------------------------------ source paths


@pytest.mark.parametrize(
    "number,expected",
    [("3420000", "3.42.0"), ("3460100", "3.46.1"), ("3071502", "3.7.15.2"), ("342000", None), ("34x0000", None)],
)
def test_sqlite_tarball_version(number, expected):
    assert sqlite_tarball_version(number) == expected


NAMES = frozenset({"zlib", "openssl", "sqlite", "libpng", "curl", "bzip2", "expat"})


def test_source_path_layouts():
    data = (
        b"/build/zlib-1.2.13/inflate.c\x00"
        b"../openssl-3.0.8/crypto/evp/evp_enc.c\x00"
        b"C:\\src\\sqlite-autoconf-3420000\\sqlite3.c\x00"
        b"D:/vcpkg/buildtrees/libpng/src/v1.6.40-a37d483651.clean/png.c\x00"
        b"/work/.conan/data/expat/2.5.0/_/_/package/x/expat.c\x00"
        b"/nix/store/0a1b2c3d4f5g6h7i8j9k0l1m2n3p4q5r-curl-8.4.0-dev/include/curl.h\x00"
    )
    found, truncated = find_source_paths(data, NAMES, base=0x100)
    assert not truncated
    assert [(p.name, p.version, p.layout) for p in found] == [
        ("zlib", "1.2.13", "directory"),
        ("openssl", "3.0.8", "directory"),
        ("sqlite", "3.42.0", "sqlite"),
        ("libpng", "1.6.40", "vcpkg"),
        ("expat", "2.5.0", "conan"),
        ("curl", "8.4.0", "nix"),
    ]
    assert found[0].offset == 0x100 + data.index(b"/zlib") and found[0].text == "/zlib-1.2.13"


def test_source_paths_skip_package_caches_and_unknown_names():
    data = (
        b"registry\\src\\index.crates.io-1949cf8c6b5b557f\\bzip2-0.6.1\\src\\lib.rs\x00"
        b"/go/pkg/mod/github.com/x/zlib-1.0.0/a.go\x00"
        b"/node_modules/openssl-1.2.3/x.js\x00"
        b"/build/unknownlib-1.2.3/x.c\x00"
        b"/build/bzip2-1.0.8/bzlib.c\x00"
    )
    found, _ = find_source_paths(data, NAMES)
    assert [(p.name, p.version) for p in found] == [("bzip2", "1.0.8")]
    assert find_source_paths(data, frozenset()) == ([], False)


def test_source_paths_keep_the_first_occurrence_and_are_capped():
    data = b"/a/zlib-1.3/b\x00/c/zlib-1.3/d\x00/e/ZLIB-1.3/f\x00"
    found, _ = find_source_paths(data, NAMES)
    assert len(found) == 1 and found[0].offset == 2
    many = b"/zlib-1.0/" * 20
    found, truncated = find_source_paths(many, NAMES, limit=5)
    assert truncated and [p.version for p in found] == ["1.0"]


def test_source_path_version_shapes():
    data = b"/zlib-1.2.13.1/\x00/openssl-1.1.1w/\x00/curl-8/\x00/libpng-1.6.40-x/"
    found, _ = find_source_paths(data, NAMES)
    assert [(p.name, p.version) for p in found] == [("zlib", "1.2.13.1"), ("openssl", "1.1.1w")]


# ------------------------------------------------------------------ ESP-IDF


def esp_desc(idf: bytes = b"v5.1.2", project: bytes = b"blink", version: bytes = b"1.0.0") -> bytes:
    def field(text: bytes, size: int) -> bytes:
        return text + bytes(size - len(text))

    return (
        ESP_APP_DESC_MAGIC
        + struct.pack("<III", 0, 0, 0)
        + field(version, 32)
        + field(project, 32)
        + field(b"12:00:00", 16)
        + field(b"Jan  1 2024", 16)
        + field(idf, 32)
        + bytes(32)
    )


def test_find_esp_app_descs():
    data = bytes(32) + esp_desc() + esp_desc(b"v4.4.6-dirty", b"other")
    found = find_esp_app_descs(data, base=0x3F400000)
    assert [(d.offset, d.idf_version, d.raw_idf_version, d.project, d.app_version) for d in found] == [
        (0x3F400020, "5.1.2", "v5.1.2", "blink", "1.0.0"),
        (0x3F400020 + len(esp_desc()), "4.4.6-dirty", "v4.4.6-dirty", "other", "1.0.0"),
    ]


@pytest.mark.parametrize(
    "data",
    [
        b"\x00" + esp_desc(),  # misaligned
        esp_desc(idf=b"garbage"),  # not an IDF version
        esp_desc(project=b""),  # no project name
        esp_desc(idf=b"v5.1\xff"),  # not printable
        esp_desc(project=b"p" * 32),  # not NUL-terminated
        esp_desc()[:100],  # truncated
    ],
)
def test_esp_descs_reject_noise(data):
    assert find_esp_app_descs(data) == []


def test_esp_descs_limit():
    assert len(find_esp_app_descs(esp_desc() * 4, limit=2)) == 2


# ------------------------------------------------------------------ crafted floods of magic numbers and sentinels


def test_magic_floods_cost_bounded_work_and_are_reported():
    # Every occurrence of the magic is examined until the cap; none of them is a valid structure.
    esp = ESP_APP_DESC_MAGIC * (1 << 19)  # 2 MiB, every occurrence aligned
    aligned_go = (GO_BUILDINFO_MAGIC + b"\xff\xff") * (1 << 17)  # aligned headers with an invalid pointer size
    ends = extractors._MODINFO_END * (1 << 17)  # end sentinels without a start sentinel
    start = time.process_time()
    descs, truncated = extractors._find_esp_app_descs(esp)
    assert descs == [] and truncated
    for data in (aligned_go, b"\x00" + aligned_go):  # aligned and unaligned occurrences
        result = scan_go(data)
        assert result.infos == [] and result.pointer_headers == [] and result.truncated
    infos, truncated = extractors._find_go_modinfo_sentinels(ends)
    assert infos == [] and truncated
    # An algorithmic bound, not a benchmark: without the caps this takes minutes (opt-in clock check).
    if os.environ.get("LIB_FINGERPRINT_PERF"):
        assert time.process_time() - start < 30


def test_limits_stop_the_loops_and_say_so(monkeypatch):
    monkeypatch.setattr(extractors, "MAX_MAGIC_CANDIDATES", 3)
    assert extractors._find_esp_app_descs(ESP_APP_DESC_MAGIC * 8) == ([], True)
    assert scan_go((GO_BUILDINFO_MAGIC + b"\xff\xff") * 8).truncated
    assert extractors._find_go_modinfo_sentinels(extractors._MODINFO_END * 8) == ([], True)
    # Few occurrences: nothing is cut short.
    assert extractors._find_esp_app_descs(ESP_APP_DESC_MAGIC * 2) == ([], False)
    assert not scan_go(GO_BUILDINFO_MAGIC + b"\xff\xff").truncated
    assert extractors._find_go_modinfo_sentinels(wrapped(MODINFO)) == (find_go_modinfo_sentinels(wrapped(MODINFO)), False)
    # The public functions keep their signatures and results.
    assert len(extractors._find_esp_app_descs(esp_desc() * 3, limit=2)[0]) == 2
    assert extractors._find_esp_app_descs(esp_desc() * 3, limit=2)[1] is True


def test_a_decoy_start_sentinel_does_not_hide_the_module_text():
    real = wrapped(MODINFO)
    # A start sentinel before the real one used to pair with the real end sentinel and fail to decode.
    decoy = extractors._MODINFO_START + b"\xff\xfe not module text"
    (info,) = find_go_modinfo_sentinels(decoy + real, base=0x100)
    assert info.main.path == "example.com/old" and info.offset == 0x100 + len(decoy)
    assert info.length == len(real)
    # A start sentinel without an end sentinel used to stop the search.
    lone = extractors._MODINFO_START + b"no end here" + bytes(40)
    (info,) = find_go_modinfo_sentinels(lone + real)
    assert info.deps[0].path == "github.com/pkg/errors" and info.offset == len(lone)
    # An end sentinel without a start sentinel is skipped, not a reason to stop.
    found = find_go_modinfo_sentinels(extractors._MODINFO_END + bytes(16) + real + real)
    assert [item.main.path for item in found] == ["example.com/old", "example.com/old"]


def test_pointer_decoys_do_not_hide_an_inline_blob():
    pointer = build_go_pointer_header(0x1000, 0x2000)
    inline = build_go_buildinfo("go1.22.1", format_modinfo("a.io/b", "v1.0.0"))
    assert len(pointer) % 16 == 0
    result = scan_go(pointer * 16 + inline)
    assert len(result.pointer_headers) == 16 and [info.go_version for info in result.infos] == ["1.22.1"]
    assert not result.truncated
    more = scan_go(pointer * 17 + inline)
    assert len(more.pointer_headers) == 16 and len(more.infos) == 1 and more.truncated


# ------------------------------------------------------------------ dropped and skipped module lines are counted


def test_parse_modinfo_counts_dropped_settings_and_skipped_lines():
    settings = "".join(f"build\tk{index}=v\n" for index in range(extractors.MAX_GO_SETTINGS + 3))
    long_line = "dep\tx.org/" + "a" * extractors.MAX_GO_LINE + "\tv1.0.0\n"
    text = ("path\ta.io/app\n" + settings + long_line + "=>\t" + "b" * extractors.MAX_GO_LINE + "\n").encode()
    main, deps, kept, dropped, skipped = extractors._parse_modinfo(text)
    assert (main.path, deps, len(kept), dropped, skipped) == ("a.io/app", (), extractors.MAX_GO_SETTINGS, 3, 2)
    assert extractors.parse_modinfo(text) == (main, deps, kept)
    assert extractors._parse_modinfo(MODINFO.encode())[3:] == (0, 0)


def test_build_info_of_every_source_carries_the_counts():
    settings = [(f"k{index}", "v") for index in range(extractors.MAX_GO_SETTINGS + 2)]
    text = format_modinfo("a.io/app", "v1.0.0", (), settings) + "dep\t" + "x" * extractors.MAX_GO_LINE + "\n"
    blob = build_go_buildinfo("go1.21.0", text)
    (inline,) = scan_go(b"\x00" * 16 + blob, 0x10).infos
    assert (inline.offset, inline.dropped_settings, inline.skipped_lines) == (0x20, 2, 1)
    (framed,) = find_go_modinfo_sentinels(blob)
    assert (framed.dropped_settings, framed.skipped_lines) == (2, 1)
    raw = text.encode()
    memory = {0x100: struct.pack("<QQ", 0x200, 8), 0x200: b"go1.16.1", 0x300: struct.pack("<QQ", 0x400, len(raw)), 0x400: raw}
    header = GoHeader(8, False, False, 0x100, 0x300)
    resolved = resolve_pointer_buildinfo(0x1000, header, lambda address, size: memory[address][:size])
    assert (resolved.dropped_settings, resolved.skipped_lines) == (2, 1)
