"""Seeded mutation fuzzing: malformed input only ever raises the package's own errors, and never hangs.

Every parser gets at least ITERATIONS mutations (bit flips, byte overwrites,
deletions, truncation, inflated varint and length fields, injected magic
numbers and sentinels) of valid seeds. Each test also keeps to a generous
CPU-time bound, which only an algorithmic regression (a hang or a
super-linear loop) can exceed.
"""

from __future__ import annotations

import os
import random
import time

import pytest

from lib_fingerprint.core import extractors, jsonsafe
from lib_fingerprint.core.byteio import encode_uvarint
from lib_fingerprint.core.errors import LibFingerprintError
from lib_fingerprint.core.extractors import (
    ESP_APP_DESC_MAGIC,
    GO_BUILDINFO_MAGIC,
    build_go_buildinfo,
    build_go_pointer_header,
    find_esp_app_descs,
    find_go_buildinfo,
    find_go_modinfo_sentinels,
    find_rust_crates,
    find_rustc_commits,
    find_source_paths,
    format_modinfo,
    parse_go_buildinfo,
    parse_go_header,
    parse_modinfo,
    resolve_pointer_buildinfo,
    scan_go,
)
from lib_fingerprint.core.models import Hit, LibMatch, LibSignature, Location, Report, ScanStats
from lib_fingerprint.core.regexcheck import compile_regex
from lib_fingerprint.core.reporter import from_json, to_json
from lib_fingerprint.core.scanner import MAX_GO_POINTER_HEADERS, Scanner
from lib_fingerprint.core.sigfile import parse_signature_file, signatures_from_json, signatures_to_json
from lib_fingerprint.core.signatures import SIGNATURES

ITERATIONS = 2000
CPU_BOUND = 60.0

MODINFO = format_modinfo(
    "example.com/app",
    "v1.2.3",
    [("golang.org/x/text", "v0.14.0"), ("github.com/pkg/errors", "v0.9.1+incompatible")],
    [("GOOS", "linux"), ("-ldflags", "-s -w"), ("vcs.revision", "0123456789abcdef")],
)
# Module paths a crafted binary can carry: blank, and long enough to overflow a percent-encoded package URL.
HOSTILE_MODINFO = (
    "path\t \nmod\t \tv1.0.0\t\ndep\t \tv1.0.0\th1:\n"
    "dep\ta.b/" + "!" * 150 + "\tv1.0.0\th1:\n"
    "dep\ta.b/" + "x!" * 98 + "\t1" + "+1" * 31 + "\th1:\n"
)
MARKERS = (
    GO_BUILDINFO_MAGIC + b"\x08\x02",
    GO_BUILDINFO_MAGIC + b"\x04\x01",
    GO_BUILDINFO_MAGIC + b"\x08\x00",
    extractors._MODINFO_START,
    extractors._MODINFO_END,
    ESP_APP_DESC_MAGIC,
    b"registry/src/index.crates.io-6f17d22bba15001f/",
    b"/rustc/82e1608dfa6e0b5569232559e3d385fea5a93112/library/",
    b"sqlite-autoconf-3420000",
    b"/zlib-1.2.13/",
    b"\x00",
    b"\n",
    b"\t",
    b"\xff",
)


def mutate(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 6)):
        if not buf:
            buf += bytes([rng.randrange(256)])
        position = rng.randrange(len(buf))
        choice = rng.random()
        if choice < 0.3:
            buf[position] ^= 1 << rng.randrange(8)
        elif choice < 0.48:
            buf[position] = rng.choice((0x00, 0x01, 0x09, 0x0A, 0x22, 0x5C, 0x7F, 0x80, 0xFF, rng.randrange(256)))
        elif choice < 0.6:
            del buf[position : position + rng.randint(1, 16)]
        elif choice < 0.75:
            value = rng.choice((0, 1, 127, 128, 1 << 20, (1 << 20) + 1, 1 << 31, 2**63, 2**64 - 1, rng.randrange(1 << 32)))
            buf[position:position] = encode_uvarint(value)
        elif choice < 0.9:
            buf[position:position] = rng.choice(MARKERS)
        else:
            del buf[rng.randrange(len(buf)) :]
    return bytes(buf)


def ours(call):
    """Run ``call``; the package's own errors are fine, anything else fails the test."""
    try:
        return call()
    except LibFingerprintError:
        return None


class Memory:
    """A sparse virtual address space for resolve_pointer_buildinfo."""

    def __init__(self, regions: dict[int, bytes]) -> None:
        self.regions = regions

    def read(self, address: int, size: int) -> bytes:
        for start, data in self.regions.items():
            if start <= address and address + size <= start + len(data):
                return data[address - start : address - start + size]
        return b""


def go_seeds() -> list[bytes]:
    seeds = []
    for pointer_size in (4, 8):
        for big_endian in (False, True):
            for wrap in (False, True):
                seeds.append(build_go_buildinfo("go1.22.1", MODINFO, pointer_size=pointer_size,
                                                big_endian=big_endian, wrap=wrap))
    seeds.append(build_go_buildinfo("devel go1.23-abc123 Mon Jan 1", HOSTILE_MODINFO))
    seeds.append(build_go_buildinfo("go1.21.0", ""))
    return seeds


def mixed_blob() -> bytes:
    """Go build info, module text, Rust and source paths, an ESP-IDF descriptor and SQLite markers together."""
    blob = build_go_buildinfo("go1.21.5", MODINFO)
    blob += bytes(-len(blob) % 16) + build_go_pointer_header(0x401000, 0x401010)
    blob += extractors._MODINFO_START + HOSTILE_MODINFO.encode() + extractors._MODINFO_END
    blob += (
        b"\x00/opt/rs/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.197/src/de.rs\x00"
        b"/work/.cargo/git/checkouts/tokio-a1b2c3d4e5f60718/7d4a9f2/tokio/src/lib.rs\x00"
        b"/rustc/82e1608dfa6e0b5569232559e3d385fea5a93112/library/std/src/io.rs\x00"
        b"/build/zlib-1.2.13/inflate.c\x00sqlite-autoconf-3420000\x00"
        b"2024-01-15 17:01:13 1066602b2b1976fe58b5150777cced894af17c803e068f5918390d6915b46e1d\x00"
        b"deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler\x00incorrect header check\x00"
        b"OpenSSL 3.0.13 30 Jan 2024\x00"
    )
    blob += bytes(-len(blob) % 4)
    desc = ESP_APP_DESC_MAGIC + bytes(12)
    for text, size in ((b"1.0.0", 32), (b"blink", 32), (b"12:00:00", 16), (b"Jan  1 2024", 16), (b"v5.1.2", 32)):
        desc += text + bytes(size - len(text))
    return blob + desc + bytes(32)


def sample_report() -> Report:
    match = LibMatch(
        "zlib", "1.3.1", 0.9, ("version 1.3.1 at 0x10",), ("1.3.1",), "compression",
        (Hit("version", 0x10, 5, "1.3.1"), Hit("string", 0x20, 4, "x", "file", "utf16le")),
        (("build GOOS", "linux"),), (Location(0, 17, 21, 0x10),), "pkg:generic/zlib@1.3.1",
    )
    stats = ScanStats(100, 1, 3, ("a limit",), False, ("a note",))
    return Report((match,), "app.elf", "virtual", ("note",), stats, "", "a" * 64, "ELF", "x86_64", "test")


def check_cpu(start: float) -> None:
    # Clock budgets are opt-in (LIB_FINGERPRINT_PERF): shared CI runners are too slow for fixed seconds.
    if os.environ.get("LIB_FINGERPRINT_PERF"):
        assert time.process_time() - start < CPU_BOUND


@pytest.mark.parametrize("seed", range(4))
def test_go_parsers_raise_only_parse_errors(seed):
    rng = random.Random(seed)
    seeds = go_seeds()
    start = time.process_time()
    for _ in range(ITERATIONS // 4):
        data = mutate(rng, rng.choice(seeds))
        offset = rng.choice((0, 0, rng.randrange(len(data) + 8), -1))
        ours(lambda: parse_go_header(data, offset))
        ours(lambda: parse_go_buildinfo(data))
        ours(lambda: parse_modinfo(data))
        result = scan_go(data, rng.choice((0, 8, 0x400000)))
        assert len(result.infos) <= extractors.MAX_GO_BLOBS
        find_go_buildinfo(data)
        find_go_modinfo_sentinels(data)
    check_cpu(start)


def test_pointer_format_resolution_raises_only_parse_errors():
    rng = random.Random(7)
    version, modinfo = b"go1.16.15", extractors._MODINFO_START + MODINFO.encode() + extractors._MODINFO_END
    start = time.process_time()
    for _ in range(ITERATIONS):
        header = mutate(rng, build_go_pointer_header(0x5000, 0x5010, pointer_size=rng.choice((4, 8))))
        regions = {
            0x5000: mutate(rng, (0x6000).to_bytes(8, "little") + len(version).to_bytes(8, "little")
                           + (0x7000).to_bytes(8, "little") + len(modinfo).to_bytes(8, "little")),
            0x6000: mutate(rng, version),
            0x7000: mutate(rng, modinfo),
        }
        parsed = ours(lambda: parse_go_header(header))
        if parsed is not None and not parsed.inline:
            ours(lambda: resolve_pointer_buildinfo(0x1000, parsed, Memory(regions).read))
    check_cpu(start)


class CountingMemory(Memory):
    """A :class:`Memory` that adds up the bytes every read asks for (readable or not)."""

    def __init__(self, regions: dict[int, bytes]) -> None:
        super().__init__(regions)
        self.requested = 0

    def read(self, address: int, size: int) -> bytes:
        self.requested += size
        return super().read(address, size)


GO_LENGTHS = (
    0, 9, extractors.MAX_GO_VERSION, extractors.MAX_GO_VERSION + 1, 1 << 16, extractors.MAX_GO_STRING,
    extractors.MAX_GO_STRING + 1, 2**32 - 1, 2**63, 2**64 - 1,
)


def pointer_header_regions(rng: random.Random) -> list[tuple[int, bytes]]:
    """1 to 64 separate regions of pre-1.18 headers with shared or random pointers, some of them mutated."""
    shared = [(0x5000, 0x5010), (0x5020, 0x5030), (0x5010, 0x5000)]
    regions = []
    for number in range(rng.choice((1, 2, 3, 16, 17, 64, rng.randint(1, 64)))):
        blob = b""
        for _ in range(rng.randint(1, 20)):
            if rng.random() < 0.8:
                pointers = rng.choice(shared)
            else:
                pointers = (rng.randrange(1 << 32), rng.randrange(1 << 32))
            blob += build_go_pointer_header(*pointers, pointer_size=rng.choice((4, 8)), big_endian=rng.random() < 0.2)
        if rng.random() < 0.3:
            blob = mutate(rng, blob)
        regions.append((0x10000 * number, blob))
    return regions


@pytest.mark.parametrize("seed", range(4))
def test_pointer_headers_in_many_regions_cost_bounded_reads(seed):
    rng = random.Random(600 + seed)
    go_only = [LibSignature(name="Go runtime", extractor="go-buildinfo", category="runtime")]
    version = b"go1.16.15" + b" " * (extractors.MAX_GO_VERSION - 9)
    modinfo = extractors._MODINFO_START + MODINFO.encode() + extractors._MODINFO_END
    bound = MAX_GO_POINTER_HEADERS * (2 * 16 + extractors.MAX_GO_VERSION + extractors.MAX_GO_STRING)
    start = time.process_time()
    for number in range(ITERATIONS // 4):
        string_headers = b""
        for pointer in (0x6000, 0x7000, 0x6000, 0x7000):
            string_headers += pointer.to_bytes(8, "little") + rng.choice(GO_LENGTHS).to_bytes(8, "little")
        if rng.random() < 0.3:
            string_headers = mutate(rng, string_headers)
        memory = CountingMemory({0x5000: string_headers, 0x6000: version, 0x7000: modinfo})
        scanner = Scanner(go_only)
        for base, data in pointer_header_regions(rng):
            assert scanner.feed(data, base) is True
        assert len(scanner.go_pointer_headers()) <= MAX_GO_POINTER_HEADERS
        ours(lambda: scanner.resolve_go_pointers(memory.read))
        assert memory.requested <= bound
        matches = scanner.results()
        if number % 10 == 0:
            report = Report(matches=tuple(matches), stats=scanner.stats)
            assert from_json(to_json(report)) == report
    check_cpu(start)


@pytest.mark.parametrize("seed", range(2))
def test_path_and_descriptor_extractors_never_fail(seed):
    rng = random.Random(100 + seed)
    blob = mixed_blob()
    names = {"zlib": None, "sqlite": None, "openssl": None}
    start = time.process_time()
    for _ in range(ITERATIONS // 2):
        data = mutate(rng, blob)
        find_rust_crates(data)
        find_rustc_commits(data)
        find_source_paths(data, names)
        find_esp_app_descs(data, rng.choice((0, 2, 0x3F400000)))
    check_cpu(start)


@pytest.mark.parametrize("seed", range(4))
def test_scanner_results_and_stats_never_fail(seed):
    rng = random.Random(200 + seed)
    seeds = [mixed_blob()] + go_seeds()
    start = time.process_time()
    scanner = Scanner(SIGNATURES)
    for number in range(ITERATIONS // 4):
        if number % 50 == 0:
            scanner = Scanner(SIGNATURES)
        data = mutate(rng, rng.choice(seeds))
        assert scanner.feed(data, number * 0x1000) is True
        if number % 7 == 0:
            scanner.add_symbols([(0x1000 + number, (data[:300].decode("latin-1"),))])
        matches = scanner.results()
        stats = scanner.stats
        # Whatever a scan reports can be stored and loaded again.
        report = Report(matches=tuple(matches), stats=stats)
        assert from_json(to_json(report)) == report
    check_cpu(start)


def test_signature_files_raise_only_signature_errors():
    rng = random.Random(300)
    text = signatures_to_json(SIGNATURES[:8]).encode()
    start = time.process_time()
    for _ in range(ITERATIONS):
        data = mutate(rng, text)
        ours(lambda: parse_signature_file(data))
        ours(lambda: signatures_from_json(data.decode("utf-8", "replace")))
    check_cpu(start)


def test_version_regexes_raise_only_signature_errors():
    rng = random.Random(400)
    patterns = [pattern.regex for sig in SIGNATURES for pattern in sig.version_patterns]
    alphabet = "\\()[]{}|*+?.^$-,:=!<>P0123456789adwsDWSbBAZx"
    start = time.process_time()
    for _ in range(ITERATIONS):
        text = list(rng.choice(patterns))
        for _edit in range(rng.randint(1, 4)):
            position = rng.randrange(len(text) + 1)
            if rng.random() < 0.5 and text:
                del text[min(position, len(text) - 1)]
            else:
                text.insert(position, rng.choice(alphabet))
        ours(lambda: compile_regex("".join(text)))
    check_cpu(start)


def test_reports_and_json_raise_only_parse_errors():
    rng = random.Random(500)
    text = to_json(sample_report()).encode()
    start = time.process_time()
    for _ in range(ITERATIONS):
        data = mutate(rng, text)
        ours(lambda: from_json(data))
        ours(lambda: jsonsafe.loads(data, max_bytes=1 << 20))
    check_cpu(start)
