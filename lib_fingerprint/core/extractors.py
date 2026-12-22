"""Structured version sources: Go build information, Rust paths, source paths, ESP-IDF.

* Go 1.18 and newer write a build information blob (magic
  ``"\\xff Go buildinf:"``) that holds the toolchain version and, for module
  builds, the main module and every dependency with its version (the inline
  format, flag bit 2). Go 1.12-1.17 write the same header with two pointers
  to Go string headers instead (the pointer format); :func:`resolve_pointer_buildinfo`
  follows them with a caller-supplied memory reader. The module information
  itself is framed by 16-byte sentinels, so :func:`find_go_modinfo_sentinels`
  also recovers it without resolving any pointer.
* Rust binaries keep panic locations such as
  ``.../registry/src/index.crates.io-<hash>/serde-1.0.197/src/de.rs``, which
  name the crate and version that was compiled in, as well as git checkouts,
  vendored crates and ``/rustc/<commit>/library/...`` paths of the toolchain.
* C and C++ libraries leave ``__FILE__`` and assertion paths such as
  ``/build/zlib-1.2.13/inflate.c`` or vcpkg, Conan and Nix store paths that
  name the library and its version (:func:`find_source_paths`).
* ESP-IDF applications embed an ``esp_app_desc_t`` with the IDF version
  (:func:`find_esp_app_descs`).

Every search runs window by window (see :mod:`.textindex`), and the loops
over magic numbers and sentinels examine at most
:data:`MAX_MAGIC_CANDIDATES` occurrences, so a crafted buffer full of them
costs bounded work.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from .byteio import ByteReader, encode_uvarint, plain_text
from .errors import ParseError
from .models import normalize_version
from . import textindex
from .textindex import find, finditer

__all__ = [
    "ESP_APP_DESC_MAGIC",
    "GO_BUILDINFO_MAGIC",
    "EspAppDesc",
    "GoBuildInfo",
    "GoHeader",
    "GoModule",
    "GoScan",
    "PathVersion",
    "RustCommit",
    "RustCrate",
    "build_go_buildinfo",
    "build_go_pointer_header",
    "find_esp_app_descs",
    "find_go_buildinfo",
    "find_go_modinfo_sentinels",
    "find_rust_crates",
    "find_rustc_commits",
    "find_source_paths",
    "format_modinfo",
    "parse_go_buildinfo",
    "parse_go_header",
    "parse_modinfo",
    "resolve_pointer_buildinfo",
    "scan_go",
    "sqlite_tarball_version",
]

GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"
GO_HEADER_SIZE = 32
GO_FLAG_BIG_ENDIAN = 0x1
GO_FLAG_INLINE = 0x2
#: Go aligns the build information blob to this many bytes.
GO_ALIGN = 16
#: Longest version or module-info string accepted.
MAX_GO_STRING = 1 << 20
#: Longest toolchain version string accepted (``runtime.buildVersion`` is far shorter, even with a GOEXPERIMENT suffix).
MAX_GO_VERSION = 1024
#: Most modules (main + dependencies) accepted in one build info blob.
MAX_GO_MODULES = 4096
MAX_GO_LINES = 3 * MAX_GO_MODULES
MAX_GO_LINE = 4096
MAX_GO_SETTINGS = 256
MAX_GO_BLOBS = 16
#: Occurrences of a magic number or sentinel examined at most per buffer.
MAX_MAGIC_CANDIDATES = 1 << 16
#: Bytes a path regex may look at past the start of a match (longest match plus look-ahead, with room to spare).
REGEX_REACH = 1024
#: Start positions a path regex is tried on per call: crafted text (``vendor/x/src/`` repeated) costs
#: hundreds of steps per byte, so small calls keep each GIL hold short and let cancellation be polled.
REGEX_WINDOW = 64 << 10


def _regex_window() -> int:
    """:data:`REGEX_WINDOW`, or the smaller :data:`~.textindex.SCAN_WINDOW` (read at call time)."""
    return min(REGEX_WINDOW, textindex.SCAN_WINDOW)

# Sentinels Go wraps the module information in (cmd/go/internal/modload).
_MODINFO_START = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")
_MODINFO_END = bytes.fromhex("f932433186182072008242104116d8f2")

_SEMVER = rb"\d{1,5}\.\d{1,5}\.\d{1,5}(?:-[0-9A-Za-z.]{1,32})?(?:\+[0-9A-Za-z.-]{1,64})?"
_CRATE_RE = re.compile(
    rb"registry[/\\]src[/\\][\x21-\x2e\x30-\x5b\x5d-\x7e]{1,96}[/\\]"
    rb"([A-Za-z0-9_][A-Za-z0-9_-]{0,63}?)-(" + _SEMVER + rb")[/\\]"
)
_GIT_RE = re.compile(
    rb"git[/\\]checkouts[/\\]([A-Za-z0-9_][A-Za-z0-9_.-]{0,63}?)-[0-9a-f]{16}[/\\]([0-9a-f]{7,40})[/\\]"
)
_VENDOR_RE = re.compile(
    rb"(?<![A-Za-z0-9_.-])vendor[/\\]([A-Za-z0-9_][A-Za-z0-9_-]{0,63}?)(?:-(" + _SEMVER + rb"))?"
    rb"[/\\]src[/\\][\x21-\x5b\x5d-\x7e]{1,200}?\.rs(?![A-Za-z0-9_])"
)
_RUSTC_RE = re.compile(rb"[/\\]rustc[/\\]([0-9a-f]{40})[/\\](?:library|src)[/\\]")
MAX_RUST_MATCHES = 65536
#: Occurrence offsets kept per crate or commit.
MAX_OCCURRENCES = 1024

# ``<name>-<version>/`` directory components and package-manager layouts.
_PATH_VERSION = rb"v?(\d{1,4}(?:\.\d{1,4}){1,3}[a-z]?)"
_GENERIC_PATH_RE = re.compile(
    rb"[/\\]([A-Za-z][A-Za-z0-9+]{0,31}(?:[-_][A-Za-z][A-Za-z0-9+]{0,31}){0,3})[-_]" + _PATH_VERSION + rb"(?=[/\\])"
)
_VCPKG_RE = re.compile(
    rb"buildtrees[/\\]([A-Za-z0-9][A-Za-z0-9_+-]{0,39})[/\\]src[/\\][A-Za-z_-]{0,24}?" + _PATH_VERSION + rb"[-_.]"
)
_CONAN_RE = re.compile(rb"\.conan[/\\]data[/\\]([A-Za-z0-9][A-Za-z0-9_+.-]{0,39})[/\\]" + _PATH_VERSION + rb"[/\\]")
_NIX_RE = re.compile(
    rb"nix[/\\]store[/\\][0-9a-df-np-sv-z]{32}-([A-Za-z][A-Za-z0-9+_]{0,31}(?:-[A-Za-z][A-Za-z0-9+_]{0,31}){0,3})-"
    + _PATH_VERSION
    + rb"(?=[/\\-])"
)
_SQLITE_PATH_RE = re.compile(rb"(sqlite-(?:autoconf|amalgamation|src|snapshot|version))-(3\d{6})(?![0-9])")
MAX_PATH_MATCHES = 65536

#: ``ESP_APP_DESC_MAGIC_WORD`` (0xABCD5432) in little-endian byte order.
ESP_APP_DESC_MAGIC = bytes.fromhex("3254cdab")
_ESP_IDF_VERSION_RE = re.compile(rb"v?(\d{1,2}\.\d{1,2}(?:\.\d{1,2})?(?:-[0-9A-Za-z.-]{1,24})?)")
MAX_ESP_DESCS = 8


@dataclass(frozen=True)
class GoModule:
    """One ``mod``/``dep`` line of Go module information (``sum`` is the ``h1:`` checksum)."""

    path: str
    version: str | None
    raw_version: str
    kind: str
    replaced_by: str = ""
    sum: str = ""


@dataclass(frozen=True)
class GoBuildInfo:
    """Decoded Go build information found at ``offset`` (``length`` bytes).

    ``source`` is ``"inline"`` (Go 1.18+ blob), ``"pointer"`` (pre-1.18 blob
    resolved through its pointers) or ``"modinfo"`` (module information found
    by its sentinels alone). ``modinfo_offset`` is where the module text (with
    its sentinels) starts, used to avoid reporting it twice.
    """

    offset: int
    length: int
    go_version: str | None
    raw_go_version: str
    main: GoModule | None
    deps: tuple[GoModule, ...]
    settings: tuple[tuple[str, str], ...]
    modinfo_offset: int | None = None
    source: str = "inline"
    #: ``build`` lines past :data:`MAX_GO_SETTINGS` that were not kept in ``settings``.
    dropped_settings: int = 0
    #: Lines longer than :data:`MAX_GO_LINE` that were skipped (a ``dep`` or ``=>`` among them is lost).
    skipped_lines: int = 0


@dataclass(frozen=True)
class GoHeader:
    """The fixed 32-byte header of a Go build information blob."""

    pointer_size: int
    big_endian: bool
    inline: bool
    version_pointer: int = 0
    modinfo_pointer: int = 0


@dataclass
class GoScan:
    """Everything :func:`scan_go` found in one buffer (offsets are ``base``-relative)."""

    infos: list[GoBuildInfo] = field(default_factory=list)
    #: Valid pre-1.18 headers: ``(offset, header)`` for :func:`resolve_pointer_buildinfo`.
    pointer_headers: list[tuple[int, GoHeader]] = field(default_factory=list)
    #: Offsets of valid, aligned headers whose blob could not be decoded.
    rejected: list[int] = field(default_factory=list)
    #: True when a limit stopped the scan (more headers or magic occurrences may follow).
    truncated: bool = False


@dataclass(frozen=True)
class RustCrate:
    """A crate named by a Cargo source path (``source``: registry, git or vendored)."""

    name: str
    version: str | None
    offset: int
    length: int
    path_text: str
    count: int
    source: str = "registry"
    revision: str = ""
    #: Offsets of the first :data:`MAX_OCCURRENCES` occurrences (for exact counts across regions).
    offsets: tuple[int, ...] = field(default=(), compare=False)


@dataclass(frozen=True)
class RustCommit:
    """A ``/rustc/<commit>/`` toolchain path."""

    commit: str
    offset: int
    length: int
    count: int
    offsets: tuple[int, ...] = field(default=(), compare=False)


@dataclass(frozen=True)
class PathVersion:
    """A library name and version found in a source path (``name`` is lower-case)."""

    name: str
    version: str
    offset: int
    length: int
    text: str
    layout: str


@dataclass(frozen=True)
class EspAppDesc:
    """An ESP-IDF ``esp_app_desc_t``."""

    offset: int
    idf_version: str
    raw_idf_version: str
    project: str
    app_version: str


def _decode(raw: bytes, what: str) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ParseError(f"{what} is not valid UTF-8") from None


def _read_go_string(reader: ByteReader, what: str, limit: int = MAX_GO_STRING) -> bytes:
    length = reader.uvarint()
    if length > limit:
        raise ParseError(f"{what} length {length} exceeds {limit}")
    return reader.read(length)


def _go_version(text: str) -> str | None:
    """Toolchain version from ``runtime.buildVersion`` (``go1.21.5``, ``devel go1.23-abc ...``)."""
    tokens = text.split()
    if not tokens:
        return None
    if tokens[0] == "devel":
        if len(tokens) < 2:
            return None
        token = tokens[1]
        if token.startswith("go"):
            release, _sep, commit = token[2:].partition("-")
            text = f"{release}-devel+{commit}" if commit else f"{release}-devel"
            return normalize_version(text)
        if token.startswith("+"):
            return normalize_version("devel" + token)
        return None
    if not tokens[0].startswith("go"):
        return None
    return normalize_version(tokens[0][2:])


def _strip_modinfo_sentinels(raw: bytes) -> bytes:
    """``raw`` without the 16-byte frames Go wraps module information in.

    Go's own reader only checks for a newline 17 bytes from the end, which
    also matches plain text whose last line is 15 characters long (such as
    ``build\\t-tags=dev``). Plain text is therefore kept unless it is framed
    by the known sentinels or, failing that, the frames are not text.
    """
    if len(raw) >= 32 and raw.startswith(_MODINFO_START) and raw.endswith(_MODINFO_END):
        return raw[16:-16]
    if len(raw) >= 33 and raw[-17] == 0x0A:
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw[16:-16]
    return raw


def parse_modinfo(raw: bytes) -> tuple[GoModule | None, tuple[GoModule, ...], tuple[tuple[str, str], ...]]:
    """Decode Go module information (``path``/``mod``/``dep``/``=>``/``build`` lines)."""
    return _parse_modinfo(raw)[:3]


def _parse_modinfo(
    raw: bytes,
) -> tuple[GoModule | None, tuple[GoModule, ...], tuple[tuple[str, str], ...], int, int]:
    """:func:`parse_modinfo` plus the counts of dropped ``build`` lines and of skipped overlong lines."""
    if len(raw) > MAX_GO_STRING:
        raise ParseError("module information is too large")
    text = _decode(_strip_modinfo_sentinels(raw), "module information")
    lines = text.split("\n")
    if len(lines) > MAX_GO_LINES:
        raise ParseError(f"module information has more than {MAX_GO_LINES} lines")
    path = ""
    main: GoModule | None = None
    deps: list[GoModule] = []
    settings: list[tuple[str, str]] = []
    last_kind = ""
    dropped_settings = skipped_lines = 0
    for line in lines:
        if not line:
            continue
        if len(line) > MAX_GO_LINE:
            skipped_lines += 1
            continue
        fields = line.split("\t")
        kind = fields[0]
        checksum = fields[3] if len(fields) >= 4 else ""
        if kind == "path" and len(fields) >= 2:
            path = fields[1]
        elif kind == "mod" and len(fields) >= 3 and fields[1]:
            main = GoModule(fields[1], normalize_version(fields[2]), fields[2], "main", "", checksum)
            last_kind = "main"
        elif kind == "dep" and len(fields) >= 3 and fields[1]:
            if len(deps) >= MAX_GO_MODULES:
                raise ParseError(f"more than {MAX_GO_MODULES} Go modules")
            deps.append(GoModule(fields[1], normalize_version(fields[2]), fields[2], "dep", "", checksum))
            last_kind = "dep"
        elif kind == "=>" and len(fields) >= 2 and fields[1]:
            new_version = fields[2] if len(fields) >= 3 else ""
            replacement = (fields[1] + " " + new_version).strip()
            if last_kind == "dep" and deps:
                old = deps[-1]
                deps[-1] = GoModule(
                    old.path, normalize_version(new_version), new_version, old.kind, replacement, checksum
                )
            elif last_kind == "main" and main is not None:
                main = GoModule(
                    main.path, normalize_version(new_version), new_version, main.kind, replacement, checksum
                )
            last_kind = ""
        elif kind == "build" and len(fields) >= 2:
            if len(settings) < MAX_GO_SETTINGS:
                key, _sep, value = fields[1].partition("=")
                settings.append((key, value))
            else:
                dropped_settings += 1
    if main is None and path:
        main = GoModule(path, None, "", "main")
    return main, tuple(deps), tuple(settings), dropped_settings, skipped_lines


def parse_go_header(data: bytes, offset: int = 0) -> GoHeader:
    """Decode the 32-byte header at ``offset`` (pointers only for the pre-1.18 format)."""
    reader = ByteReader(data)
    reader.seek(offset)
    if reader.read(len(GO_BUILDINFO_MAGIC)) != GO_BUILDINFO_MAGIC:
        raise ParseError(f"no Go build info magic at offset {offset}")
    pointer_size = reader.u8()
    flags = reader.u8()
    if pointer_size not in (4, 8):
        raise ParseError(f"Go build info has invalid pointer size {pointer_size}")
    if flags & ~(GO_FLAG_BIG_ENDIAN | GO_FLAG_INLINE):
        raise ParseError(f"Go build info has unknown flags {flags:#x}")
    big_endian = bool(flags & GO_FLAG_BIG_ENDIAN)
    if flags & GO_FLAG_INLINE:
        return GoHeader(pointer_size, big_endian, True)
    version_pointer = reader.uint(pointer_size, big_endian)
    modinfo_pointer = reader.uint(pointer_size, big_endian)
    return GoHeader(pointer_size, big_endian, False, version_pointer, modinfo_pointer)


def parse_go_buildinfo(data: bytes, offset: int = 0) -> GoBuildInfo:
    """Decode the Go 1.18+ build information blob that starts at ``offset`` of ``data``."""
    header = parse_go_header(data, offset)
    if not header.inline:
        raise ParseError("Go build info uses the pre-1.18 pointer format")
    reader = ByteReader(data)
    reader.seek(offset + GO_HEADER_SIZE)
    raw_version = _decode(_read_go_string(reader, "Go version", MAX_GO_VERSION), "Go version")
    length = reader.uvarint()
    if length > MAX_GO_STRING:
        raise ParseError(f"module information length {length} exceeds {MAX_GO_STRING}")
    modinfo_offset = reader.pos
    modinfo = reader.read(length)
    main, deps, settings, dropped, skipped = _parse_modinfo(modinfo)
    return GoBuildInfo(
        offset=offset,
        length=reader.pos - offset,
        go_version=_go_version(raw_version),
        raw_go_version=raw_version,
        main=main,
        deps=deps,
        settings=settings,
        modinfo_offset=modinfo_offset if length else None,
        dropped_settings=dropped,
        skipped_lines=skipped,
    )


def _shift(info: GoBuildInfo, base: int) -> GoBuildInfo:
    return GoBuildInfo(
        offset=base + info.offset,
        length=info.length,
        go_version=info.go_version,
        raw_go_version=info.raw_go_version,
        main=info.main,
        deps=info.deps,
        settings=info.settings,
        modinfo_offset=None if info.modinfo_offset is None else base + info.modinfo_offset,
        source=info.source,
        dropped_settings=info.dropped_settings,
        skipped_lines=info.skipped_lines,
    )


def scan_go(data: bytes, base: int = 0, limit: int = MAX_GO_BLOBS) -> GoScan:
    """Decode every Go build information header in ``data``.

    Only headers that are aligned (``base + offset`` a multiple of 16) and
    have a valid pointer size and flags count as headers; other occurrences
    of the magic (for example in a program that embeds ``debug/buildinfo``)
    are ignored. Inline blobs are decoded, pointer-format headers are
    returned for :func:`resolve_pointer_buildinfo`, and aligned valid headers
    whose blob is truncated or corrupt are listed in ``rejected``.

    At most ``limit`` inline headers (decoded or rejected) and, separately,
    ``limit`` pointer-format headers are taken, so pointer-format decoys
    cannot hide an inline blob; at most :data:`MAX_MAGIC_CANDIDATES`
    occurrences of the magic are examined. ``truncated`` says whether one of
    these limits stopped the scan.
    """
    result = GoScan()
    inline = pointers = examined = 0
    position = find(data, GO_BUILDINFO_MAGIC)
    while position >= 0:
        if examined >= MAX_MAGIC_CANDIDATES:
            result.truncated = True
            break
        examined += 1
        absolute = base + position
        if absolute % GO_ALIGN == 0:
            try:
                header: GoHeader | None = parse_go_header(data, position)
            except ParseError:
                header = None
            if header is not None and header.inline:
                if inline >= limit:
                    result.truncated = True
                else:
                    inline += 1
                    try:
                        result.infos.append(_shift(parse_go_buildinfo(data, position), base))
                    except ParseError:
                        result.rejected.append(absolute)
            elif header is not None:
                if pointers >= limit:
                    result.truncated = True
                else:
                    pointers += 1
                    result.pointer_headers.append((absolute, header))
        position = find(data, GO_BUILDINFO_MAGIC, position + 1)
    return result


def find_go_buildinfo(data: bytes, base: int = 0, limit: int = 16) -> tuple[list[GoBuildInfo], int]:
    """Every decodable inline build info blob in ``data``; offsets are ``base``-relative.

    Returns ``(blobs, rejected)`` where ``rejected`` counts magic occurrences
    that could not be decoded inline (truncated, corrupt or the old format).
    Unlike :func:`scan_go` this does not require alignment.
    """
    found: list[GoBuildInfo] = []
    rejected = 0
    position = find(data, GO_BUILDINFO_MAGIC)
    while position >= 0 and len(found) + rejected < limit:
        try:
            info = parse_go_buildinfo(data, position)
        except ParseError:
            rejected += 1
        else:
            found.append(_shift(info, base))
        position = find(data, GO_BUILDINFO_MAGIC, position + 1)
    return found, rejected


def find_go_modinfo_sentinels(data: bytes, base: int = 0, limit: int = MAX_GO_BLOBS) -> list[GoBuildInfo]:
    """Module information framed by Go's sentinels, wherever it is stored.

    This recovers the modules of Go 1.12-1.17 binaries (and of any binary
    whose build information header was damaged) without resolving pointers.
    The returned infos have no toolchain version and ``source="modinfo"``.
    Every end sentinel is paired with the nearest start sentinel before it,
    so a stray start sentinel (with no end, or before the real one) does
    not hide the real module text.
    """
    return _find_go_modinfo_sentinels(data, base, limit)[0]


def _find_go_modinfo_sentinels(
    data: bytes, base: int = 0, limit: int = MAX_GO_BLOBS
) -> tuple[list[GoBuildInfo], bool]:
    """:func:`find_go_modinfo_sentinels` plus whether a limit stopped the search."""
    return _scan_go_modinfo_sentinels(data, base, limit)[:2]


def _scan_go_modinfo_sentinels(
    data: bytes, base: int = 0, limit: int = MAX_GO_BLOBS
) -> tuple[list[GoBuildInfo], bool, list[tuple[int, str]]]:
    """:func:`_find_go_modinfo_sentinels` plus ``(offset, reason)`` of each framed block that could not be decoded."""
    found: list[GoBuildInfo] = []
    rejected: list[tuple[int, str]] = []
    examined = 0
    previous_end = 0
    # No start sentinel begins in [previous_end, checked): the searches of earlier end sentinels ruled them out,
    # so every byte is searched about once however many end sentinels there are.
    checked = 0
    end = find(data, _MODINFO_END, 16)
    while end >= 0:
        if len(found) >= limit or examined >= MAX_MAGIC_CANDIDATES:
            return found, True, rejected
        examined += 1
        # The nearest start sentinel that ends before this end sentinel and frames at most MAX_GO_STRING bytes.
        low = max(previous_end, end - MAX_GO_STRING - 16, checked)
        position = data.rfind(_MODINFO_START, low, end)
        if position < 0:
            checked = max(checked, end - 15)
            end = find(data, _MODINFO_END, end + 1)
            continue
        raw = data[position : end + 16]
        try:
            main, deps, settings, dropped, skipped = _parse_modinfo(raw)
        except ParseError as exc:
            main, deps, settings, dropped, skipped = None, (), (), 0, 0
            rejected.append((base + position, str(exc)))
        if main is not None or deps:
            found.append(
                GoBuildInfo(
                    offset=base + position,
                    length=len(raw),
                    go_version=None,
                    raw_go_version="",
                    main=main,
                    deps=deps,
                    settings=settings,
                    modinfo_offset=base + position,
                    source="modinfo",
                    dropped_settings=dropped,
                    skipped_lines=skipped,
                )
            )
        previous_end = end + 16
        end = find(data, _MODINFO_END, previous_end + 16)
    return found, False, rejected


def _read_exact(read: Callable[[int, int], object], address: int, size: int, what: str) -> bytes:
    try:
        raw = read(address, size)
    except Exception as exc:  # host reader failure: the pointer cannot be followed
        raise ParseError(f"{what} at {address:#x} could not be read ({type(exc).__name__})") from None
    if not isinstance(raw, (bytes, bytearray, memoryview)) or len(raw) != size:
        raise ParseError(f"{what} at {address:#x} is not readable")
    return bytes(raw)


def _read_go_string_header(
    read: Callable[[int, int], object], address: int, header: GoHeader, what: str, limit: int = MAX_GO_STRING
) -> tuple[int, bytes]:
    """Follow the Go string header ``{data, len}`` at ``address``; a ``len`` above ``limit`` is never read."""
    size = header.pointer_size
    raw = _read_exact(read, address, 2 * size, f"{what} string header")
    order = "big" if header.big_endian else "little"
    pointer = int.from_bytes(raw[:size], order)
    length = int.from_bytes(raw[size:], order)
    if length > limit:
        raise ParseError(f"{what} length {length} exceeds {limit}")
    if length == 0:
        return pointer, b""
    return pointer, _read_exact(read, pointer, length, what)


def resolve_pointer_buildinfo(
    offset: int, header: GoHeader, read: Callable[[int, int], object]
) -> GoBuildInfo:
    """Follow the two pointers of a pre-1.18 header with ``read(address, size)``.

    The pointers are virtual addresses of ``runtime.buildVersion`` and
    ``runtime.modinfo`` (Go string headers ``{data, len}``). ``read`` must
    return exactly ``size`` bytes or something else for unreadable memory;
    every failure raises :class:`ParseError`.
    """
    if header.inline:
        raise ParseError("the header uses the inline format; decode it with parse_go_buildinfo")
    _pointer, raw_version = _read_go_string_header(read, header.version_pointer, header, "Go version", MAX_GO_VERSION)
    version_text = _decode(raw_version, "Go version")
    modinfo_pointer, modinfo = _read_go_string_header(read, header.modinfo_pointer, header, "module information")
    main, deps, settings, dropped, skipped = _parse_modinfo(modinfo)
    return GoBuildInfo(
        offset=offset,
        length=GO_HEADER_SIZE,
        go_version=_go_version(version_text),
        raw_go_version=version_text,
        main=main,
        deps=deps,
        settings=settings,
        modinfo_offset=modinfo_pointer if modinfo else None,
        source="pointer",
        dropped_settings=dropped,
        skipped_lines=skipped,
    )


def format_modinfo(
    main_path: str,
    main_version: str = "(devel)",
    deps: tuple[tuple[str, str], ...] | list[tuple[str, str]] = (),
    settings: tuple[tuple[str, str], ...] | list[tuple[str, str]] = (),
) -> str:
    """Module information text in the format the Go linker embeds."""
    lines = [f"path\t{main_path}", f"mod\t{main_path}\t{main_version}\t"]
    for path, version in deps:
        lines.append(f"dep\t{path}\t{version}\th1:")
    for key, value in settings:
        lines.append(f"build\t{key}={value}")
    return "\n".join(lines) + "\n"


def build_go_buildinfo(
    go_version: str,
    modinfo: str,
    *,
    pointer_size: int = 8,
    big_endian: bool = False,
    wrap: bool = True,
) -> bytes:
    """Encode a Go 1.18+ build information blob (the inverse of :func:`parse_go_buildinfo`)."""
    if pointer_size not in (4, 8):
        raise ParseError("pointer size must be 4 or 8")
    flags = GO_FLAG_INLINE | (GO_FLAG_BIG_ENDIAN if big_endian else 0)
    header = GO_BUILDINFO_MAGIC + bytes([pointer_size, flags])
    header += bytes(GO_HEADER_SIZE - len(header))
    version = go_version.encode("utf-8")
    mod = modinfo.encode("utf-8")
    if wrap and mod:
        mod = _MODINFO_START + mod + _MODINFO_END
    return header + encode_uvarint(len(version)) + version + encode_uvarint(len(mod)) + mod


def build_go_pointer_header(
    version_pointer: int, modinfo_pointer: int, *, pointer_size: int = 8, big_endian: bool = False
) -> bytes:
    """Encode a pre-1.18 (pointer format) header (the inverse of :func:`parse_go_header`)."""
    if pointer_size not in (4, 8):
        raise ParseError("pointer size must be 4 or 8")
    order = "big" if big_endian else "little"
    try:
        pointers = version_pointer.to_bytes(pointer_size, order) + modinfo_pointer.to_bytes(pointer_size, order)
    except (OverflowError, AttributeError):
        raise ParseError("pointers must be non-negative ints that fit the pointer size") from None
    header = GO_BUILDINFO_MAGIC + bytes([pointer_size, GO_FLAG_BIG_ENDIAN if big_endian else 0]) + pointers
    return header + bytes(GO_HEADER_SIZE - len(header))


def _record(seen: dict, key: tuple, match: re.Match[bytes], extra: tuple = ()) -> None:
    """Count one occurrence: ``[start, length, text, count, offsets, *extra]`` per key."""
    entry = seen.get(key)
    if entry is None:
        seen[key] = [match.start(), match.end() - match.start(), plain_text(match.group(0), 200), 1, [match.start()], *extra]
    else:
        entry[3] += 1
        if len(entry[4]) < MAX_OCCURRENCES:
            entry[4].append(match.start())


def find_rust_crates(
    data: bytes,
    base: int = 0,
    limit: int = MAX_RUST_MATCHES,
    *,
    should_cancel: Callable[[], bool] | None = None,
) -> tuple[list[RustCrate], bool]:
    """Crates named by Cargo registry, git-checkout and vendor paths in ``data``.

    Each ``(name, version, source)`` is reported once, at its first
    occurrence, with the number of occurrences. Registry versions may carry
    SemVer build metadata (``wasi-0.11.0+wasi-snapshot-preview1``); git
    checkouts report the revision; vendored crates have a version only when
    the directory carries one. Returns ``(crates, truncated)``; ``truncated``
    is true when more than ``limit`` path matches were seen in one kind.
    When ``should_cancel()`` becomes true the search stops early (the
    caller asks it again to tell a partial result from a complete one).
    """
    seen: dict[tuple[str, str | None, str], list] = {}
    truncated = False
    for regex, source, marker in (
        (_CRATE_RE, "registry", b"registry"),
        (_GIT_RE, "git", b"checkouts"),
        (_VENDOR_RE, "vendored", b"vendor"),
    ):
        if find(data, marker) < 0:  # cheap test: these regexes cannot match without their literal part
            continue
        matches = 0
        for match in finditer(regex, data, REGEX_REACH, _regex_window(), should_cancel):
            matches += 1
            if matches > limit:
                truncated = True
                break
            name = match.group(1).decode("ascii")
            revision = ""
            if source == "git":
                revision = match.group(2).decode("ascii")
                version = revision  # a git checkout is identified by its revision
            else:
                raw = match.group(2)
                version = normalize_version(raw.decode("ascii")) if raw is not None else None
                if source == "registry" and version is None:
                    continue
            _record(seen, (name, version, source), match, (revision,))
    crates = [
        RustCrate(
            name=name,
            version=version,
            offset=base + entry[0],
            length=entry[1],
            path_text=entry[2],
            count=entry[3],
            source=source,
            revision=entry[5],
            offsets=tuple(base + offset for offset in entry[4]),
        )
        for (name, version, source), entry in seen.items()
    ]
    crates.sort(key=lambda crate: (crate.offset, crate.name, crate.version or ""))
    return crates, truncated


def find_rustc_commits(
    data: bytes,
    base: int = 0,
    limit: int = MAX_RUST_MATCHES,
    *,
    should_cancel: Callable[[], bool] | None = None,
) -> list[RustCommit]:
    """Commits of the Rust toolchain named by ``/rustc/<40 hex>/library/`` paths (see :func:`find_rust_crates`)."""
    return _find_rustc_commits(data, base, limit, should_cancel=should_cancel)[0]


def _find_rustc_commits(
    data: bytes,
    base: int = 0,
    limit: int = MAX_RUST_MATCHES,
    *,
    should_cancel: Callable[[], bool] | None = None,
) -> tuple[list[RustCommit], bool]:
    """:func:`find_rustc_commits` plus whether more than ``limit`` path matches were seen."""
    seen: dict[tuple[str], list] = {}
    truncated = False
    if find(data, b"rustc") < 0:
        return [], False
    for index, match in enumerate(finditer(_RUSTC_RE, data, REGEX_REACH, _regex_window(), should_cancel)):
        if index >= limit:
            truncated = True
            break
        _record(seen, (match.group(1).decode("ascii"),), match)
    commits = [
        RustCommit(
            commit=key[0],
            offset=base + entry[0],
            length=entry[1],
            count=entry[3],
            offsets=tuple(base + offset for offset in entry[4]),
        )
        for key, entry in seen.items()
    ]
    commits.sort(key=lambda commit: (commit.offset, commit.commit))
    return commits, truncated


def sqlite_tarball_version(number: str) -> str | None:
    """``3420000`` (the number in ``sqlite-autoconf-3420000``) as ``3.42.0``."""
    if len(number) != 7 or not number.isdigit():
        return None
    major, minor, patch, extra = int(number[0]), int(number[1:3]), int(number[3:5]), int(number[5:7])
    text = f"{major}.{minor}.{patch}" + (f".{extra}" if extra else "")
    return normalize_version(text)


_PACKAGE_CACHE_MARKERS = (
    b"registry/src/",
    b"registry\\src\\",
    b"checkouts/",
    b"checkouts\\",
    b"/vendor/",
    b"\\vendor\\",
    b"/pkg/mod/",
    b"\\pkg\\mod\\",
    b"node_modules",
    b"site-packages",
)


def _in_package_cache(data: bytes, start: int) -> bool:
    """True when the path component at ``start`` lies in a Cargo, Go, npm or Python package directory.

    Packages of other ecosystems reuse C library names (the Rust crate
    ``bzip2-0.6.1`` is a binding, not bzip2 0.6.1), so such directories do
    not name a C library version.
    """
    window = data[max(0, start - 240) : start]
    cut = window.rfind(b"\x00")
    if cut >= 0:
        window = window[cut + 1 :]
    return any(marker in window for marker in _PACKAGE_CACHE_MARKERS)


def find_source_paths(
    data: bytes,
    names: Mapping[str, object] | frozenset[str] | set[str],
    base: int = 0,
    limit: int = MAX_PATH_MATCHES,
    *,
    should_cancel: Callable[[], bool] | None = None,
) -> tuple[list[PathVersion], bool]:
    """Library versions named by source paths, for the lower-case path ``names`` given.

    Recognised layouts: ``.../<name>-<version>/...`` (tarballs, Debian and
    Yocto build trees), vcpkg ``buildtrees/<port>/src/<version>-<hash>``,
    Conan ``.conan/data/<pkg>/<version>/``, Nix
    ``/nix/store/<hash>-<name>-<version>/`` and SQLite's
    ``sqlite-autoconf-3XXYYZZ``. Each ``(name, version)`` is reported once,
    at its first occurrence. Returns ``(paths, truncated)``. ``should_cancel``
    works as in :func:`find_rust_crates`.
    """
    if not names:
        return [], False
    seen: dict[tuple[str, str], PathVersion] = {}
    truncated = False
    for regex, layout in (
        (_GENERIC_PATH_RE, "directory"),
        (_VCPKG_RE, "vcpkg"),
        (_CONAN_RE, "conan"),
        (_NIX_RE, "nix"),
        (_SQLITE_PATH_RE, "sqlite"),
    ):
        matches = 0
        for match in finditer(regex, data, REGEX_REACH, _regex_window(), should_cancel):
            matches += 1
            if matches > limit:
                truncated = True
                break
            name = "sqlite" if layout == "sqlite" else match.group(1).decode("ascii").lower()
            if name not in names:
                continue
            if layout == "directory" and _in_package_cache(data, match.start()):
                continue
            raw = match.group(2).decode("ascii")
            version = sqlite_tarball_version(raw) if layout == "sqlite" else normalize_version(raw)
            if version is None:
                continue
            key = (name, version)
            if key in seen and seen[key].offset <= base + match.start():
                continue
            seen[key] = PathVersion(
                name=name,
                version=version,
                offset=base + match.start(),
                length=match.end() - match.start(),
                text=plain_text(match.group(0), 200),
                layout=layout,
            )
    found = sorted(seen.values(), key=lambda item: (item.offset, item.name, item.version))
    return found, truncated


def _c_string(raw: bytes) -> str | None:
    text, nul, _padding = raw.partition(b"\x00")
    if not nul:
        return None
    if not all(0x20 <= byte < 0x7F for byte in text):
        return None
    return text.decode("ascii")


def find_esp_app_descs(data: bytes, base: int = 0, limit: int = MAX_ESP_DESCS) -> list[EspAppDesc]:
    """ESP-IDF application descriptors (``esp_app_desc_t``) in ``data``.

    Layout: magic word, secure version, two reserved words, ``version[32]``,
    ``project_name[32]``, ``time[16]``, ``date[16]``, ``idf_ver[32]``. Every
    text field must be a NUL-terminated printable string and ``idf_ver`` must
    look like an IDF version, so random occurrences of the magic are ignored.
    At most :data:`MAX_MAGIC_CANDIDATES` occurrences of the magic are examined.
    """
    return _find_esp_app_descs(data, base, limit)[0]


def _find_esp_app_descs(data: bytes, base: int = 0, limit: int = MAX_ESP_DESCS) -> tuple[list[EspAppDesc], bool]:
    """:func:`find_esp_app_descs` plus whether a limit stopped the search."""
    found: list[EspAppDesc] = []
    examined = 0
    position = find(data, ESP_APP_DESC_MAGIC)
    while position >= 0:
        if len(found) >= limit or examined >= MAX_MAGIC_CANDIDATES:
            return found, True
        examined += 1
        if position + 144 <= len(data) and (base + position) % 4 == 0:
            fields = []
            cursor = position + 16
            for size in (32, 32, 16, 16, 32):
                fields.append(_c_string(data[cursor : cursor + size]))
                cursor += size
            if all(item is not None for item in fields):
                app_version, project, _time, _date, raw_idf = (str(item) for item in fields)
                match = _ESP_IDF_VERSION_RE.fullmatch(raw_idf.encode("ascii"))
                version = normalize_version(match.group(1).decode("ascii")) if match else None
                if version is not None and project:
                    found.append(EspAppDesc(base + position, version, raw_idf, project, app_version))
        position = find(data, ESP_APP_DESC_MAGIC, position + 1)
    return found, False
