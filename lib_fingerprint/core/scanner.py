"""Signature scanner: finds version strings, characteristic strings, constants and symbols.

For every signature the scanner

* evaluates each version pattern near occurrences of its literal anchor
  (windows of at most :data:`MAX_ANCHOR_BACK` bytes before and
  :data:`MAX_MATCH_AFTER` bytes after the anchor),
* searches every error string (in the text runs found by
  :class:`~.textindex.TextIndex`, in ASCII and, if enabled, UTF-16) and every
  constant,
* matches symbol names given with :meth:`Scanner.add_symbols`, and reads
  versions from what version functions return
  (:meth:`Scanner.add_version_texts`, :meth:`Scanner.add_version_numbers`),
* turns SQLite source ids into releases and checks bare version strings
  against the build identifiers found (:mod:`.releases`),
* reads versions from source paths that name one of its ``path_names``,
* optionally decodes Go build information, Rust crate and toolchain paths and
  ESP-IDF application descriptors (:mod:`.extractors`),

and turns the evidence into a confidence with :func:`score`. Data can be fed
in several regions (for example the segments of a binary, plus file data no
segment maps); offsets in the results are ``base + offset`` of the region they
were found in, and hits that are found twice because regions overlap are
counted once. A region may use another address space than the report (for
example file offsets in a virtual-address report); its hits say so.

After the evaluation, a library that is a superset or fork of another
(``supersedes``) absorbs the other's match when that one has no version of
its own, a library whose strings a Go module or Rust crate port explains
(``ported_by``) is dropped, matches seen only through constants shared by
several libraries are reported once as an unattributed implementation, and
candidates that were not reported are counted in the scan notes.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from types import MappingProxyType

from .byteio import escape_bytes, plain_text, printable_span
from .errors import ParseError, SignatureError
from .extractors import (
    MAX_GO_BLOBS,
    MAX_GO_LINE,
    MAX_GO_MODULES,
    MAX_GO_SETTINGS,
    EspAppDesc,
    GoBuildInfo,
    GoHeader,
    GoModule,
    _find_esp_app_descs,
    _find_rustc_commits,
    _scan_go_modinfo_sentinels,
    find_rust_crates,
    find_source_paths,
    resolve_pointer_buildinfo,
    scan_go,
)
from .models import (
    ADDRESS_SPACES,
    ENCODINGS,
    MAX_DETAIL_KEY,
    MAX_DETAIL_VALUE,
    MAX_DETAILS,
    MAX_EVIDENCE,
    MAX_HITS,
    MAX_LIB_LENGTH,
    MAX_LOCATIONS,
    MAX_MATCHES,
    MAX_NOTES,
    MAX_TEXT_LENGTH,
    MAX_URL_TEMPLATE_LENGTH,
    MAX_VERSION_LENGTH,
    MAX_VERSIONS,
    Hit,
    LibMatch,
    LibSignature,
    Location,
    ScanStats,
    VersionPattern,
    clip_text,
    fill_template,
    normalize_version,
)
from .releases import consistent as release_consistent
from .releases import derive_version
from .symbols import RUST_STD_CRATES, SymbolMatcher, go_module_path, go_package, name_variants, rust_crate
from .textindex import RUN_MIN, SCAN_WINDOW, TextIndex, TextView, find_all, needle_words

__all__ = [
    "GO_MODULE_CONFIDENCE",
    "GO_PACKAGE_CONFIDENCE",
    "P_CONSTANT",
    "P_STRING",
    "P_SYMBOL",
    "P_VERSION",
    "P_WEAK_VERSION",
    "RUST_CRATE_CONFIDENCE",
    "RUST_SYMBOL_CONFIDENCE",
    "ScanOptions",
    "Scanner",
    "scan",
    "scan_regions",
    "score",
]

#: Probability-like weight of one non-weak version string (or identifier) match.
P_VERSION = 0.60
#: Weight of a weak version match (only counted for an otherwise detected library).
P_WEAK_VERSION = 0.10
#: Weight of each distinct characteristic (error) string.
P_STRING = 0.20
#: Weight of each distinct characteristic constant.
P_CONSTANT = 0.10
#: Weight of each distinct matching symbol.
P_SYMBOL = 0.20
#: Confidence given to modules listed in Go build information.
GO_MODULE_CONFIDENCE = 0.95
#: Confidence given to Go packages named only by function symbols.
GO_PACKAGE_CONFIDENCE = 0.70
#: Confidence given to crates named by Cargo source paths.
RUST_CRATE_CONFIDENCE = 0.90
#: Confidence given to crates named only by mangled symbols.
RUST_SYMBOL_CONFIDENCE = 0.70

MAX_ANCHOR_BACK = 64
MAX_MATCH_AFTER = 256
MAX_MATCH_EXTEND = 4096
MAX_SIGNATURES = 4096
MAX_LIMIT_NOTES = 64
MAX_SYMBOLS = 2_000_000
MAX_SYMBOLS_PER_SIGNATURE = 4096
MAX_GO_PACKAGES = 4096
MAX_RUST_SYMBOL_CRATES = 4096
MAX_GO_SETTINGS_SHOWN = 32
MAX_SHOWN_NAMES = 8
MAX_VERSION_TEXTS = 4096
MAX_VERSION_TEXT = 128
#: Distinct Rust crates (name, version, source) recorded at most.
MAX_CRATES = 4096
#: Distinct Rust toolchain commits recorded at most (a binary normally names one).
MAX_COMMITS = 64
#: Start positions a version pattern is tried on per regex call of a merged anchor window, and how
#: many window start positions are searched between two cancellation polls. A pattern that starts
#: with an unbounded repeat costs up to (piece + MAX_MATCH_EXTEND) steps per start, so small pieces
#: keep each call (which holds the GIL) short and let cancellation be polled between them.
PATTERN_PIECE = 8192
#: Pre-1.18 Go build info headers kept per scanner (resolving one reads up to about 1 MiB).
MAX_GO_POINTER_HEADERS = MAX_GO_BLOBS
#: Decoded Go build info blobs, and separately sentinel-framed module texts, kept per scanner.
MAX_GO_INFOS = 4 * MAX_GO_BLOBS
#: Longest package URL a match may carry (what :class:`~.models.LibMatch` accepts).
MAX_PURL_LENGTH = MAX_URL_TEMPLATE_LENGTH + MAX_VERSION_LENGTH * 3
#: Confidence of a library whose strings may come from a Go or Rust port is multiplied by this.
PORT_DEMOTION = 0.5
_COUNT_CAP = 32
_PRIMARY = ""
# Whitespace and NUL trimmed from the context shown for a version match.
_STRIP = b" \t\r\n\x0b\x0c\x00"
_SPACE_LABEL = MappingProxyType({"": "", "file": "file offset ", "virtual": "address "})
# Text a version function returns: a dotted version, optionally followed by a description.
_DOTTED_TEXT_RE = re.compile(
    r"v?(\d{1,4}(?:\.\d{1,4}){1,3}(?:[-+~][0-9A-Za-z][0-9A-Za-z.+~-]{0,40})?)(?:[ ,(][\x20-\x7e]{0,100})?"
)
# A packed decimal version: MAJOR, two digits of MINOR and two of PATCH ("21304" is 2.13.4).
_PACKED_TEXT_RE = re.compile(r"([1-9])(\d\d)(\d\d)(?:[^0-9][\x20-\x7e]{0,100})?")

Key = tuple[str, int]


def _int_in(value: object, low: int, high: int, what: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ParseError(f"{what} must be an int in [{low}, {high}], got {value!r}")
    return value


@dataclass(frozen=True)
class ScanOptions:
    """Tunables of a scan (all bounded; invalid values raise :class:`ParseError`)."""

    #: Matches below this confidence are dropped (constant-only matches are exempt when reported).
    min_confidence: float = 0.0
    #: Distinct error strings (by weight) needed to report a library without a version string.
    min_string_hits: int = 2
    #: Also report libraries seen only through constants.
    constants_alone: bool = False
    #: Occurrences recorded per string or constant.
    max_hits_per_item: int = 8
    #: Matches recorded per version pattern.
    max_version_hits: int = 64
    #: Anchor occurrences examined per version pattern and region.
    max_anchor_candidates: int = 250_000
    #: Decode Go build information.
    go_buildinfo: bool = True
    #: Report crates named by Rust source paths and the toolchain commit.
    rust_crates: bool = True
    #: Distinct matching symbols needed to report a library by its symbols alone.
    min_symbol_hits: int = 3
    #: Text encodings searched for signatures that do not choose their own.
    encodings: tuple[str, ...] = ("ascii", "utf16le")
    #: Read library versions from source paths (``zlib-1.2.13/``, vcpkg, Conan, Nix).
    source_paths: bool = True
    #: Derive Go packages and Rust crates from symbol names when nothing better is known.
    symbol_modules: bool = True

    def __post_init__(self) -> None:
        confidence = self.min_confidence
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0.0 <= confidence <= 1.0:
            raise ParseError(f"min_confidence must be a number in [0, 1], got {confidence!r}")
        _int_in(self.min_string_hits, 1, 64, "min_string_hits")
        _int_in(self.max_hits_per_item, 1, 1024, "max_hits_per_item")
        _int_in(self.max_version_hits, 1, 4096, "max_version_hits")
        _int_in(self.max_anchor_candidates, 1, 10_000_000, "max_anchor_candidates")
        _int_in(self.min_symbol_hits, 1, 64, "min_symbol_hits")
        for name in ("constants_alone", "go_buildinfo", "rust_crates", "source_paths", "symbol_modules"):
            if type(getattr(self, name)) is not bool:
                raise ParseError(f"{name} must be a bool")
        encodings = self.encodings
        if isinstance(encodings, list):
            encodings = tuple(encodings)
        if (
            not isinstance(encodings, tuple)
            or not encodings
            or len(set(encodings)) != len(encodings)
            or not all(item in ENCODINGS for item in encodings)
        ):
            raise ParseError(f"encodings must be a non-empty tuple of distinct values from {ENCODINGS}")
        object.__setattr__(self, "encodings", encodings)
        object.__setattr__(self, "min_confidence", float(confidence))


def score(
    *, strong: bool, weak: bool, strings: float, constants: float, weight: float = 1.0, symbols: float = 0
) -> float:
    """Confidence in [0, 1] from the kinds of evidence found.

    The evidence items are combined like independent probabilities
    (``1 - prod(1 - p)``) with :data:`P_VERSION` (or :data:`P_WEAK_VERSION`),
    :data:`P_STRING` per distinct string, :data:`P_CONSTANT` per distinct
    constant and :data:`P_SYMBOL` per distinct symbol, then multiplied by the
    signature's ``weight``. ``strings`` and ``constants`` may be weighted
    sums (an item of weight 2 counts like two). The result is rounded to four
    decimals so it is stable across platforms.
    """
    miss = 1.0
    if strong:
        miss *= 1.0 - P_VERSION
    elif weak:
        miss *= 1.0 - P_WEAK_VERSION
    miss *= (1.0 - P_STRING) ** max(0.0, min(float(strings), _COUNT_CAP))
    miss *= (1.0 - P_CONSTANT) ** max(0.0, min(float(constants), _COUNT_CAP))
    miss *= (1.0 - P_SYMBOL) ** max(0.0, min(float(symbols), _COUNT_CAP))
    return round(min(1.0, max(0.0, (1.0 - miss) * float(weight))), 4)


def _as_bytes(data: object) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise ParseError(f"data must be bytes, not {type(data).__name__}")


def _find_all(data: bytes, needle: bytes, cap: int) -> list[int]:
    """Offsets of up to ``cap`` occurrences of ``needle`` (searched window by window, see :mod:`.textindex`)."""
    return find_all(data, needle, cap)


def _pattern_piece() -> int:
    """:data:`PATTERN_PIECE`, or the smaller :data:`~.textindex.SCAN_WINDOW` (both read at call time)."""
    return min(PATTERN_PIECE, SCAN_WINDOW)


def _window_matches(
    regex: re.Pattern[bytes],
    haystack: bytes,
    low: int,
    high: int,
    should_cancel: Callable[[], bool] | None = None,
) -> Iterator[re.Match[bytes]]:
    """The non-empty matches of ``regex.finditer(haystack, low, high)``, from calls of bounded size.

    Overlapping anchor windows are merged, so dense anchors can make one
    window span a whole region. It is searched in pieces of
    :func:`_pattern_piece` start positions: each call also sees
    :data:`MAX_MATCH_EXTEND` bytes past its piece (never past ``high``) and
    keeps the matches that start in the piece, and the next piece starts
    where the last of them ended. That is exactly one call over the window
    as long as no match (or failed attempt) needs more than
    :data:`MAX_MATCH_EXTEND` bytes; a longer match is cut at the end of its
    call. Before every piece after the first, ``should_cancel()`` is asked
    and a true answer ends the iteration.
    """
    step = _pattern_piece()
    position = low
    while position < high:
        if position > low and should_cancel is not None and should_cancel():
            return
        piece_high = min(high, position + step)
        end = piece_high + MAX_MATCH_EXTEND
        if end >= high:
            for match in regex.finditer(haystack, position, high):
                if match.end() > match.start():
                    yield match
            return
        resume = piece_high
        for match in regex.finditer(haystack, position, end):
            start = match.start()
            if start >= piece_high:
                break
            resume = max(resume, match.end())
            if match.end() > start:
                yield match
        position = resume


def _quote(raw: bytes) -> str:
    return '"' + escape_bytes(raw, 160) + '"'


def _plural(count: int, at_least: bool = False) -> str:
    """`` (+N more)`` for ``count`` occurrences; ``at_least`` when a cap dropped others (the count is a lower bound)."""
    if count <= 1:
        return ""
    return f" (+at least {count - 1} more)" if at_least else f" (+{count - 1} more)"


def _clip(text: str, limit: int) -> str:
    """``text`` shortened to at most ``limit`` characters (marked with ``...``)."""
    return clip_text(text, limit)


def _safe_text(text: str, limit: int) -> str:
    return escape_bytes(text.encode("utf-8", "replace"), limit)


_ENCODING_NOTE = MappingProxyType({"ascii": "", "utf16le": " (UTF-16LE)", "utf16be": " (UTF-16BE)"})


_OTHER_UTF16 = MappingProxyType({"utf16le": "utf16be", "utf16be": "utf16le"})


def _utf16_twin(key: Key, encoding: str) -> Key | None:
    """Where the other UTF-16 byte order reads the same characters as a ``encoding`` hit at ``key``.

    Text of one byte order read from its second byte is valid text of the
    other order: the UTF-16LE characters at offset ``o`` are the UTF-16BE
    characters at ``o - 1``. ``None`` for a hit that is not UTF-16.
    """
    if encoding == "utf16le":
        return (key[0], key[1] - 1) if key[1] else None
    if encoding == "utf16be":
        return (key[0], key[1] + 1)
    return None


def _hit_encoding(encoding: str) -> str:
    return "" if encoding == "ascii" else encoding


def _terminated(buffer: bytes, offset: int, length: int, encoding: str) -> bool:
    """True when the text at ``offset`` is followed by a NUL character (or the end of the region)."""
    if encoding == "ascii":
        end = offset + length
        return end >= len(buffer) or buffer[end] == 0
    end = offset + 2 * length
    return end >= len(buffer) or buffer[end : end + 2] == b"\x00\x00"


def _at_end(buffer: bytes, offset: int, length: int, encoding: str) -> bool:
    """True when the text at ``offset`` ends the buffer (where :func:`_terminated` assumes a NUL)."""
    return offset + (length if encoding == "ascii" else 2 * length) >= len(buffer)


class _Compiled:
    __slots__ = ("sig", "patterns", "strings", "terminated", "constants", "encodings", "paths")

    def __init__(self, sig: LibSignature, default_encodings: tuple[str, ...]) -> None:
        self.sig = sig
        self.patterns: tuple[tuple[VersionPattern, re.Pattern[bytes], bytes], ...] = tuple(
            (pattern, pattern.compile(), pattern.effective_anchor.encode("ascii")) for pattern in sig.version_patterns
        )
        self.strings = tuple(text.encode("ascii") for text in sig.error_strings)
        terminated = set(sig.terminated_strings)
        self.terminated = tuple(text in terminated for text in sig.error_strings)
        self.constants = sig.constants
        self.encodings = sig.encodings or default_encodings
        self.paths = frozenset(sig.path_names)


class _State:
    __slots__ = ("versions", "strings", "constants", "symbols", "paths", "version_texts", "capped")

    def __init__(self, sig: LibSignature) -> None:
        self.versions: list[dict[Key, tuple[int, str, str, str]]] = [{} for _ in sig.version_patterns]
        self.strings: list[dict[Key, str]] = [{} for _ in sig.error_strings]
        self.constants: list[set[Key]] = [set() for _ in sig.constants]
        self.symbols: dict[Key, str] = {}
        self.paths: dict[Key, tuple[int, str, str]] = {}
        #: ``(symbol, shown value)`` read from version symbols, by ``(symbol address, version)``.
        self.version_texts: dict[tuple[Key, str], tuple[str, str]] = {}
        #: Stores whose cap dropped evidence: ``("string", i)``, ``("constant", i)``, ``("version", i)``,
        #: ``"paths"``, ``"version_texts"`` or ``"symbols"``.
        self.capped: set[object] = set()


@dataclass
class _Evidence:
    """Evidence lines with the locations of the addresses written in them."""

    lines: list[str] = field(default_factory=list)
    locations: list[Location] = field(default_factory=list)

    def add(self, before: str, key: Key | None = None, after: str = "") -> None:
        if len(self.lines) >= MAX_EVIDENCE:
            return
        if key is None:
            self.lines.append(_clip(before + after, MAX_TEXT_LENGTH))
            return
        space, offset = key
        label = _SPACE_LABEL[space]
        address = f"{offset:#x}"
        start = len(before) + len(label)
        line = _clip(before + label + address + after, MAX_TEXT_LENGTH)
        if line[start : start + len(address)] == address and len(self.locations) < MAX_LOCATIONS:
            self.locations.append(Location(len(self.lines), start, start + len(address), offset, space))
        self.lines.append(line)


@dataclass
class _Candidate:
    """A library match before the cross-signature steps, with how it was detected."""

    match: LibMatch
    sig: LibSignature
    own_version: bool
    constant_only: bool
    constants: frozenset[bytes]
    #: The library's own symbols matched (not a port's).
    by_symbols: bool = False


def _details(pairs: Iterable[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    """Detail pairs, clipped; keys must be printable ASCII, values keep their text (control characters become ``?``)."""
    out = []
    for key, value in pairs:
        if len(out) >= MAX_DETAILS:
            break
        key = escape_bytes(key.encode("utf-8", "replace"), MAX_DETAIL_KEY)
        out.append((_clip(key, MAX_DETAIL_KEY), _clip(_plain(value), MAX_DETAIL_VALUE)))
    return tuple(out)


_HIDDEN_CATEGORIES = frozenset({"Cf", "Zl", "Zp"})


def _plain(text: str) -> str:
    """``text`` unchanged except that control characters become ``?``.

    Bidirectional controls, zero-width and other format characters and line
    or paragraph separators count as control characters: they could reorder
    or hide text in a report.
    """
    return "".join(
        "?"
        if ord(ch) < 0x20
        or 0x7F <= ord(ch) < 0xA0
        or (ord(ch) > 0x7F and unicodedata.category(ch) in _HIDDEN_CATEGORIES)
        else ch
        for ch in text
    )


def _go_purl(path: str, version: str | None) -> str:
    """Package URL of a Go module, or ``""`` when the path cannot give a valid one."""
    if not path or not all(0x21 <= ord(ch) < 0x7F for ch in path) or len(path) > 200:
        return ""
    template = "pkg:golang/" + "/".join(fill_template("pkg:x/{version}", part)[6:] for part in path.split("/"))
    if version:
        template += "@" + fill_template("pkg:x/{version}", version)[6:]
    # Percent-encoding can triple the length; a match accepts at most MAX_PURL_LENGTH characters.
    return template if len(template) <= MAX_PURL_LENGTH else ""


def _cargo_purl(name: str, version: str | None) -> str:
    """Package URL of a Rust crate, or ``""`` when it would be too long."""
    purl = "pkg:cargo/" + name
    if version:
        purl += "@" + fill_template("pkg:x/{version}", version)[6:]
    return purl if len(purl) <= MAX_PURL_LENGTH else ""


def _module_name(text: str) -> str:
    """The match name of a Go module path (escaped and clipped), never blank."""
    name = _clip(_safe_text(text, 240), MAX_LIB_LENGTH)
    return name if name.strip() else "(unnamed Go module)"


class Scanner:
    """Incremental scanner; feed regions (and symbols), then read :meth:`results` and :attr:`stats`."""

    def __init__(
        self,
        signatures: Iterable[LibSignature],
        options: ScanOptions | None = None,
        *,
        address_space: str = "virtual",
    ) -> None:
        if options is None:
            options = ScanOptions()
        if not isinstance(options, ScanOptions):
            raise ParseError("options must be a ScanOptions object")
        if address_space not in ADDRESS_SPACES:
            raise ParseError(f"unknown address space {address_space!r}")
        compiled = []
        names: set[str] = set()
        for sig in signatures:
            if not isinstance(sig, LibSignature):
                raise SignatureError(f"signatures must be LibSignature objects, not {type(sig).__name__}")
            key = sig.name.casefold()
            if key in names:
                raise SignatureError(f"duplicate signature name {sig.name!r}")
            names.add(key)
            compiled.append(_Compiled(sig, options.encodings))
            if len(compiled) > MAX_SIGNATURES:
                raise SignatureError(f"more than {MAX_SIGNATURES} signatures")
        self._options = options
        self._space = address_space
        self._compiled = tuple(compiled)
        self._states = tuple(_State(item.sig) for item in self._compiled)
        self._want_le = any("utf16le" in item.encodings for item in self._compiled)
        self._want_be = any("utf16be" in item.encodings for item in self._compiled)
        self._want_esp = any(item.sig.extractor == "esp-app-desc" for item in self._compiled)
        path_names: dict[str, list[int]] = {}
        for index, item in enumerate(self._compiled):
            for name in item.paths:
                path_names.setdefault(name, []).append(index)
        self._path_names = path_names
        self._symbol_matcher = SymbolMatcher([item.sig for item in self._compiled])
        # name -> (signature index, how the symbol gives the version: "text", "packed" or a numeric format)
        version_symbols: dict[str, list[tuple[int, str]]] = {}
        for index, item in enumerate(self._compiled):
            for name in item.sig.version_symbols:
                version_symbols.setdefault(name, []).append((index, "text"))
            for name in item.sig.packed_version_symbols:
                version_symbols.setdefault(name, []).append((index, "packed"))
            for name in item.sig.numeric_version_symbols:
                version_symbols.setdefault(name, []).append((index, item.sig.numeric_version_format))
        self._version_symbols = version_symbols
        self._version_texts_seen = 0
        self._needle_words = needle_words(
            [needle for item in self._compiled for needle in item.strings]
            + [anchor for item in self._compiled for _pattern, _regex, anchor in item.patterns]
        )
        self._go: dict[Key, GoBuildInfo] = {}
        self._go_pointer: dict[Key, GoHeader] = {}
        self._go_resolved: dict[Key, GoBuildInfo] = {}
        self._go_unresolved: dict[Key, str] = {}
        self._go_modinfo: dict[Key, GoBuildInfo] = {}
        self._go_rejected: set[Key] = set()
        self._go_packages: dict[str, list] = {}
        # Distinct Go modules and Rust crates from symbols dropped by their caps (kept up to the cap again).
        self._go_packages_dropped: set[str] = set()
        self._rust_symbols_dropped: set[str] = set()
        # Sentinel-framed module information that could not be decoded: reason by key (bounded).
        self._go_modinfo_rejected: dict[Key, str] = {}
        self._go_modinfo_rejected_more = False
        self._crates: dict[tuple[str, str | None, str], list] = {}
        self._rust_symbols: dict[str, list] = {}
        self._commits: dict[str, list] = {}
        # (signature index, string index, key) of terminated strings seen only at the end of a buffer.
        self._provisional: set[tuple[int, int, Key]] = set()
        self._esp: dict[Key, EspAppDesc] = {}
        self._limited: set[str] = set()
        self._bytes = 0
        self._regions = 0
        self._symbols_seen = 0
        self._cancelled = False
        self._final: tuple[tuple[LibMatch, ...], tuple[str, ...]] | None = None

    @property
    def options(self) -> ScanOptions:
        return self._options

    @property
    def address_space(self) -> str:
        return self._space

    @property
    def stats(self) -> ScanStats:
        _matches, notes = self._finish()
        limited = sorted(self._limited)
        rejected = len(self._go_rejected - set(self._go))
        if rejected:
            limited.append(f"{rejected} Go build info header(s) could not be decoded")
        limited.extend(self._dropped_notes())
        if len(limited) > MAX_LIMIT_NOTES:
            hidden = len(limited) - (MAX_LIMIT_NOTES - 1)
            limited = limited[: MAX_LIMIT_NOTES - 1] + [f"too many limits to list: {hidden} more were reached"]
        return ScanStats(
            bytes_scanned=self._bytes,
            regions=self._regions,
            signatures=len(self._compiled),
            limited=tuple(limited),
            cancelled=self._cancelled,
            notes=notes[:MAX_NOTES],
        )

    def _dropped_notes(self) -> list[str]:
        """Limit notes whose counts are only known at the end (dropped modules, crates and Go module lines)."""
        notes = []
        rejected = self._go_modinfo_rejected
        if rejected:
            count = f"at least {len(rejected)}" if self._go_modinfo_rejected_more else str(len(rejected))
            first = _clip(rejected[min(rejected)], 120)
            notes.append(f"{count} sentinel-framed Go module information block(s) could not be decoded ({first})")
        # The decoded blocks as reported (a module-text copy of decoded build information counts once).
        infos = [info for _key, info in self._go_infos()]
        dropped = [info.dropped_settings for info in infos if info.dropped_settings]
        if dropped:
            notes.append(
                f"Go build info: only the first {MAX_GO_SETTINGS} build settings are kept "
                f"({len(dropped)} block(s), up to {max(dropped)} more in one)"
            )
        skipped = [info.skipped_lines for info in infos if info.skipped_lines]
        if skipped:
            notes.append(
                f"Go build info: lines longer than {MAX_GO_LINE} characters were skipped, so their modules are "
                f"not reported ({len(skipped)} block(s), up to {max(skipped)} line(s) in one)"
            )
        if self._go_packages_dropped:
            notes.append(
                f"Go packages from symbols: only the first {MAX_GO_PACKAGES} modules are reported "
                f"(at least {len(self._go_packages_dropped)} more)"
            )
        if self._rust_symbols_dropped:
            notes.append(
                f"Rust crates from symbols: only the first {MAX_RUST_SYMBOL_CRATES} crates are reported "
                f"(at least {len(self._rust_symbols_dropped)} more)"
            )
        return notes

    def _cap_reached(self, number: int, store: object, what: str) -> None:
        """Record that a per-signature cap dropped evidence of signature ``number`` (``what`` names the cap)."""
        self._states[number].capped.add(store)
        self._limited.add(f"{self._compiled[number].sig.name}: {what}")

    def mark_cancelled(self) -> None:
        """Record that the caller stopped the scan early."""
        self._cancelled = True

    def _key(self, space: str | None, offset: int) -> Key:
        return (_PRIMARY if space is None or space == self._space else space, offset)

    def _check_space(self, space: str | None) -> None:
        if space is not None and space not in ADDRESS_SPACES:
            raise ParseError(f"unknown address space {space!r}")

    # ------------------------------------------------------------------ feeding data

    def feed(
        self,
        data: bytes,
        base: int = 0,
        should_cancel: Callable[[], bool] | None = None,
        *,
        space: str | None = None,
        progress: Callable[[float], None] | None = None,
        new_bytes: int | None = None,
    ) -> bool:
        """Scan one region whose first byte lives at offset ``base`` of address space ``space``.

        ``space`` defaults to the scanner's address space. ``progress`` is
        called with the fraction of this region done. ``new_bytes`` is how
        many bytes of the region were not fed before (when regions overlap);
        it is what :attr:`stats` counts as scanned. Returns ``False`` (and
        stops early) when ``should_cancel()`` is true.
        """
        buffer = _as_bytes(data)
        if type(base) is not int or base < 0:
            raise ParseError(f"base must be a non-negative int, got {base!r}")
        self._check_space(space)
        if new_bytes is not None and (type(new_bytes) is not int or not 0 <= new_bytes <= len(buffer)):
            raise ParseError(f"new_bytes must be an int in [0, {len(buffer)}], got {new_bytes!r}")
        self._final = None
        index = TextIndex(buffer, wide=self._want_le, big_endian=self._want_be, words=self._needle_words)
        cap = self._options.max_hits_per_item
        positions: dict[tuple[bytes, str], list[int]] = {}
        total = len(self._compiled) + 1
        for number, (compiled, state) in enumerate(zip(self._compiled, self._states)):
            if should_cancel is not None and should_cancel():
                self._cancelled = True
                return False
            for encoding in compiled.encodings:
                for item, needle in enumerate(compiled.strings):
                    store = state.strings[item]
                    if len(store) >= cap and ("string", item) in state.capped:
                        continue
                    offsets = self._positions(index, buffer, needle, encoding, positions)
                    for offset in offsets:
                        key = self._key(space, base + offset)
                        if compiled.terminated[item]:
                            # The end of a buffer may be the end of a chunk, not of the region: such an
                            # occurrence is kept provisionally until an overlapping chunk shows what follows.
                            provisional = (number, item, key)
                            if _at_end(buffer, offset, len(needle), encoding):
                                if key not in store:
                                    self._provisional.add(provisional)
                            elif not _terminated(buffer, offset, len(needle), encoding):
                                if provisional in self._provisional:
                                    self._provisional.discard(provisional)
                                    store.pop(key, None)
                                continue
                            else:
                                self._provisional.discard(provisional)
                        twin = _utf16_twin(key, encoding)
                        if twin is not None and store.get(twin) == _OTHER_UTF16[encoding]:
                            # The same characters in both byte orders: keep the reading whose units are 2-aligned.
                            if key[1] % 2:
                                continue
                            del store[twin]
                        if key not in store and len(store) >= cap:
                            self._cap_reached(
                                number, ("string", item), f"only the first {cap} occurrences of string {item + 1} are recorded"
                            )
                            break
                        store.setdefault(key, encoding)
                    if compiled.terminated[item] and not store and len(offsets) >= 4 * cap:
                        # Only the first occurrences are checked for a NUL; a terminated one may lie beyond them.
                        self._limited.add(
                            f"{compiled.sig.name}: occurrence limit reached before a NUL-terminated occurrence of "
                            f"string {item + 1} was found"
                        )
                for item, (pattern, regex, anchor) in enumerate(compiled.patterns):
                    if pattern.encodings and encoding not in pattern.encodings:
                        continue
                    if not self._scan_pattern(
                        index, buffer, base, space, encoding, compiled.sig.name, item, regex, pattern, anchor,
                        state.versions[item], should_cancel, signature=number,
                    ):
                        self._cancelled = True
                        return False
            for item, needle in enumerate(compiled.constants):
                store_set = state.constants[item]
                for offset in self._positions(index, buffer, needle, "raw", positions):
                    key = self._key(space, base + offset)
                    if key in store_set:
                        continue
                    if len(store_set) >= cap:
                        self._cap_reached(
                            number, ("constant", item), f"only the first {cap} occurrences of constant {item + 1} are recorded"
                        )
                        break
                    store_set.add(key)
            if progress is not None and number % 16 == 15:
                progress((number + 1) / total)
        if not self._extract(index, buffer, base, space, should_cancel):
            self._cancelled = True
            return False
        if progress is not None:
            progress(1.0)
        self._bytes += len(buffer) if new_bytes is None else new_bytes
        self._regions += 1
        return True

    def _positions(
        self,
        index: TextIndex,
        buffer: bytes,
        needle: bytes,
        encoding: str,
        cache: dict[tuple[bytes, str], list[int]],
    ) -> list[int]:
        """Buffer offsets of up to ``4 * max_hits_per_item`` occurrences of ``needle``."""
        key = (needle, encoding)
        found = cache.get(key)
        if found is not None:
            return found
        limit = 4 * self._options.max_hits_per_item
        if encoding == "raw" or (encoding == "ascii" and len(needle) < RUN_MIN):
            found = _find_all(buffer, needle, limit)
        else:
            view = index.view(encoding)
            found = [view.to_offset(position) for position in view.find_all(needle, limit)]
        cache[key] = found
        return found

    def _scan_pattern(
        self,
        index: TextIndex,
        buffer: bytes,
        base: int,
        space: str | None,
        encoding: str,
        name: str,
        number: int,
        regex: re.Pattern[bytes],
        pattern: VersionPattern,
        anchor: bytes,
        store: dict[Key, tuple[int, str, str, str]],
        should_cancel: Callable[[], bool] | None = None,
        *,
        signature: int,
    ) -> bool:
        """Record the version matches of one pattern; ``False`` when ``should_cancel()`` stopped it."""
        cap = self._options.max_version_hits
        if len(store) >= cap and ("version", number) in self._states[signature].capped:
            return True
        stopped = False

        def poll() -> bool:
            nonlocal stopped
            stopped = bool(should_cancel())  # type: ignore[misc]
            return stopped

        limit = self._options.max_anchor_candidates
        view: TextView | None = None
        if encoding == "ascii":
            haystack = buffer
            if len(anchor) >= RUN_MIN:
                text_view = index.ascii
                anchors = [text_view.to_offset(p) for p in text_view.find_all(anchor, limit + 1)]
            else:
                anchors = _find_all(buffer, anchor, limit + 1)
        else:
            view = index.view(encoding)
            haystack = view.text
            anchors = view.find_all(anchor, limit + 1)
        if len(anchors) > limit:
            self._limited.add(f"{name}: anchor limit reached for version pattern {number + 1}")
            anchors = anchors[:limit]
        size = len(haystack)
        if pattern.near:
            # A bare version near a marker: the window reaches ``distance`` bytes (characters) both ways.
            back = pattern.distance if view is None else pattern.distance // 2
            after = len(anchor) + back
        else:
            back = MAX_ANCHOR_BACK
            after = len(anchor) + MAX_MATCH_AFTER
        windows: list[list[int]] = []
        for position in anchors:
            low = position - back if position > back else 0
            high = min(size, position + after)
            if windows and low <= windows[-1][1]:
                windows[-1][1] = max(windows[-1][1], high)
            else:
                windows.append([low, high])
        # Windows that do not merge are each shorter than a piece, so cancellation is also asked
        # between windows, once at least a piece of start positions was searched since the last ask.
        searched = 0
        for low, high in windows:
            if should_cancel is None:
                found = _window_matches(regex, haystack, low, high)
            else:
                if searched >= _pattern_piece():
                    searched = 0
                    if poll():
                        return False
                found = _window_matches(regex, haystack, low, high, poll)
            for match in found:
                start = match.start()
                if match.end() >= high and high < size:
                    longer = regex.match(haystack, start, min(size, start + MAX_MATCH_EXTEND))
                    if longer is not None:
                        match = longer
                value = pattern.version_from(match)
                if value is None:
                    continue
                offset = start if view is None else view.to_offset(start)
                key = self._key(space, base + offset)
                length = (match.end() - start) * (1 if view is None else 2)
                # A match cut off at the end of a chunk is replaced by the longer one the next
                # (overlapping) chunk finds at the same offset.
                if key in store and store[key][0] >= length:
                    continue
                twin = _utf16_twin(key, encoding)
                if twin is not None and twin in store and store[twin][3] == _OTHER_UTF16[encoding]:
                    # The same characters in both byte orders: keep the reading whose units are 2-aligned.
                    if key[1] % 2:
                        continue
                    del store[twin]
                if key not in store and len(store) >= cap:
                    self._cap_reached(
                        signature, ("version", number), f"only the first {cap} matches of version pattern {number + 1} are recorded"
                    )
                    return True
                ctx_low, ctx_high = printable_span(haystack, start, match.end())
                context = plain_text(haystack[ctx_low:ctx_high].strip(_STRIP), 160)
                store[key] = (length, value, context, encoding)
            if stopped:
                return False
            searched += high - low
        return True

    def _extract(
        self,
        index: TextIndex,
        buffer: bytes,
        base: int,
        space: str | None,
        should_cancel: Callable[[], bool] | None = None,
    ) -> bool:
        """Run the structured extractors; ``False`` when ``should_cancel()`` stopped them.

        On a buffer larger than :data:`~.textindex.SCAN_WINDOW` (where the
        extractors take noticeable time) ``should_cancel()`` is checked
        between them; a small buffer is finished without asking.
        """
        def cancelled() -> bool:
            return should_cancel is not None and len(buffer) > SCAN_WINDOW and bool(should_cancel())

        # The path extractors also ask between the windows of their searches (crafted text makes them slow);
        # once the answer is yes, their remaining searches stop without asking again.
        stopped = False

        def latched() -> bool:
            nonlocal stopped
            stopped = stopped or bool(should_cancel())  # type: ignore[misc]
            return stopped

        poll = latched if should_cancel is not None and len(buffer) > SCAN_WINDOW else None
        text = index.ascii
        options = self._options
        if options.go_buildinfo:
            found = scan_go(buffer, base)
            if found.truncated:
                self._limited.add("Go build info: magic occurrence limit reached")
            # Regions are scanned one by one, so these limits hold for the whole scan, not per region.
            for info in found.infos:
                key = self._key(space, info.offset)
                if key not in self._go and len(self._go) >= MAX_GO_INFOS:
                    self._limited.add(f"Go build info: only the first {MAX_GO_INFOS} blobs are decoded")
                    break
                self._go.setdefault(key, info)
            for offset, header in found.pointer_headers:
                key = self._key(space, offset)
                if key not in self._go_pointer and len(self._go_pointer) >= MAX_GO_POINTER_HEADERS:
                    self._limited.add(
                        f"Go build info: only the first {MAX_GO_POINTER_HEADERS} pre-1.18 headers are resolved"
                    )
                    break
                self._go_pointer.setdefault(key, header)
            self._go_rejected.update(self._key(space, offset) for offset in found.rejected)
            infos, truncated, failed = _scan_go_modinfo_sentinels(buffer, base)
            if truncated:
                self._limited.add("Go module information: sentinel limit reached")
            for offset, reason in failed:
                key = self._key(space, offset)
                if key in self._go_modinfo_rejected:
                    continue
                if len(self._go_modinfo_rejected) >= MAX_GO_INFOS:
                    self._go_modinfo_rejected_more = True
                    break
                self._go_modinfo_rejected[key] = reason
            for info in infos:
                key = self._key(space, info.offset)
                if key not in self._go_modinfo and len(self._go_modinfo) >= MAX_GO_INFOS:
                    self._limited.add(f"Go module information: only the first {MAX_GO_INFOS} blocks are decoded")
                    break
                self._go_modinfo.setdefault(key, info)
        if options.rust_crates:
            if cancelled():
                return False
            crates, truncated = find_rust_crates(text.text, should_cancel=poll)
            if cancelled():
                return False
            if truncated:
                self._limited.add("Rust crate paths: match limit reached")
            for crate in crates:
                key = self._key(space, base + text.to_offset(crate.offset))
                seen = {self._key(space, base + text.to_offset(offset)) for offset in crate.offsets}
                ident = (crate.name, crate.version, crate.source)
                entry = self._crates.get(ident)
                if entry is None:
                    if len(self._crates) >= MAX_CRATES:
                        self._limited.add(f"Rust crate paths: only the first {MAX_CRATES} distinct crates are reported")
                        continue
                    self._crates[ident] = [key, crate.length, crate.path_text, seen, crate.revision, crate.count]
                else:
                    _merge_occurrences(entry, key, crate.length, crate.path_text, seen, crate.count)
            commits, truncated = _find_rustc_commits(text.text, should_cancel=poll)
            if cancelled():
                return False
            if truncated:
                self._limited.add("Rust toolchain paths: match limit reached")
            for commit in commits:
                key = self._key(space, base + text.to_offset(commit.offset))
                seen = {self._key(space, base + text.to_offset(offset)) for offset in commit.offsets}
                entry = self._commits.get(commit.commit)
                if entry is None:
                    if len(self._commits) >= MAX_COMMITS:
                        self._limited.add(f"Rust toolchain: only the first {MAX_COMMITS} distinct commits are reported")
                        continue
                    self._commits[commit.commit] = [key, commit.length, f"/rustc/{commit.commit}/", seen, "", commit.count]
                else:
                    _merge_occurrences(entry, key, commit.length, entry[2], seen, commit.count)
        if options.source_paths and self._path_names:
            if cancelled():
                return False
            paths, truncated = find_source_paths(text.text, self._path_names, should_cancel=poll)
            if cancelled():
                return False
            if truncated:
                self._limited.add("source paths: match limit reached")
            for found_path in paths:
                key = self._key(space, base + text.to_offset(found_path.offset))
                for number in self._path_names[found_path.name]:
                    store = self._states[number].paths
                    old = store.get(key)
                    if old is None and len(store) >= options.max_version_hits:
                        self._cap_reached(
                            number, "paths", f"only the first {options.max_version_hits} source-path versions are recorded"
                        )
                        continue
                    if old is None or old[0] < found_path.length:  # a path cut off at a chunk end gets the full one
                        store[key] = (found_path.length, found_path.version, found_path.text)
        if self._want_esp:
            if cancelled():
                return False
            descs, truncated = _find_esp_app_descs(buffer, base)
            if truncated:
                self._limited.add("ESP-IDF application descriptors: magic occurrence limit reached")
            for desc in descs:
                self._esp.setdefault(self._key(space, desc.offset), desc)
        return True

    def add_symbols(self, symbols: Iterable[tuple[int, Sequence[str]]], *, space: str | None = "virtual") -> int:
        """Match symbols ``(address, names)`` (several names of one symbol, such as raw and full name).

        Symbol addresses are virtual addresses by default. Returns the number
        of symbols examined (at most :data:`MAX_SYMBOLS` per scanner).
        """
        self._check_space(space)
        self._final = None
        matcher = self._symbol_matcher
        go_wanted = self._options.symbol_modules and self._options.go_buildinfo
        rust_wanted = self._options.symbol_modules and self._options.rust_crates
        examined = 0
        for address, names in symbols:
            if self._symbols_seen >= MAX_SYMBOLS:
                self._limited.add(f"symbols: only the first {MAX_SYMBOLS} symbols were examined")
                break
            if type(address) is not int or address < 0:
                raise ParseError(f"symbol address must be a non-negative int, got {address!r}")
            if isinstance(names, str):
                names = (names,)
            self._symbols_seen += 1
            examined += 1
            key = self._key(space, address)
            for name in names:
                if not isinstance(name, str) or not name:
                    continue
                if matcher:
                    for number in matcher.match(name):
                        store = self._states[number].symbols
                        if len(store) < MAX_SYMBOLS_PER_SIGNATURE:
                            store.setdefault(key, name)
                        elif key not in store:
                            self._cap_reached(
                                number, "symbols", f"only the first {MAX_SYMBOLS_PER_SIGNATURE} matching symbols are recorded"
                            )
                if go_wanted:
                    package = go_package(name)
                    if package is not None:
                        module = go_module_path(package)
                        entry = self._go_packages.get(module)
                        if entry is None:
                            if len(self._go_packages) < MAX_GO_PACKAGES:
                                self._go_packages[module] = [key, name, 1, {package}]
                            elif len(self._go_packages_dropped) < MAX_GO_PACKAGES:
                                self._go_packages_dropped.add(module)
                        else:
                            entry[2] += 1
                            if len(entry[3]) < 64:
                                entry[3].add(package)
                            if key < entry[0]:
                                entry[0], entry[1] = key, name
                if rust_wanted:
                    crate = rust_crate(name)
                    if crate is not None and crate not in RUST_STD_CRATES:
                        entry = self._rust_symbols.get(crate)
                        if entry is None:
                            if len(self._rust_symbols) < MAX_RUST_SYMBOL_CRATES:
                                self._rust_symbols[crate] = [key, name, 1]
                            elif len(self._rust_symbols_dropped) < MAX_RUST_SYMBOL_CRATES:
                                self._rust_symbols_dropped.add(crate)
                        else:
                            entry[2] += 1
                            if key < entry[0]:
                                entry[0], entry[1] = key, name
        return examined

    @property
    def version_symbol_names(self) -> frozenset[str]:
        """Names of the functions and data symbols whose text is a library version (see :meth:`add_version_texts`)."""
        return frozenset(self._version_symbols)

    def match_version_symbol(self, names: Sequence[str] | str) -> str | None:
        """The version-symbol name that one of ``names`` (forms of one symbol's name) stands for, if any."""
        if isinstance(names, str):
            names = (names,)
        for name in names:
            for variant in name_variants(name):
                if variant in self._version_symbols:
                    return variant
        return None

    def returns_number(self, name: str) -> bool:
        """True when version symbol ``name`` (as :meth:`match_version_symbol` returns it) returns a number."""
        return any(kind not in ("text", "packed") for _index, kind in self._version_symbols.get(name, ()))

    def add_version_texts(self, items: Iterable[tuple[int, str, str]], *, space: str | None = "virtual") -> int:
        """Record version texts read from version symbols: ``(symbol address, symbol name, text)``.

        ``text`` is a string the function returns (or the data symbol holds).
        Texts that do not look like a version are ignored, so a host may pass
        every string a version function references. Returns the number of
        versions recorded (at most :data:`MAX_VERSION_TEXTS` per scanner).
        """
        self._check_space(space)
        self._final = None
        recorded = 0
        for address, symbol, text in items:
            if type(address) is not int or address < 0:
                raise ParseError(f"symbol address must be a non-negative int, got {address!r}")
            if not isinstance(symbol, str) or not isinstance(text, str):
                raise ParseError("version symbol names and texts must be strings")
            if self._version_texts_seen >= MAX_VERSION_TEXTS:
                self._limited.add(f"version symbols: only the first {MAX_VERSION_TEXTS} texts were examined")
                break
            self._version_texts_seen += 1
            name = self.match_version_symbol(symbol)
            if name is None or len(text) > MAX_VERSION_TEXT:
                continue
            key = self._key(space, address)
            for number, kind in self._version_symbols[name]:
                if kind == "text":
                    version = _dotted_version(text)
                elif kind == "packed":
                    version = _packed_version(text)
                else:
                    continue
                shown = '"' + plain_text(text.encode("ascii", "replace"), 80) + '"'
                recorded += self._record_version_text(number, key, version, name, shown)
        return recorded

    def add_version_numbers(self, items: Iterable[tuple[int, str, int]], *, space: str | None = "virtual") -> int:
        """Record numbers that numeric version functions return: ``(symbol address, symbol name, value)``.

        A host passes the constants a version function's code uses. Values
        that do not decode to a plausible version in the signature's
        ``numeric_version_format`` are ignored, and of several plausible
        constants of one function the largest is taken (the others are
        offsets or masks). Returns the number of versions recorded.
        """
        self._check_space(space)
        self._final = None
        best: dict[tuple[Key, str, int, str], int] = {}
        for address, symbol, value in items:
            if type(address) is not int or address < 0:
                raise ParseError(f"symbol address must be a non-negative int, got {address!r}")
            if not isinstance(symbol, str) or type(value) is not int:
                raise ParseError("version symbol names must be strings and values ints")
            if self._version_texts_seen >= MAX_VERSION_TEXTS:
                self._limited.add(f"version symbols: only the first {MAX_VERSION_TEXTS} texts were examined")
                break
            self._version_texts_seen += 1
            name = self.match_version_symbol(symbol)
            if name is None:
                continue
            key = self._key(space, address)
            for number, kind in self._version_symbols[name]:
                if kind in ("text", "packed") or _numeric_version(value, kind) is None:
                    continue
                slot = (key, name, number, kind)
                if value > best.get(slot, 0):
                    best[slot] = value
        recorded = 0
        for (key, name, number, kind), value in sorted(best.items()):
            shown = str(value) if kind == "decimal" else f"{value:#x}"
            recorded += self._record_version_text(number, key, _numeric_version(value, kind), name, shown)
        return recorded

    def _record_version_text(self, number: int, key: Key, version: str | None, name: str, text: str) -> int:
        if version is None:
            return 0
        store = self._states[number].version_texts
        if (key, version) in store:
            return 0
        if len(store) >= self._options.max_version_hits:
            self._cap_reached(
                number, "version_texts", f"only the first {self._options.max_version_hits} version-symbol texts are recorded"
            )
            return 0
        store[(key, version)] = (name, text)
        return 1

    def go_pointer_headers(self) -> list[tuple[str, int]]:
        """``(space, offset)`` of pre-1.18 Go headers that still need :meth:`resolve_go_pointers`."""
        return sorted(key for key in self._go_pointer if key not in self._go_resolved)

    def resolve_go_pointers(
        self, read: Callable[[int, int], object], should_cancel: Callable[[], bool] | None = None
    ) -> int:
        """Decode pre-1.18 Go build information by following its pointers with ``read(address, size)``.

        ``read`` reads virtual addresses. Headers with the same pointers are
        resolved once. ``should_cancel()`` is checked before each header; when
        it is true the scan is marked cancelled and the rest stays unresolved.
        Returns the number of headers decoded.
        """
        self._final = None
        done = 0
        # (pointer size, big endian, version pointer, module pointer) -> decoded info or the error text.
        resolved: dict[tuple[int, bool, int, int], GoBuildInfo | str] = {}
        for key, header in sorted(self._go_pointer.items()):
            if key in self._go_resolved:
                continue
            if should_cancel is not None and should_cancel():
                self._cancelled = True
                return done
            pointers = (header.pointer_size, header.big_endian, header.version_pointer, header.modinfo_pointer)
            outcome = resolved.get(pointers)
            if outcome is None:
                try:
                    outcome = resolve_pointer_buildinfo(key[1], header, read)
                except ParseError as exc:
                    outcome = str(exc)
                resolved[pointers] = outcome
            if isinstance(outcome, str):
                self._go_unresolved[key] = outcome
                continue
            self._go_unresolved.pop(key, None)
            self._go_resolved[key] = outcome if outcome.offset == key[1] else replace(outcome, offset=key[1])
            done += 1
        return done

    # ------------------------------------------------------------------ results

    def results(self) -> list[LibMatch]:
        """Matches sorted by kind (libraries, Go modules, Rust crates), then confidence and name."""
        return list(self._finish()[0])

    def _finish(self) -> tuple[tuple[LibMatch, ...], tuple[str, ...]]:
        if self._final is None:
            self._final = self._evaluate_all()
        return self._final

    def _go_infos(self) -> list[tuple[Key, GoBuildInfo]]:
        """Decoded build information, plus sentinel-framed module text not already covered by it.

        Go 1.18+ keeps a second copy of the module text (``runtime.modinfo``)
        apart from the inline build information; a sentinel-framed copy whose
        modules equal those of decoded build information adds nothing and is
        dropped, so modules are attributed to the build information. The
        result lists build information before module text, each by offset.
        """
        infos: dict[Key, GoBuildInfo] = dict(self._go)
        infos.update(self._go_resolved)
        covered: set[Key] = set()
        decoded: set[tuple] = set()
        for key, info in infos.items():
            decoded.add((info.main, info.deps))
            if info.modinfo_offset is None:
                continue
            # Inline blobs hold their module text; resolved pointers name it by virtual address.
            space = key[0] if info.source == "inline" else self._key("virtual", 0)[0]
            covered.add((space, info.modinfo_offset))
        for key, info in self._go_modinfo.items():
            if key not in covered and (info.main, info.deps) not in decoded:
                infos.setdefault(key, info)
        return sorted(infos.items(), key=lambda item: (item[1].source == "modinfo", item[0]))

    def _evaluate_all(self) -> tuple[tuple[LibMatch, ...], tuple[str, ...]]:
        options = self._options
        infos = self._go_infos()
        notes: list[str] = []
        candidates: list[_Candidate] = []
        weak_names: list[str] = []
        for compiled, state in zip(self._compiled, self._states):
            candidate, seen = self._evaluate(compiled.sig, state, infos)
            if candidate is not None:
                candidates.append(candidate)
            elif seen:
                weak_names.append(compiled.sig.name)
        candidates = self._apply_supersedes(candidates, notes)
        go_modules, go_skipped = self._module_matches(infos)
        crates, crates_skipped = self._crate_matches()
        modules = go_modules + crates
        if go_skipped + crates_skipped:
            self._limited.add(
                f"{go_skipped + crates_skipped} Go module / Rust crate entries could not be reported "
                "(invalid name or identifier)"
            )
        candidates = self._apply_ports(candidates, modules, infos, notes)
        libraries, constant_notes, explained = self._attribute_constants(candidates)
        weak_names = [name for name in weak_names if not self._only_explained_constants(name, explained)]
        notes.extend(constant_notes)
        found: list[LibMatch] = []
        hidden: list[LibMatch] = []
        # Constant-only matches are only reported on request, so the confidence minimum does not hide them.
        for match, exempt in libraries:
            if match.confidence >= options.min_confidence or exempt:
                found.append(match)
            else:
                hidden.append(match)
        for match in modules:
            (found if match.confidence >= options.min_confidence else hidden).append(match)
        if hidden:
            shown = ", ".join(f"{m.lib} ({m.confidence:.2f})" for m in hidden[:MAX_SHOWN_NAMES])
            more = f" and {len(hidden) - MAX_SHOWN_NAMES} more" if len(hidden) > MAX_SHOWN_NAMES else ""
            notes.append(
                f"{len(hidden)} candidate(s) below the minimum confidence {options.min_confidence:.2f} "
                f"were hidden: {shown}{more}. Lower the 'Minimum confidence' setting to see them."
            )
        if weak_names:
            shown = ", ".join(weak_names[:MAX_SHOWN_NAMES])
            more = f" and {len(weak_names) - MAX_SHOWN_NAMES} more" if len(weak_names) > MAX_SHOWN_NAMES else ""
            notes.append(
                f"{len(weak_names)} signature(s) had too little evidence to be reported (only constants, "
                f"a weak version, or too few strings or symbols): {shown}{more}."
            )
        for key, reason in sorted(self._go_unresolved.items()):
            notes.append(_clip(f"Go build info at {self._label(key)} (pre-1.18 format) could not be resolved: {reason}",
                               MAX_TEXT_LENGTH))
        unresolved = [key for key in self._go_pointer if key not in self._go_resolved and key not in self._go_unresolved]
        if unresolved:
            notes.append(
                f"{len(unresolved)} Go build info header(s) in the pre-1.18 pointer format were not resolved "
                "(the toolchain version needs a mapped view); modules were read from the module information if present."
            )
        rank = {"go-module": 1, "rust-crate": 2}
        found.sort(key=lambda m: (rank.get(m.category, 0), -m.confidence, m.lib.casefold(), m.lib, m.version or ""))
        if len(found) > MAX_MATCHES:
            # A stored report must load again, and a report holds at most MAX_MATCHES matches.
            self._limited.add(f"matches: only the first {MAX_MATCHES} of {len(found)} are reported")
            found = found[:MAX_MATCHES]
        return tuple(found), tuple(_clip(note, MAX_TEXT_LENGTH) for note in notes)

    def _apply_ports(
        self,
        candidates: list[_Candidate],
        modules: list[LibMatch],
        infos: list[tuple[Key, GoBuildInfo]],
        notes: list[str],
    ) -> list[_Candidate]:
        """Drop libraries whose strings a Go module or Rust crate port explains; demote them in Go/Rust binaries.

        A library with a version of its own or with matching symbols of its
        own is real C code and stays. Otherwise, when a module or crate named
        in its ``ported_by`` is in the binary, the library is not reported;
        in a Go or Rust binary without such a module (whose module list may
        be incomplete) its confidence is multiplied by :data:`PORT_DEMOTION`
        and the evidence says why.
        """
        go_modules = [m.lib for m in modules if m.category == "go-module"]
        crates = {m.lib.replace("-", "_") for m in modules if m.category == "rust-crate"}
        language = ""
        if infos or self._go_pointer or self._go_packages:
            language = "Go"
        elif self._crates or self._commits or self._rust_symbols:
            language = "Rust"
        out = []
        for candidate in candidates:
            sig = candidate.sig
            if not sig.ported_by or candidate.own_version or candidate.by_symbols:
                out.append(candidate)
                continue
            porter = _find_port(sig.ported_by, go_modules, crates)
            if porter is not None:
                notes.append(
                    f"{sig.name} was not reported: its strings are explained by {porter}, a port of "
                    f"{sig.name} that reuses its messages."
                )
                continue
            if language:
                match = candidate.match
                evidence = list(match.evidence)
                if len(evidence) < MAX_EVIDENCE:
                    evidence.append(
                        f"note: this is a {language} binary and no symbol or version of {sig.name} itself was "
                        f"found; the strings may come from a {language} port of {sig.name}, so the confidence "
                        "was lowered"
                    )
                confidence = round(match.confidence * PORT_DEMOTION, 4)
                candidate = replace(candidate, match=replace(match, confidence=confidence, evidence=tuple(evidence)))
            out.append(candidate)
        return out

    def _only_explained_constants(self, name: str, explained: set[bytes]) -> bool:
        """True when signature ``name`` only found constants that a reported library also contains."""
        for compiled, state in zip(self._compiled, self._states):
            if compiled.sig.name != name:
                continue
            if any(state.versions) or any(state.strings) or state.symbols or state.paths or state.version_texts:
                return False
            found = {compiled.sig.constants[index] for index, keys in enumerate(state.constants) if keys}
            return bool(found) and found <= explained
        return False

    def _label(self, key: Key) -> str:
        return f"{_SPACE_LABEL[key[0]]}{key[1]:#x}"

    def _hit(self, kind: str, key: Key, length: int, text: str, encoding: str = "ascii") -> Hit:
        return Hit(kind, key[1], length, _clip(text, MAX_TEXT_LENGTH), key[0], _hit_encoding(encoding))

    def _evaluate(
        self, sig: LibSignature, state: _State, infos: list[tuple[Key, GoBuildInfo]]
    ) -> tuple[_Candidate | None, bool]:
        """The candidate for ``sig`` (``None`` when not detected) and whether any usable evidence was seen."""
        options = self._options
        # (key, length, value, context, kind, encoding)
        strong: list[tuple[Key, int, str, str, str, str]] = []
        weak: list[tuple[Key, int, str, str, str, str]] = []
        identifiers: list[tuple[Key, int, str, str, str, str]] = []
        labels: dict[str, str] = {}
        for pattern, store in zip(sig.version_patterns, state.versions):
            target = identifiers if pattern.identifier else weak if pattern.weak else strong
            for key in sorted(store):
                length, value, context, encoding = store[key]
                target.append((key, length, value, context, "identifier" if pattern.identifier else "version", encoding))
                if pattern.identifier:
                    labels.setdefault(value, pattern.label or "identifier")
        for key in sorted(state.paths):
            length, version, text = state.paths[key]
            strong.append((key, length, version, text, "path", "ascii"))
        for (key, version), (symbol, text) in sorted(state.version_texts.items()):
            context = f"{symbol} (returns {text})"
            strong.append((key, 0, version, context, "symbol", "ascii"))
        if sig.extractor in ("sqlite-source-id", "zlib-ng-compat"):
            found_ids = [item[2] for item in identifiers]
            for item in identifiers:
                derived = derive_version(sig.extractor, item[2])
                if derived is not None:
                    strong.append((item[0], item[1], derived, item[2], "release", item[5]))
            # A bare version string only counts when an identifier of the same build allows it.
            weak = [item for item in weak if release_consistent(sig.extractor, item[2], found_ids)]
        details: list[tuple[str, str]] = []
        headers: list[tuple[Key, GoBuildInfo]] = []
        settings_info: GoBuildInfo | None = None
        if sig.extractor == "go-buildinfo":
            for key, info in infos:
                if info.source == "modinfo":
                    continue
                if info.go_version:
                    raw = plain_text(info.raw_go_version.encode("utf-8", "replace"), 80)
                    strong.append((key, info.length, info.go_version, raw, "buildinfo", "ascii"))
                else:
                    headers.append((key, info))
                if settings_info is None and info.settings:
                    settings_info = info
            for key in sorted(self._go_pointer):
                if key not in self._go_resolved:
                    headers.append((key, GoBuildInfo(key[1], 32, None, "", None, (), (), None, "pointer")))
            if settings_info is None:
                settings_info = next((info for _key, info in infos if info.settings), None)
        elif sig.extractor == "rust-toolchain" and options.rust_crates:
            for commit, entry in sorted(self._commits.items(), key=lambda item: item[1][0]):
                identifiers.append((entry[0], entry[1], commit, entry[2], "commit", str(_occurrences(entry))))
        elif sig.extractor == "esp-app-desc":
            for key, desc in sorted(self._esp.items()):
                text = f'project "{plain_text(desc.project.encode("ascii", "replace"), 32)}", ' \
                       f'IDF "{plain_text(desc.raw_idf_version.encode("ascii", "replace"), 32)}"'
                strong.append((key, 144, desc.idf_version, text, "esp", "ascii"))
        strings = [(item, sorted(store.items())) for item, store in enumerate(state.strings) if store]
        constants = [(item, sorted(store)) for item, store in enumerate(state.constants) if store]
        symbols = sorted(state.symbols.items())
        seen = bool(strong or weak or identifiers or headers or strings or constants or symbols)
        string_weight = sum(sig.string_weight(item) for item, _ in strings)
        constant_weight = sum(sig.constant_weight(item) for item, _ in constants)
        min_strings = sig.min_string_hits or options.min_string_hits
        by_strings = string_weight >= min_strings - 1e-9
        by_symbols = len(symbols) >= options.min_symbol_hits
        own = bool(strong or identifiers or headers)
        constant_only = not (own or by_strings or by_symbols) and bool(constants)
        detected = own or by_strings or by_symbols or (options.constants_alone and constant_only)
        if not detected:
            return None, seen
        confidence = score(
            strong=own,
            weak=bool(weak),
            strings=string_weight,
            constants=constant_weight,
            weight=sig.confidence_weight,
            symbols=len(symbols),
        )
        version_hits = sorted(strong if strong else weak)
        version, versions = _choose_version(version_hits)
        evidence = _Evidence()
        hits: list[Hit] = []
        prefix = "" if strong else "weak "
        by_version: dict[str, list[tuple[Key, int, str, str, str, str]]] = {}
        for item in version_hits:
            by_version.setdefault(item[2], []).append(item)
        capped = state.capped
        capped_patterns = {
            pattern.identifier
            for number, pattern in enumerate(sig.version_patterns)
            if ("version", number) in capped
        }
        # Kinds of version evidence whose store a cap cut, so their occurrence counts are lower bounds.
        capped_kinds = {
            "version": False in capped_patterns,
            "release": True in capped_patterns,
            "path": "paths" in capped,
            "symbol": "version_texts" in capped,
        }
        for found_version in versions:
            items = by_version[found_version]
            key, _length, _version, context, kind, encoding = items[0]
            more = _plural(len(items), capped_kinds.get(kind, False))
            if kind == "buildinfo":
                evidence.add("Go build info at ", key, f': "{context}"{more}')
            elif kind == "path":
                evidence.add(f'source path "{context}" names version {found_version} at ', key, more)
            elif kind == "esp":
                evidence.add("ESP-IDF application descriptor at ", key, f": {context}{more}")
            elif kind == "symbol":
                evidence.add(f"version {found_version} from the version function {context} at ", key, more)
            elif kind == "release":
                evidence.add(
                    f"version {found_version}: the {labels.get(context, 'identifier')} at ",
                    key,
                    f" names the check-in of the {sig.name} {found_version} release{more}",
                )
            else:
                evidence.add(
                    f'{prefix}version {found_version} in "{context}" at ', key, f"{_ENCODING_NOTE[encoding]}{more}"
                )
        hit_kinds = {"buildinfo": "buildinfo", "path": "path", "esp": "buildinfo", "symbol": "symbol"}
        for key, length, _version, context, kind, encoding in version_hits:
            if kind != "release":  # the identifier itself is recorded below
                hits.append(self._hit(hit_kinds.get(kind, "version"), key, length, context, encoding))
        seen_ids: dict[str, list[tuple[Key, int, str, str, str, str]]] = {}
        for item in identifiers:
            seen_ids.setdefault(item[2], []).append(item)
        for value, items in seen_ids.items():
            key, length, _value, context, kind, extra = items[0]
            if kind == "commit":
                evidence.add(f"Rust toolchain commit {value} in source paths at ", key, f" ({extra} occurrence(s))")
                details.append(("rustc commit", value))
                hits.append(self._hit("path", key, length, context))
            else:
                label = labels.get(value, "identifier")
                where = "" if context == value else f' in "{context}"'
                evidence.add(
                    f'{label} "{value}"{where} at ', key, f"{_ENCODING_NOTE[extra]}{_plural(len(items), True in capped_patterns)}"
                )
                details.append((label, value))
                hits.extend(self._hit("identifier", k, n, c, e) for k, n, _v, c, _kind, e in items)
        for key, info in headers:
            what = "pre-1.18 pointer format" if info.source == "pointer" else "no toolchain version"
            evidence.add("Go build info header at ", key, f" ({what})")
            hits.append(self._hit("buildinfo", key, info.length, "Go build info header"))
        if settings_info is not None:
            # The settings themselves are details (one line each in every report format).
            shown = settings_info.settings[:MAX_GO_SETTINGS_SHOWN]
            more = len(settings_info.settings) - len(shown)
            # Settings past MAX_GO_SETTINGS were counted but not kept, so the total is still exact.
            total = len(settings_info.settings) + settings_info.dropped_settings
            evidence.add(
                f"{total} build setting(s) in the build information"
                + (f" ({len(shown)} shown as details)" if more > 0 else " (see details)")
            )
            for name, value in shown:
                details.append((f"build {name}", value))
        for item, occurrences in strings:
            text = sig.error_strings[item]
            key, encoding = occurrences[0]
            more = _plural(len(occurrences), ("string", item) in capped)
            evidence.add(f"string {_quote(text.encode('ascii'))} at ", key, f"{_ENCODING_NOTE[encoding]}{more}")
            hits.extend(self._hit("string", k, len(text) * (1 if e == "ascii" else 2), text, e) for k, e in occurrences)
        for item, keys in constants:
            label = sig.constant_label(item)
            evidence.add(f"constant {label} at ", keys[0], _plural(len(keys), ("constant", item) in capped))
            size = len(sig.constants[item])
            hits.extend(self._hit("constant", key, size, label) for key in keys)
        if symbols:
            first_key, name = symbols[0]
            shown_name = _safe_text(name, 120)
            sample = ", ".join(_safe_text(n, 60) for _k, n in symbols[1:4])
            evidence.add(
                f"{'at least ' if 'symbols' in capped else ''}{len(symbols)} matching symbol(s), first {shown_name} at ",
                first_key,
                f" (also {sample})" if sample else "",
            )
            hits.extend(self._hit("symbol", k, 0, n) for k, n in symbols)
        hits.sort(key=lambda hit: (hit.space, hit.offset, hit.kind, hit.text))
        found_constants = frozenset(sig.constants[item] for item, _ in constants)
        match = LibMatch(
            lib=sig.name,
            version=version,
            confidence=confidence,
            evidence=tuple(evidence.lines),
            versions=versions,
            category=sig.category,
            hits=tuple(hits[:MAX_HITS]),
            details=_details(details),
            locations=tuple(evidence.locations),
            purl=fill_template(sig.purl or _generic_purl(sig.name), version),
            cpe=fill_template(sig.cpe, version),
        )
        candidate = _Candidate(
            match, sig, bool(strong or identifiers), constant_only, found_constants, by_symbols=bool(symbols)
        )
        return candidate, seen

    def _apply_supersedes(self, candidates: list[_Candidate], notes: list[str]) -> list[_Candidate]:
        by_name = {candidate.sig.name.casefold(): candidate for candidate in candidates}
        dropped: set[str] = set()
        extra: dict[str, list[str]] = {}
        for candidate in candidates:
            for name in candidate.sig.supersedes:
                other = by_name.get(name.casefold())
                if other is None or other is candidate or name.casefold() in dropped:
                    continue
                if candidate.sig.name.casefold() in dropped:
                    continue
                stronger = candidate.own_version or candidate.match.confidence >= other.match.confidence
                if not stronger or candidate.constant_only:
                    continue
                if other.own_version:
                    extra.setdefault(other.sig.name, []).append(
                        f"note: {candidate.sig.name} contains {other.sig.name} code, so some of this evidence "
                        f"may come from it"
                    )
                    continue
                dropped.add(name.casefold())
                extra.setdefault(candidate.sig.name, []).append(
                    f"also explains the {other.sig.name} evidence ({other.sig.name} is not reported separately)"
                )
                notes.append(
                    f"{other.sig.name} was not reported: its evidence is explained by {candidate.sig.name}, "
                    f"which contains {other.sig.name} code."
                )
        out = []
        for candidate in candidates:
            if candidate.sig.name.casefold() in dropped:
                continue
            lines = extra.get(candidate.sig.name)
            if lines:
                evidence = list(candidate.match.evidence)
                for line in lines:
                    if len(evidence) < MAX_EVIDENCE:
                        evidence.append(_clip(line, MAX_TEXT_LENGTH))
                candidate = replace(candidate, match=replace(candidate.match, evidence=tuple(evidence)))
            out.append(candidate)
        return out

    def _attribute_constants(
        self, candidates: list[_Candidate]
    ) -> tuple[list[tuple[LibMatch, bool]], list[str], set[bytes]]:
        """Turn constant-only matches whose constants other signatures share into one entry per algorithm.

        Returns ``(match, constant_only)`` pairs, notes and the tables that
        reported libraries contain. Shared tables that a reported library
        also contains are explained by it and not reported again.
        """
        owners: dict[bytes, list[str]] = {}
        labels: dict[bytes, str] = {}
        explicit: dict[bytes, bool] = {}
        for compiled in self._compiled:
            for index, value in enumerate(compiled.sig.constants):
                owners.setdefault(value, []).append(compiled.sig.name)
                has_label = bool(compiled.sig.constant_labels and compiled.sig.constant_labels[index])
                if value not in labels or (has_label and not explicit[value]):
                    labels[value] = compiled.sig.constant_label(index)
                    explicit[value] = has_label
        def unique(candidate: _Candidate) -> bool:
            return any(len(owners[value]) == 1 for value in candidate.constants)

        # Tables of every library that stays in the report are explained by it.
        explained: set[bytes] = set()
        for candidate in candidates:
            if not candidate.constant_only or unique(candidate):
                explained.update(candidate.constants)
        out: list[tuple[LibMatch, bool]] = []
        groups: dict[str, dict] = {}
        for candidate in candidates:
            if not candidate.constant_only:
                out.append((candidate.match, False))
                continue
            if unique(candidate):
                out.append((candidate.match, True))
                continue
            for value in candidate.constants:
                if value in explained:
                    continue
                family = labels[value].split(" ", 1)[0] if explicit[value] else f"table {value[:4].hex()}"
                group = groups.setdefault(family, {"constants": {}, "category": candidate.sig.category})
                group["constants"].setdefault(value, None)
        notes = []
        for family, group in sorted(groups.items()):
            found_at: dict[bytes, list[Key]] = {}
            # Tables whose occurrences a cap cut (per signature, or here across signatures).
            cut: set[bytes] = set()
            for value in group["constants"]:
                keys = set()
                for compiled, state in zip(self._compiled, self._states):
                    for index, item in enumerate(compiled.sig.constants):
                        if item == value:
                            keys.update(state.constants[index])
                            if ("constant", index) in state.capped:
                                cut.add(value)
                if len(keys) > self._options.max_hits_per_item:
                    cut.add(value)
                    self._limited.add(
                        f"Unattributed {family} implementation: only the first {self._options.max_hits_per_item} "
                        "occurrences of each table are reported"
                    )
                found_at[value] = sorted(keys)[: self._options.max_hits_per_item]
            # Tables in the order they occur, so the entry is the same on every run.
            values = sorted(found_at, key=lambda value: (found_at[value][0], labels[value]))
            evidence = _Evidence()
            hits: list[Hit] = []
            sharing: list[str] = []
            for value in values:
                occurrences = found_at[value]
                evidence.add(f"constant {labels[value]} at ", occurrences[0], _plural(len(occurrences), value in cut))
                hits.extend(self._hit("constant", key, len(value), labels[value]) for key in occurrences)
                for name in owners[value]:
                    if name not in sharing:
                        sharing.append(name)
            shown = ", ".join(sharing[:12]) + (f" and {len(sharing) - 12} more" if len(sharing) > 12 else "")
            evidence.add(f"these tables are used by several libraries: {shown}")
            out.append(
                (
                    LibMatch(
                        lib=f"Unattributed {family} implementation",
                        version=None,
                        confidence=score(strong=False, weak=False, strings=0, constants=len(values)),
                        evidence=tuple(evidence.lines),
                        category=group["category"],
                        hits=tuple(sorted(hits, key=lambda hit: (hit.space, hit.offset))[:MAX_HITS]),
                        locations=tuple(evidence.locations),
                    ),
                    True,
                )
            )
            notes.append(
                f"{family} tables were found without other evidence; they are reported once as an "
                "unattributed implementation instead of once per library that uses them."
            )
        return out, notes, explained

    def _module_matches(self, infos: list[tuple[Key, GoBuildInfo]]) -> tuple[list[LibMatch], int]:
        """Go modules (from build information, else from symbols) and how many could not be reported."""
        out, skipped, capped = _go_module_matches(infos)
        if capped:
            self._limited.add(f"Go modules: only the first {MAX_GO_MODULES} distinct modules are reported")
        if out or not self._go_packages:
            return out, skipped
        for module, (key, name, count, packages) in sorted(self._go_packages.items()):
            evidence = _Evidence()
            evidence.add(
                f"{count} function symbol(s) in Go package(s) of {_safe_text(module, 200)}, first "
                f"{_safe_text(name, 160)} at ",
                key,
            )
            try:
                out.append(
                    LibMatch(
                        lib=_module_name(module),
                        version=None,
                        confidence=GO_PACKAGE_CONFIDENCE,
                        evidence=tuple(evidence.lines),
                        category="go-module",
                        hits=(self._hit("symbol", key, 0, name),),
                        details=_details(
                            [("role", "package seen in symbols"), ("symbols", str(count))]
                            + [("package", _safe_text(p, 200)) for p in sorted(packages)[:16]]
                        ),
                        locations=tuple(evidence.locations),
                        purl=_go_purl(module, None),
                    )
                )
            except ParseError:  # never lose the whole scan to one entry taken from the binary
                skipped += 1
        return out, skipped

    def _crate_matches(self) -> tuple[list[LibMatch], int]:
        """Rust crates (from source paths and symbols) and how many could not be reported."""
        out = []
        skipped = 0
        named = set()
        for (name, version, source), entry in sorted(
            self._crates.items(), key=lambda item: (item[0][0], item[0][1] or "", item[0][2])
        ):
            key, length, path_text, _keys, revision, _count = entry
            count = _occurrences(entry)
            named.add(name.replace("-", "_"))
            evidence = _Evidence()
            occurrences = f" ({count} occurrences)" if count > 1 else ""
            evidence.add(f'Rust source path "{path_text}" at ', key, occurrences)
            details = [("source", source), ("path", path_text), ("occurrences", str(count))]
            if version and "+" in version:
                details.append(("build metadata", version.split("+", 1)[1]))
            if revision:
                details.append(("revision", revision))
            if source == "git":
                # A git dependency has no release; its revision identifies the code (crate@rev).
                version = revision or version
                details.append(("version", "git revision"))
            symbol_entry = self._rust_symbols.get(name.replace("-", "_"))
            if symbol_entry is not None:
                evidence.add(f"{symbol_entry[2]} mangled symbol(s) of the crate, first at ", symbol_entry[0])
            try:
                out.append(
                    LibMatch(
                        lib=name,
                        version=version,
                        confidence=RUST_CRATE_CONFIDENCE,
                        evidence=tuple(evidence.lines),
                        versions=(version,) if version else (),
                        category="rust-crate",
                        hits=(self._hit("path", key, length, path_text),),
                        details=_details(details),
                        locations=tuple(evidence.locations),
                        purl=_cargo_purl(name, version),
                    )
                )
            except ParseError:  # never lose the whole scan to one entry taken from the binary
                skipped += 1
        for crate, (key, name, count) in sorted(self._rust_symbols.items()):
            if crate in named:
                continue
            evidence = _Evidence()
            evidence.add(f"{count} mangled symbol(s) of crate {crate}, first {_safe_text(name, 160)} at ", key)
            try:
                out.append(
                    LibMatch(
                        lib=crate,
                        version=None,
                        confidence=RUST_SYMBOL_CONFIDENCE,
                        evidence=tuple(evidence.lines),
                        category="rust-crate",
                        hits=(self._hit("symbol", key, 0, name),),
                        details=(("source", "symbols"), ("symbols", str(count))),
                        locations=tuple(evidence.locations),
                        purl=_cargo_purl(crate, None),
                    )
                )
            except ParseError:  # never lose the whole scan to one entry taken from the binary
                skipped += 1
        return out, skipped


def _merge_occurrences(entry: list, key: Key, length: int, text: str, seen: set[Key], count: int) -> None:
    """Merge one region's occurrences into ``[first_key, length, text, keys, extra, count]``."""
    keys: set[Key] = entry[3]
    before = len(keys)
    if len(keys) < 65536:
        keys.update(seen)
    # Occurrences beyond the kept offsets cannot be de-duplicated; count them as new.
    entry[5] += (len(keys) - before) + max(0, count - len(seen))
    if key < entry[0]:
        entry[0], entry[1], entry[2] = key, length, text


def _occurrences(entry: list) -> int:
    return max(len(entry[3]), entry[5])


def _find_port(ported_by: Sequence[str], go_modules: Sequence[str], crates: set[str]) -> str | None:
    """A description of the first module or crate in ``ported_by`` that the binary contains, if any."""
    for name in ported_by:
        for module in go_modules:
            if module == name or module.startswith(name + "/"):
                return f"the Go module {module}"
        if name.replace("-", "_") in crates:
            return f"the Rust crate {name}"
    return None


def _dotted_version(text: str) -> str | None:
    """The version a version function's text starts with (``"1.5.7"``, ``"2.1.12-stable"``, ``"1.0.8, 13-Jul-2019"``)."""
    match = _DOTTED_TEXT_RE.fullmatch(text)
    return normalize_version(match.group(1)) if match else None


def _packed_version(text: str) -> str | None:
    """A packed decimal version (``"21304"``, ``"20914-GITv2.9.14"``) as ``"2.13.4"``."""
    match = _PACKED_TEXT_RE.fullmatch(text)
    if match is None:
        return None
    return f"{int(match.group(1))}.{int(match.group(2))}.{int(match.group(3))}"


def _numeric_version(value: int, kind: str) -> str | None:
    """MAJOR.MINOR.PATCH from a numeric version function's return ``value`` (``None`` when implausible)."""
    if value <= 0 or value >= 1 << 32:
        return None
    if kind == "decimal":  # ZSTD_versionNumber: 10507 is 1.5.7
        major, minor, patch = value // 10000, value // 100 % 100, value % 100
    elif kind == "bytes":  # WebPGetDecoderVersion: 0x010401 is 1.4.1
        if value >> 24:
            return None
        major, minor, patch = value >> 16, value >> 8 & 0xFF, value & 0xFF
    else:  # brotli: BROTLI_VERSION 0x1001000 is 1.1.0
        major, minor, patch = value >> 24, value >> 12 & 0xFFF, value & 0xFFF
    if major > 99 or minor > 999 or patch > 999 or not (major or minor):
        return None  # 0.0.x is a small constant (an offset or a mask), not a release
    return f"{major}.{minor}.{patch}"


def _generic_purl(name: str) -> str:
    slug = re.sub(r"[^a-z0-9.+-]+", "-", name.casefold()).strip("-") or "library"
    return f"pkg:generic/{slug}@{{version}}"


def _choose_version(hits: list[tuple]) -> tuple[str | None, tuple[str, ...]]:
    """Most frequent version (earliest on ties) and all versions by first offset."""
    counts: dict[str, int] = {}
    first: dict[str, tuple] = {}
    for item in hits:
        key, version = item[0], item[2]
        counts[version] = counts.get(version, 0) + 1
        if version not in first or key < first[version]:
            first[version] = key
    if not counts:
        return None, ()
    ordered = tuple(sorted(counts, key=lambda version: (first[version], version))[:MAX_VERSIONS])
    best = min(ordered, key=lambda version: (-counts[version], first[version], version))
    return best, ordered


def _go_module_matches(infos: list[tuple[Key, GoBuildInfo]]) -> tuple[list[LibMatch], int, bool]:
    """Go module matches, how many entries could not be reported and whether the module cap was reached.

    At most :data:`~.extractors.MAX_GO_MODULES` distinct ``(path, version)``
    entries are reported.
    """
    seen: dict[tuple[str, str | None], tuple[Key, GoBuildInfo, GoModule]] = {}
    capped = False
    for key, info in infos:
        modules = ([info.main] if info.main is not None else []) + list(info.deps)
        for module in modules:
            ident = (module.path, module.version)
            if ident in seen:
                continue
            if len(seen) >= MAX_GO_MODULES:
                capped = True
                continue
            seen[ident] = (key, info, module)
    out = []
    skipped = 0
    for (path, version), (key, info, module) in seen.items():
        role = "main module" if module.kind == "main" else "dependency"
        shown_version = _safe_text(module.raw_version, 64) or "(no version)"
        where = {"inline": "Go build info", "pointer": "Go build info", "modinfo": "Go module information"}[info.source]
        evidence = _Evidence()
        after = ""
        if module.replaced_by:
            after += f" (replaced by {_safe_text(module.replaced_by, 200)})"
        checksum = module.sum if len(module.sum) > 3 else ""
        if checksum:
            after += f" checksum {_safe_text(checksum, 80)}"
        evidence.add(f"{role} {_safe_text(path, 200)} {shown_version} in {where} at ", key, after)
        details = [("role", role)]
        if module.replaced_by:
            details.append(("replaced by", _safe_text(module.replaced_by, 400)))
        if checksum:
            details.append(("checksum", _safe_text(checksum, 200)))
        details.append(("source", info.source))
        try:
            out.append(
                LibMatch(
                    lib=_module_name(path),
                    version=version,
                    confidence=GO_MODULE_CONFIDENCE,
                    evidence=tuple(evidence.lines),
                    versions=(version,) if version else (),
                    category="go-module",
                    hits=(Hit("buildinfo", key[1], info.length, evidence.lines[0], key[0]),),
                    details=_details(details),
                    locations=tuple(evidence.locations),
                    purl=_go_purl(path, version),
                )
            )
        except ParseError:  # never lose the whole scan to one entry taken from the binary
            skipped += 1
    return out, skipped, capped


def scan(data: bytes, sigs: Iterable[LibSignature], options: ScanOptions | None = None) -> list[LibMatch]:
    """Scan one buffer with ``sigs`` and return the matches (offsets are buffer offsets)."""
    scanner = Scanner(sigs, options)
    scanner.feed(data)
    return scanner.results()


def scan_regions(
    regions: Iterable[tuple[int, bytes]],
    sigs: Iterable[LibSignature],
    options: ScanOptions | None = None,
    should_cancel: Callable[[], bool] | None = None,
) -> tuple[list[LibMatch], ScanStats]:
    """Scan ``(base, data)`` regions as one target; return matches and statistics."""
    scanner = Scanner(sigs, options)
    for base, data in regions:
        if not scanner.feed(data, base, should_cancel):
            break
    return scanner.results(), scanner.stats
