"""Immutable data model: signatures, version patterns, hits, matches and reports.

Every constructor validates its arguments and raises
:class:`~.errors.SignatureError` (signatures) or :class:`~.errors.ParseError`
(results) for bad values, so a model object that exists is always well formed.
Sequence fields are stored as tuples; lists are accepted and converted.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable
from dataclasses import dataclass

from .errors import ParseError, SignatureError
from .regexcheck import anchor_in_regex, compile_regex, literal_prefix

__all__ = [
    "ADDRESS_SPACES",
    "CATEGORIES",
    "ENCODINGS",
    "EXTRACTORS",
    "HIT_KINDS",
    "MAX_CONSTANT_LENGTH",
    "MAX_MATCHES",
    "MAX_SHOWN_LIST",
    "MAX_STRING_LENGTH",
    "MIN_ANCHOR_LENGTH",
    "MIN_CONSTANT_LENGTH",
    "MIN_STRING_LENGTH",
    "NUMERIC_VERSION_FORMATS",
    "Hit",
    "LibMatch",
    "LibSignature",
    "Location",
    "Report",
    "ScanStats",
    "VersionPattern",
    "clip_text",
    "fill_template",
    "name_list",
    "normalize_identifier",
    "normalize_version",
]

#: Allowed values of :attr:`LibSignature.category` and :attr:`LibMatch.category`.
CATEGORIES = (
    "compression",
    "crypto",
    "network",
    "text",
    "database",
    "image",
    "media",
    "ui",
    "runtime",
    "system",
    "other",
    "go-module",
    "rust-crate",
)
#: Allowed values of :attr:`LibSignature.extractor` (structured data sources).
EXTRACTORS = ("", "go-buildinfo", "rust-toolchain", "esp-app-desc", "sqlite-source-id", "zlib-ng-compat")
#: Allowed values of :attr:`Hit.kind`.
HIT_KINDS = ("version", "string", "constant", "buildinfo", "path", "symbol", "identifier")
#: Address spaces a :class:`Report` (and a :class:`Hit`) can use for offsets.
ADDRESS_SPACES = ("virtual", "file")
#: Text encodings that strings, anchors and version patterns are searched in.
ENCODINGS = ("ascii", "utf16le", "utf16be")
#: How a version function's number encodes MAJOR.MINOR.PATCH (see :attr:`LibSignature.numeric_version_format`).
NUMERIC_VERSION_FORMATS = ("", "decimal", "bytes", "brotli")

MAX_NAME_LENGTH = 80
MAX_LIB_LENGTH = 256
MIN_STRING_LENGTH = 6
MAX_STRING_LENGTH = 512
MIN_CONSTANT_LENGTH = 8
MAX_CONSTANT_LENGTH = 4096
MIN_CONSTANT_DISTINCT = 4
MIN_ANCHOR_LENGTH = 2
MAX_ANCHOR_LENGTH = 64
MAX_TEMPLATE_LENGTH = 32
MAX_PATTERNS = 32
MAX_STRINGS = 128
MAX_CONSTANTS = 64
MAX_LABEL_LENGTH = 80
MAX_VERSION_LENGTH = 64
MAX_TEXT_LENGTH = 1024
MAX_EVIDENCE = 512
MAX_HITS = 2048
MAX_VERSIONS = 64
MAX_NOTES = 64
MAX_SYMBOL_ITEMS = 256
MIN_SYMBOL_LENGTH = 3
MAX_SYMBOL_LENGTH = 128
MAX_PATH_NAMES = 16
MAX_SUPERSEDES = 16
MAX_ITEM_WEIGHT = 4.0
MAX_URL_TEMPLATE_LENGTH = 200
MAX_IDENTIFIER_LENGTH = 128
MAX_DETAILS = 128
MAX_DETAIL_KEY = 64
MAX_DETAIL_VALUE = 512
MAX_LOCATIONS = 1024
MAX_SETTINGS = 64
MAX_MIN_STRING_HITS = 64
MAX_NEAR_DISTANCE = 4096
MAX_PATTERN_LABEL = 40
MAX_PORTED_BY = 32
MAX_PORT_NAME = 200
#: Most matches in one report (a scan reports at most this many; a stored report with more is rejected).
MAX_MATCHES = 10_000
#: Names shown at most by :func:`name_list` (the rest are counted).
MAX_SHOWN_LIST = 16

_VERSION_RE = re.compile(r"[0-9A-Za-z](?:[0-9A-Za-z._+~-]{0,62}[0-9A-Za-z])?")
_TEMPLATE_TOKEN = re.compile(r"\{([1-9])\}|([0-9A-Za-z._-]+)")
_STRING_WHITESPACE = frozenset("\t\n\r")
_PATH_NAME_RE = re.compile(r"[a-z0-9][a-z0-9+._-]{0,39}")
_PURL_RE = re.compile(r"pkg:[a-z][a-z0-9.+-]{0,31}/[A-Za-z0-9%._~/+-]{1,150}(?:@\{version\})?")
_CPE_PART_RE = re.compile(r"[A-Za-z0-9._~\\-]{1,64}|\*")
_HEX_DIGEST_RE = re.compile(r"[0-9a-f]{64}")
_PORT_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~+/-]{0,199}")
_PURL_SAFE = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-_~")


def _printable(text: str, extra: frozenset[str] = frozenset()) -> bool:
    return all(0x20 <= ord(ch) < 0x7F or ch in extra for ch in text)


def _as_tuple(value: object, what: str, error: type[ParseError] = SignatureError) -> tuple:
    if isinstance(value, tuple):
        return value
    if isinstance(value, list):
        return tuple(value)
    raise error(f"{what} must be a list or tuple, not {type(value).__name__}")


def _real(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def clip_text(text: str, limit: int) -> str:
    """``text`` shortened to at most ``limit`` characters (marked with ``...``)."""
    if len(text) <= limit:
        return text
    return text[: max(limit - 3, 0)] + "..."


def name_list(names: Iterable[str], shown: int = MAX_SHOWN_LIST) -> str:
    """``names`` joined by commas: at most ``shown`` of them, then ``and N more``."""
    items = list(names)
    text = ", ".join(items[:shown])
    if len(items) > shown:
        text += f" and {len(items) - shown} more"
    return text


def normalize_version(text: object) -> str | None:
    """Canonical version text, or ``None`` when ``text`` does not look like a version.

    A version is 1-64 characters from ``[0-9A-Za-z._+~-]``, starts and ends
    with a letter or digit and contains at least one digit.
    """
    if not isinstance(text, str):
        return None
    text = text.strip()
    if len(text) > MAX_VERSION_LENGTH or not _VERSION_RE.fullmatch(text):
        return None
    if not any(ch.isdigit() for ch in text):
        return None
    return text


def normalize_identifier(text: object) -> str | None:
    """Canonical identifier text (for example SQLite's source id), or ``None``.

    An identifier is 1-128 printable ASCII characters (after stripping
    surrounding whitespace) with at least one letter or digit.
    """
    if not isinstance(text, str):
        return None
    text = text.strip()
    if not text or len(text) > MAX_IDENTIFIER_LENGTH or not _printable(text):
        return None
    if not any(ch.isalnum() for ch in text):
        return None
    return text


def _purl_quote(text: str) -> str:
    return "".join(ch if ch in _PURL_SAFE else "".join(f"%{b:02X}" for b in ch.encode("utf-8")) for ch in text)


def _cpe_quote(text: str) -> str:
    return "".join(ch if ch.isascii() and (ch.isalnum() or ch in "._-~") else "\\" + ch for ch in text)


def fill_template(template: str, version: str | None) -> str:
    """``template`` (a PURL or CPE 2.3 template) with ``{version}`` filled in.

    Without a version a PURL loses its ``@{version}`` part, and a CPE (which
    is useless for vulnerability matching without one) becomes ``""``. The
    version is percent-encoded for a PURL and escaped for a CPE.
    """
    if not template:
        return ""
    if template.startswith("pkg:"):
        if version is None:
            return template.replace("@{version}", "").replace("{version}", "")
        return template.replace("{version}", _purl_quote(version))
    if version is None:
        return ""
    return template.replace("{version}", _cpe_quote(version))


def _check_purl(template: object, name: str) -> str:
    if not isinstance(template, str):
        raise SignatureError(f"{name}: purl must be a string")
    if template and not _PURL_RE.fullmatch(template):
        raise SignatureError(f"{name}: purl {template[:80]!r} must look like 'pkg:<type>/<name>@{{version}}'")
    return template


def _check_cpe(template: object, name: str) -> str:
    if not isinstance(template, str):
        raise SignatureError(f"{name}: cpe must be a string")
    if not template:
        return template
    parts = template.split(":")
    if (
        len(template) > MAX_URL_TEMPLATE_LENGTH
        or len(parts) != 13
        or parts[:2] != ["cpe", "2.3"]
        or parts[2] not in ("a", "o", "h")
        or parts[5] != "{version}"
        or not all(_CPE_PART_RE.fullmatch(part) for index, part in enumerate(parts) if index >= 3 and index != 5)
    ):
        raise SignatureError(
            f"{name}: cpe {template[:80]!r} must look like 'cpe:2.3:a:<vendor>:<product>:{{version}}:*:*:*:*:*:*:*'"
        )
    return template


def _parse_template(template: str) -> tuple[tuple[str, str | int], ...]:
    if len(template) > MAX_TEMPLATE_LENGTH:
        raise SignatureError(f"template is longer than {MAX_TEMPLATE_LENGTH} characters")
    parts: list[tuple[str, str | int]] = []
    pos = 0
    while pos < len(template):
        match = _TEMPLATE_TOKEN.match(template, pos)
        if match is None:
            raise SignatureError(
                f"template {template!r}: only {{1}}..{{9}} and the characters [0-9A-Za-z._-] are allowed"
            )
        if match.group(1):
            parts.append(("group", int(match.group(1))))
        else:
            parts.append(("text", match.group(2)))
        pos = match.end()
    if not any(kind == "group" for kind, _ in parts):
        raise SignatureError(f"template {template!r} references no group")
    return tuple(parts)


@dataclass(frozen=True)
class VersionPattern:
    """A regular expression that finds a library's version string.

    ``group`` selects the capture group holding the version (0 is the whole
    match); ``template`` (for example ``"{1}.{2}.{3}"``) builds the version
    from several groups instead. ``anchor`` is literal text contained in
    every match, at most 64 bytes after the start of the match; when empty it
    is the regex's literal prefix. The scanner only evaluates the regex near
    anchor occurrences. A ``weak`` pattern only supplies a version for a
    library that is detected by other evidence. An ``identifier`` pattern
    captures text that identifies the exact build (such as SQLite's source
    id) instead of a version: it is strong evidence, and the captured text is
    reported as a detail, never as the version; ``label`` names it in the
    report (default ``"identifier"``).

    ``near`` (with ``distance``) evaluates the regex only within ``distance``
    bytes of an occurrence of the literal text ``near``, which the match
    itself need not contain: this finds a bare version string next to a
    marker of its library. ``encodings`` (empty: those of the signature)
    restricts the text encodings the pattern is searched in.
    """

    regex: str
    group: int = 1
    anchor: str = ""
    template: str = ""
    weak: bool = False
    identifier: bool = False
    near: str = ""
    distance: int = 0
    encodings: tuple[str, ...] = ()
    label: str = ""

    def __post_init__(self) -> None:
        compiled = compile_regex(self.regex)
        if type(self.group) is not int:
            raise SignatureError(f"group must be an int, not {type(self.group).__name__}")
        if not isinstance(self.anchor, str):
            raise SignatureError("anchor must be a string")
        if not isinstance(self.template, str):
            raise SignatureError("template must be a string")
        if type(self.weak) is not bool:
            raise SignatureError("weak must be a bool")
        if type(self.identifier) is not bool:
            raise SignatureError("identifier must be a bool")
        if self.weak and self.identifier:
            raise SignatureError("a pattern cannot be both weak and an identifier")
        if not isinstance(self.near, str):
            raise SignatureError("near must be a string")
        if type(self.distance) is not int:
            raise SignatureError("distance must be an int")
        if self.near:
            if self.anchor:
                raise SignatureError("a pattern with 'near' takes no 'anchor'")
            if not 1 <= self.distance <= MAX_NEAR_DISTANCE:
                raise SignatureError(f"distance must be in [1, {MAX_NEAR_DISTANCE}] when 'near' is set")
        elif self.distance:
            raise SignatureError("distance needs 'near'")
        encodings = _as_tuple(self.encodings, "pattern encodings")
        for encoding in encodings:
            if encoding not in ENCODINGS:
                raise SignatureError(f"unknown pattern encoding {encoding!r} (use {', '.join(ENCODINGS)})")
        if len(set(encodings)) != len(encodings):
            raise SignatureError("duplicate pattern encoding")
        object.__setattr__(self, "encodings", encodings)
        if not isinstance(self.label, str):
            raise SignatureError("label must be a string")
        if self.label:
            if not self.identifier:
                raise SignatureError("only identifier patterns take a label")
            if len(self.label) > MAX_PATTERN_LABEL or not _printable(self.label) or self.label != self.label.strip():
                raise SignatureError(f"label must be 1-{MAX_PATTERN_LABEL} printable ASCII characters")
        if self.template:
            for kind, value in _parse_template(self.template):
                if kind == "group" and not 1 <= int(value) <= compiled.groups:
                    raise SignatureError(f"template group {{{value}}} does not exist in {self.regex!r}")
        elif not 0 <= self.group <= compiled.groups:
            raise SignatureError(f"group {self.group} does not exist in {self.regex!r}")
        anchor = self.effective_anchor
        if len(anchor) < MIN_ANCHOR_LENGTH:
            raise SignatureError(
                f"{self.regex!r} needs an anchor: start the regex with at least "
                f"{MIN_ANCHOR_LENGTH} literal characters or set 'anchor'"
            )
        if len(anchor) > MAX_ANCHOR_LENGTH or not _printable(anchor):
            raise SignatureError(f"anchor must be 2-{MAX_ANCHOR_LENGTH} printable ASCII characters")
        if self.anchor and not anchor_in_regex(self.regex, self.anchor):
            raise SignatureError(f"anchor {self.anchor!r} is not literal text of {self.regex!r}")

    @property
    def effective_anchor(self) -> str:
        """The text searched for: ``near``, the explicit anchor, or the literal prefix of the regex."""
        return self.near or self.anchor or literal_prefix(self.regex)

    def compile(self) -> re.Pattern[bytes]:
        return compile_regex(self.regex)

    def version_from(self, match: re.Match[bytes]) -> str | None:
        """The normalized version (or identifier) a match of :meth:`compile` describes, if any."""
        normalize = normalize_identifier if self.identifier else normalize_version
        if self.template:
            pieces = []
            for kind, value in _parse_template(self.template):
                if kind == "text":
                    pieces.append(str(value))
                    continue
                captured = match.group(int(value))
                if captured is None:
                    return None
                pieces.append(captured.decode("ascii", "replace"))
            return normalize("".join(pieces))
        captured = match.group(self.group)
        if captured is None:
            return None
        return normalize(captured.decode("ascii", "replace"))


def _check_strings(values: tuple, name: str) -> tuple[str, ...]:
    if len(values) > MAX_STRINGS:
        raise SignatureError(f"{name}: at most {MAX_STRINGS} error strings are allowed")
    for text in values:
        if not isinstance(text, str):
            raise SignatureError(f"{name}: error strings must be str, not {type(text).__name__}")
        if not MIN_STRING_LENGTH <= len(text) <= MAX_STRING_LENGTH:
            raise SignatureError(
                f"{name}: error string {text[:40]!r} must be {MIN_STRING_LENGTH}-{MAX_STRING_LENGTH} characters"
            )
        if not _printable(text, _STRING_WHITESPACE):
            raise SignatureError(f"{name}: error string {text[:40]!r} must be printable ASCII")
        if sum(1 for ch in text if not ch.isspace()) < 4:
            raise SignatureError(f"{name}: error string {text!r} has too few visible characters")
    _check_unique(values, name, "error string")
    return values


def _check_constants(values: tuple, name: str) -> tuple[bytes, ...]:
    if len(values) > MAX_CONSTANTS:
        raise SignatureError(f"{name}: at most {MAX_CONSTANTS} constants are allowed")
    out = []
    for value in values:
        if isinstance(value, (bytearray, memoryview)):
            value = bytes(value)
        if not isinstance(value, bytes):
            raise SignatureError(f"{name}: constants must be bytes, not {type(value).__name__}")
        if not MIN_CONSTANT_LENGTH <= len(value) <= MAX_CONSTANT_LENGTH:
            raise SignatureError(
                f"{name}: constants must be {MIN_CONSTANT_LENGTH}-{MAX_CONSTANT_LENGTH} bytes long"
            )
        if len(set(value)) < MIN_CONSTANT_DISTINCT:
            raise SignatureError(f"{name}: constant {value[:8].hex()}... has fewer than 4 distinct byte values")
        out.append(value)
    result = tuple(out)
    _check_unique(result, name, "constant")
    return result


def _check_unique(values: tuple, name: str, what: str) -> None:
    if len(set(values)) != len(values):
        raise SignatureError(f"{name}: duplicate {what}")
    for index, value in enumerate(values):
        for other_index, other in enumerate(values):
            if index != other_index and value in other:
                shown = value[:40] if isinstance(value, str) else value[:8].hex()
                raise SignatureError(f"{name}: {what} {shown!r} is contained in another {what}")


def _check_weights(values: tuple, count: int, name: str, what: str) -> tuple[float, ...]:
    if values and len(values) != count:
        raise SignatureError(f"{name}: {what} must be empty or have one weight per item")
    for value in values:
        if not _real(value) or not math.isfinite(value) or not 0.0 < value <= MAX_ITEM_WEIGHT:
            raise SignatureError(f"{name}: {what} must be numbers in (0, {MAX_ITEM_WEIGHT:g}]")
    return tuple(float(value) for value in values)


def _check_symbols(values: tuple, name: str, what: str) -> tuple[str, ...]:
    if len(values) > MAX_SYMBOL_ITEMS:
        raise SignatureError(f"{name}: at most {MAX_SYMBOL_ITEMS} {what} are allowed")
    for text in values:
        if (
            not isinstance(text, str)
            or not MIN_SYMBOL_LENGTH <= len(text) <= MAX_SYMBOL_LENGTH
            or not all(0x21 <= ord(ch) < 0x7F for ch in text)
        ):
            raise SignatureError(
                f"{name}: {what} must be {MIN_SYMBOL_LENGTH}-{MAX_SYMBOL_LENGTH} printable ASCII characters "
                f"without spaces, got {str(text)[:40]!r}"
            )
    if len(set(values)) != len(values):
        raise SignatureError(f"{name}: duplicate entry in {what}")
    return values


def _check_names(values: tuple, name: str, what: str, limit: int, pattern: re.Pattern[str] | None = None) -> tuple:
    if len(values) > limit:
        raise SignatureError(f"{name}: at most {limit} {what} are allowed")
    for text in values:
        if not isinstance(text, str) or not text:
            raise SignatureError(f"{name}: {what} must be non-empty strings")
        if pattern is not None and not pattern.fullmatch(text):
            raise SignatureError(f"{name}: {what} entry {text[:40]!r} must match {pattern.pattern}")
        if pattern is None and (len(text) > MAX_NAME_LENGTH or not _printable(text) or text != text.strip()):
            raise SignatureError(f"{name}: {what} entry {text[:40]!r} is not a valid signature name")
    if len({text.casefold() for text in values}) != len(values):
        raise SignatureError(f"{name}: duplicate entry in {what}")
    return values


@dataclass(frozen=True)
class LibSignature:
    """Everything that identifies one library.

    A library is reported when a non-weak version pattern matches, when its
    error strings reach ``min_string_hits`` (by weight; ``0`` means the scan
    setting), when at least the scan's ``min_symbol_hits`` symbols match
    ``symbols``/``symbol_prefixes``, when a source path names one of its
    ``path_names`` with a version, or (if enabled) when one of its
    ``constants`` occurs. ``confidence_weight`` (0 < w <= 1) scales the final
    confidence and caps it.

    ``string_weights``/``constant_weights`` (empty, or one number in (0, 4]
    per item) make an item count like that many generic items.
    ``terminated_strings`` (a subset of ``error_strings``) only count when a
    NUL follows them. ``encodings`` (empty means the scan setting) selects
    the text encodings searched. ``supersedes`` names libraries whose
    evidence this one contains (a fork or superset), ``purl`` and ``cpe``
    are SBOM templates with a ``{version}`` placeholder.

    ``version_symbols`` name functions that return the library's version
    string (such as ``ZSTD_versionString``) or data symbols that hold it;
    ``packed_version_symbols`` the same for a packed decimal version such as
    libxml2's ``"21304"`` (2.13.4). A host that can follow code references
    reads the text (:meth:`~.scanner.Scanner.add_version_texts`).
    ``numeric_version_symbols`` name functions that return the version as a
    number (``BrotliDecoderVersion``, ``WebPGetDecoderVersion``), decoded by
    ``numeric_version_format``: ``"decimal"`` (MAJOR*10000 + MINOR*100 +
    PATCH), ``"bytes"`` (MAJOR<<16 | MINOR<<8 | PATCH) or ``"brotli"``
    (MAJOR<<24 | MINOR<<12 | PATCH); see
    :meth:`~.scanner.Scanner.add_version_numbers`.
    ``ported_by`` lists Go module paths and Rust crate names that are ports
    of this library and reuse its strings: when the binary contains one, the
    strings are explained by it and the library is not reported.
    """

    name: str
    version_patterns: tuple[VersionPattern, ...] = ()
    constants: tuple[bytes, ...] = ()
    error_strings: tuple[str, ...] = ()
    confidence_weight: float = 1.0
    category: str = "other"
    constant_labels: tuple[str, ...] = ()
    extractor: str = ""
    string_weights: tuple[float, ...] = ()
    constant_weights: tuple[float, ...] = ()
    terminated_strings: tuple[str, ...] = ()
    symbols: tuple[str, ...] = ()
    symbol_prefixes: tuple[str, ...] = ()
    path_names: tuple[str, ...] = ()
    supersedes: tuple[str, ...] = ()
    encodings: tuple[str, ...] = ()
    min_string_hits: int = 0
    purl: str = ""
    cpe: str = ""
    version_symbols: tuple[str, ...] = ()
    packed_version_symbols: tuple[str, ...] = ()
    ported_by: tuple[str, ...] = ()
    numeric_version_symbols: tuple[str, ...] = ()
    numeric_version_format: str = ""

    def __post_init__(self) -> None:
        name = self.name
        if not isinstance(name, str) or not name or name != name.strip():
            raise SignatureError("signature name must be a non-empty string without surrounding spaces")
        if len(name) > MAX_NAME_LENGTH or not _printable(name):
            raise SignatureError(f"signature name must be 1-{MAX_NAME_LENGTH} printable ASCII characters")
        patterns = _as_tuple(self.version_patterns, f"{name}: version_patterns")
        if len(patterns) > MAX_PATTERNS:
            raise SignatureError(f"{name}: at most {MAX_PATTERNS} version patterns are allowed")
        for pattern in patterns:
            if not isinstance(pattern, VersionPattern):
                raise SignatureError(f"{name}: version patterns must be VersionPattern objects")
        if len(set(patterns)) != len(patterns):
            raise SignatureError(f"{name}: duplicate version pattern")
        strings = _check_strings(_as_tuple(self.error_strings, f"{name}: error_strings"), name)
        constants = _check_constants(_as_tuple(self.constants, f"{name}: constants"), name)
        labels = _as_tuple(self.constant_labels, f"{name}: constant_labels")
        if labels and len(labels) != len(constants):
            raise SignatureError(f"{name}: constant_labels must be empty or have one label per constant")
        for label in labels:
            if not isinstance(label, str) or len(label) > MAX_LABEL_LENGTH or not _printable(label):
                raise SignatureError(f"{name}: constant labels must be printable ASCII of at most 80 characters")
        weight = self.confidence_weight
        if not _real(weight) or not math.isfinite(weight) or not 0.0 < weight <= 1.0:
            raise SignatureError(f"{name}: confidence_weight must be a number in (0, 1]")
        if self.category not in CATEGORIES:
            raise SignatureError(f"{name}: unknown category {self.category!r}")
        if self.extractor not in EXTRACTORS:
            raise SignatureError(f"{name}: unknown extractor {self.extractor!r}")
        string_weights = _check_weights(
            _as_tuple(self.string_weights, f"{name}: string_weights"), len(strings), name, "string_weights"
        )
        constant_weights = _check_weights(
            _as_tuple(self.constant_weights, f"{name}: constant_weights"), len(constants), name, "constant_weights"
        )
        terminated = _as_tuple(self.terminated_strings, f"{name}: terminated_strings")
        for text in terminated:
            if text not in strings:
                raise SignatureError(f"{name}: terminated string {str(text)[:40]!r} is not one of the error strings")
        if len(set(terminated)) != len(terminated):
            raise SignatureError(f"{name}: duplicate terminated string")
        terminated = tuple(text for text in strings if text in terminated)  # canonical order
        symbols = _check_symbols(_as_tuple(self.symbols, f"{name}: symbols"), name, "symbols")
        prefixes = _check_symbols(_as_tuple(self.symbol_prefixes, f"{name}: symbol_prefixes"), name, "symbol_prefixes")
        path_names = _check_names(
            _as_tuple(self.path_names, f"{name}: path_names"), name, "path_names", MAX_PATH_NAMES, _PATH_NAME_RE
        )
        supersedes = _check_names(_as_tuple(self.supersedes, f"{name}: supersedes"), name, "supersedes", MAX_SUPERSEDES)
        if any(other.casefold() == name.casefold() for other in supersedes):
            raise SignatureError(f"{name}: a signature cannot supersede itself")
        encodings = _as_tuple(self.encodings, f"{name}: encodings")
        for encoding in encodings:
            if encoding not in ENCODINGS:
                raise SignatureError(f"{name}: unknown encoding {encoding!r} (use {', '.join(ENCODINGS)})")
        if len(set(encodings)) != len(encodings):
            raise SignatureError(f"{name}: duplicate encoding")
        if type(self.min_string_hits) is not int or not 0 <= self.min_string_hits <= MAX_MIN_STRING_HITS:
            raise SignatureError(f"{name}: min_string_hits must be an int in [0, {MAX_MIN_STRING_HITS}]")
        _check_purl(self.purl, name)
        _check_cpe(self.cpe, name)
        version_symbols = _check_symbols(
            _as_tuple(self.version_symbols, f"{name}: version_symbols"), name, "version_symbols"
        )
        packed_symbols = _check_symbols(
            _as_tuple(self.packed_version_symbols, f"{name}: packed_version_symbols"), name, "packed_version_symbols"
        )
        if set(version_symbols) & set(packed_symbols):
            raise SignatureError(f"{name}: a version symbol cannot be both plain and packed")
        numeric_symbols = _check_symbols(
            _as_tuple(self.numeric_version_symbols, f"{name}: numeric_version_symbols"),
            name,
            "numeric_version_symbols",
        )
        if set(numeric_symbols) & (set(version_symbols) | set(packed_symbols)):
            raise SignatureError(f"{name}: a version symbol cannot return both a string and a number")
        if self.numeric_version_format not in NUMERIC_VERSION_FORMATS:
            raise SignatureError(
                f"{name}: unknown numeric_version_format {self.numeric_version_format!r} "
                f"(use {', '.join(item for item in NUMERIC_VERSION_FORMATS if item)})"
            )
        if bool(numeric_symbols) != bool(self.numeric_version_format):
            raise SignatureError(f"{name}: numeric_version_symbols and numeric_version_format go together")
        ported_by = _check_names(
            _as_tuple(self.ported_by, f"{name}: ported_by"), name, "ported_by", MAX_PORTED_BY, _PORT_NAME_RE
        )
        strong = any(not pattern.weak for pattern in patterns)
        if not (
            strong
            or len(strings) >= 2
            or self.extractor
            or symbols
            or prefixes
            or path_names
            or version_symbols
            or packed_symbols
            or numeric_symbols
        ):
            raise SignatureError(
                f"{name}: a signature needs a non-weak version pattern, at least two error strings, "
                "symbols, path names, version symbols or an extractor"
            )
        object.__setattr__(self, "version_patterns", patterns)
        object.__setattr__(self, "error_strings", strings)
        object.__setattr__(self, "constants", constants)
        object.__setattr__(self, "constant_labels", labels)
        object.__setattr__(self, "confidence_weight", float(weight))
        object.__setattr__(self, "string_weights", string_weights)
        object.__setattr__(self, "constant_weights", constant_weights)
        object.__setattr__(self, "terminated_strings", terminated)
        object.__setattr__(self, "symbols", symbols)
        object.__setattr__(self, "symbol_prefixes", prefixes)
        object.__setattr__(self, "path_names", path_names)
        object.__setattr__(self, "supersedes", supersedes)
        object.__setattr__(self, "encodings", encodings)
        object.__setattr__(self, "version_symbols", version_symbols)
        object.__setattr__(self, "packed_version_symbols", packed_symbols)
        object.__setattr__(self, "ported_by", ported_by)
        object.__setattr__(self, "numeric_version_symbols", numeric_symbols)

    def constant_label(self, index: int) -> str:
        """Human-readable name of constant ``index``."""
        if self.constant_labels and self.constant_labels[index]:
            return self.constant_labels[index]
        value = self.constants[index]
        return f"{len(value)}-byte constant {value[:8].hex()}"

    def string_weight(self, index: int) -> float:
        """Weight of error string ``index`` (1.0 unless set)."""
        return self.string_weights[index] if self.string_weights else 1.0

    def constant_weight(self, index: int) -> float:
        """Weight of constant ``index`` (1.0 unless set)."""
        return self.constant_weights[index] if self.constant_weights else 1.0


def _check_text(value: object, what: str, limit: int = MAX_TEXT_LENGTH) -> str:
    if not isinstance(value, str):
        raise ParseError(f"{what} must be a string, not {type(value).__name__}")
    if len(value) > limit:
        raise ParseError(f"{what} is longer than {limit} characters")
    return value


def _check_count(value: object, what: str) -> int:
    if type(value) is not int or value < 0:
        raise ParseError(f"{what} must be a non-negative int")
    return value


def _check_space(value: object, what: str) -> str:
    if value != "" and value not in ADDRESS_SPACES:
        raise ParseError(f"unknown {what} {value!r}")
    return str(value)


def _check_pairs(value: object, what: str, limit: int, value_limit: int) -> tuple[tuple[str, str], ...]:
    pairs = _as_tuple(value, what, ParseError)
    if len(pairs) > limit:
        raise ParseError(f"at most {limit} {what} are allowed")
    out = []
    for pair in pairs:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise ParseError(f"{what} must be (key, value) pairs")
        key, text = pair
        _check_text(key, f"{what} key", MAX_DETAIL_KEY)
        if not key or not _printable(key):
            raise ParseError(f"{what} keys must be non-empty printable ASCII")
        _check_text(text, f"{what} value", value_limit)
        out.append((key, text))
    return tuple(out)


@dataclass(frozen=True)
class Hit:
    """One piece of evidence: where it is (absolute offset) and what was found.

    ``space`` is ``""`` when the offset is in the report's address space,
    otherwise ``"virtual"`` or ``"file"``; ``encoding`` is ``""`` for plain
    bytes and ``"utf16le"``/``"utf16be"`` for wide text.
    """

    kind: str
    offset: int
    length: int
    text: str
    space: str = ""
    encoding: str = ""

    def __post_init__(self) -> None:
        if self.kind not in HIT_KINDS:
            raise ParseError(f"unknown hit kind {self.kind!r}")
        _check_count(self.offset, "hit offset")
        _check_count(self.length, "hit length")
        _check_text(self.text, "hit text")
        _check_space(self.space, "hit address space")
        if self.encoding not in ("", "utf16le", "utf16be"):
            raise ParseError(f"unknown hit encoding {self.encoding!r}")


@dataclass(frozen=True)
class Location:
    """An address inside evidence line ``line``: ``text[start:end]`` is ``hex(offset)``."""

    line: int
    start: int
    end: int
    offset: int
    space: str = ""

    def __post_init__(self) -> None:
        for name in ("line", "start", "end", "offset"):
            _check_count(getattr(self, name), f"location {name}")
        if self.end <= self.start:
            raise ParseError("location end must be after its start")
        _check_space(self.space, "location address space")


@dataclass(frozen=True)
class LibMatch:
    """A detected library: name, best version guess, confidence and evidence.

    ``versions`` lists every distinct version that was found (``version`` is
    the most frequent one); ``evidence`` holds one human-readable line per
    distinct item and ``hits`` the located occurrences. ``locations`` mark
    the addresses written in evidence lines (so a viewer can link them),
    ``details`` are structured facts (build settings, replacements, sums,
    identifiers) and ``purl``/``cpe`` identify the component for SBOMs.
    """

    lib: str
    version: str | None
    confidence: float
    evidence: tuple[str, ...] = ()
    versions: tuple[str, ...] = ()
    category: str = "other"
    hits: tuple[Hit, ...] = ()
    details: tuple[tuple[str, str], ...] = ()
    locations: tuple[Location, ...] = ()
    purl: str = ""
    cpe: str = ""

    def __post_init__(self) -> None:
        lib = _check_text(self.lib, "library name", MAX_LIB_LENGTH)
        if not lib.strip():
            raise ParseError("library name is empty")
        if self.version is not None:
            _check_text(self.version, "version", MAX_VERSION_LENGTH)
        confidence = self.confidence
        if not _real(confidence) or not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0:
            raise ParseError("confidence must be a number in [0, 1]")
        evidence = _as_tuple(self.evidence, "evidence", ParseError)
        if len(evidence) > MAX_EVIDENCE:
            raise ParseError(f"at most {MAX_EVIDENCE} evidence lines are allowed")
        for line in evidence:
            _check_text(line, "evidence line")
        versions = _as_tuple(self.versions, "versions", ParseError)
        if len(versions) > MAX_VERSIONS:
            raise ParseError(f"at most {MAX_VERSIONS} versions are allowed")
        for version in versions:
            _check_text(version, "version", MAX_VERSION_LENGTH)
        if self.version is not None and versions and self.version not in versions:
            raise ParseError("version must be one of versions")
        if self.category not in CATEGORIES:
            raise ParseError(f"unknown category {self.category!r}")
        hits = _as_tuple(self.hits, "hits", ParseError)
        if len(hits) > MAX_HITS:
            raise ParseError(f"at most {MAX_HITS} hits are allowed")
        for hit in hits:
            if not isinstance(hit, Hit):
                raise ParseError("hits must be Hit objects")
        details = _check_pairs(self.details, "details", MAX_DETAILS, MAX_DETAIL_VALUE)
        locations = _as_tuple(self.locations, "locations", ParseError)
        if len(locations) > MAX_LOCATIONS:
            raise ParseError(f"at most {MAX_LOCATIONS} locations are allowed")
        for location in locations:
            if not isinstance(location, Location):
                raise ParseError("locations must be Location objects")
            if location.line >= len(evidence):
                raise ParseError(f"location refers to evidence line {location.line}, which does not exist")
            text = evidence[location.line]
            if location.end > len(text) or text[location.start : location.end] != f"{location.offset:#x}":
                raise ParseError("location does not match the address written in its evidence line")
        _check_text(self.purl, "purl", MAX_URL_TEMPLATE_LENGTH + MAX_VERSION_LENGTH * 3)
        _check_text(self.cpe, "cpe", MAX_URL_TEMPLATE_LENGTH + MAX_VERSION_LENGTH * 2)
        object.__setattr__(self, "confidence", float(confidence))
        object.__setattr__(self, "evidence", evidence)
        object.__setattr__(self, "versions", versions)
        object.__setattr__(self, "hits", hits)
        object.__setattr__(self, "details", details)
        object.__setattr__(self, "locations", locations)

    @property
    def first_offset(self) -> int | None:
        """Lowest evidence offset in the report's address space, if any such hit was recorded."""
        return min((hit.offset for hit in self.hits if not hit.space), default=None)

    def detail(self, key: str) -> str | None:
        """Value of the first detail called ``key``."""
        return next((value for name, value in self.details if name == key), None)


@dataclass(frozen=True)
class ScanStats:
    """Bookkeeping of one scan.

    ``limited`` lists limits that were reached (results may be incomplete),
    ``notes`` other facts about the evaluation (such as hidden candidates).
    """

    bytes_scanned: int = 0
    regions: int = 0
    signatures: int = 0
    limited: tuple[str, ...] = ()
    cancelled: bool = False
    notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _check_count(self.bytes_scanned, "bytes_scanned")
        _check_count(self.regions, "regions")
        _check_count(self.signatures, "signatures")
        limited = _as_tuple(self.limited, "limited", ParseError)
        if len(limited) > MAX_NOTES:
            raise ParseError(f"at most {MAX_NOTES} limit notes are allowed")
        for item in limited:
            _check_text(item, "limit note")
        if type(self.cancelled) is not bool:
            raise ParseError("cancelled must be a bool")
        notes = _as_tuple(self.notes, "notes", ParseError)
        if len(notes) > MAX_NOTES:
            raise ParseError(f"at most {MAX_NOTES} scan notes are allowed")
        for item in notes:
            _check_text(item, "scan note")
        object.__setattr__(self, "limited", limited)
        object.__setattr__(self, "notes", notes)


@dataclass(frozen=True)
class Report:
    """Matches plus the context needed to display, compare or re-load them.

    ``scope`` is ``""`` for a whole-binary scan or a description such as
    ``"selection 0x1000-0x2000"``; ``sha256``, ``file_format`` and ``arch``
    identify the scanned file, ``tool_version`` and ``signature_digest`` the
    plugin and signature set, ``settings`` the options used and ``created``
    the UTC time of the scan (ISO 8601).
    """

    matches: tuple[LibMatch, ...] = ()
    source: str = ""
    address_space: str = "virtual"
    notes: tuple[str, ...] = ()
    stats: ScanStats | None = None
    scope: str = ""
    sha256: str = ""
    file_format: str = ""
    arch: str = ""
    tool_version: str = ""
    signature_digest: str = ""
    settings: tuple[tuple[str, str], ...] = ()
    created: str = ""

    def __post_init__(self) -> None:
        matches = _as_tuple(self.matches, "matches", ParseError)
        for match in matches:
            if not isinstance(match, LibMatch):
                raise ParseError("matches must be LibMatch objects")
        _check_text(self.source, "source")
        if self.address_space not in ADDRESS_SPACES:
            raise ParseError(f"unknown address space {self.address_space!r}")
        notes = _as_tuple(self.notes, "notes", ParseError)
        if len(notes) > MAX_NOTES:
            raise ParseError(f"at most {MAX_NOTES} notes are allowed")
        for note in notes:
            _check_text(note, "note")
        if self.stats is not None and not isinstance(self.stats, ScanStats):
            raise ParseError("stats must be a ScanStats object")
        _check_text(self.scope, "scope", 200)
        for name in ("sha256", "signature_digest"):
            value = _check_text(getattr(self, name), name, 64)
            if value and not _HEX_DIGEST_RE.fullmatch(value):
                raise ParseError(f"{name} must be 64 lowercase hex digits")
        for name in ("file_format", "arch", "tool_version", "created"):
            _check_text(getattr(self, name), name, 64)
        settings = _check_pairs(self.settings, "settings", MAX_SETTINGS, MAX_DETAIL_VALUE)
        object.__setattr__(self, "matches", matches)
        object.__setattr__(self, "notes", notes)
        object.__setattr__(self, "settings", settings)


def iter_categories(matches: Iterable[LibMatch], categories: Iterable[str]) -> list[LibMatch]:
    """Matches whose category is in ``categories``, in their original order."""
    wanted = set(categories)
    return [match for match in matches if match.category in wanted]
