"""JSON signature files: user-supplied signatures and an export of the built-ins.

Format::

    {
      "format": "lib-fingerprint-signatures",
      "format_version": 2,
      "signatures": [
        {
          "name": "examplelib",
          "category": "other",
          "confidence_weight": 1.0,
          "version_patterns": [{"regex": "examplelib v(\\\\d+\\\\.\\\\d+)", "group": 1}],
          "error_strings": ["examplelib: out of memory", {"text": "bad header", "terminated": true}],
          "constants": [{"hex": "0011223344556677", "label": "example table"}],
          "symbols": ["examplelib_init"],
          "symbol_prefixes": ["exlib_"],
          "path_names": ["examplelib"],
          "purl": "pkg:generic/examplelib@{version}"
        },
        {"name": "OpenSSL", "disabled": true}
      ]
    }

Optional signature keys: ``category``, ``confidence_weight``,
``version_patterns`` (``regex``, ``group``, ``anchor``, ``template``,
``weak``, ``identifier``, ``label``, ``near``, ``distance``,
``encodings``), ``error_strings`` (strings, or objects with ``text``,
``terminated`` and ``weight``), ``constants`` (``hex``, ``label``,
``weight``), ``symbols``, ``symbol_prefixes``, ``path_names``,
``supersedes``, ``encodings``, ``min_string_hits``, ``purl``, ``cpe``,
``extractor``, ``version_symbols``, ``packed_version_symbols``,
``numeric_version_symbols`` with ``numeric_version_format``, and
``ported_by``. An entry ``{"name": ..., "disabled": true}`` switches off the
built-in signature of that name. Format version 1 files are read as well.

Unknown keys are rejected so that typos do not silently disable evidence.
Every value goes through the validation of :mod:`.models` (regexes through
:mod:`.regexcheck`).
"""

from __future__ import annotations

import hashlib
import string
from collections.abc import Iterable
from typing import Any

from . import jsonsafe
from .errors import ParseError, SignatureError
from .models import MAX_CONSTANT_LENGTH, LibSignature, VersionPattern

__all__ = [
    "FORMAT",
    "FORMAT_VERSION",
    "MAX_SIGNATURE_FILE_BYTES",
    "MAX_SIGNATURES",
    "parse_signature_file",
    "signature_digest",
    "signature_from_dict",
    "signature_to_dict",
    "signatures_from_json",
    "signatures_to_json",
]

FORMAT = "lib-fingerprint-signatures"
FORMAT_VERSION = 2
MAX_SIGNATURE_FILE_BYTES = 4 << 20
MAX_SIGNATURES = 1024

_TOP_KEYS = frozenset({"format", "format_version", "signatures"})
_SIG_KEYS = frozenset(
    {
        "name",
        "category",
        "confidence_weight",
        "version_patterns",
        "error_strings",
        "constants",
        "extractor",
        "symbols",
        "symbol_prefixes",
        "path_names",
        "supersedes",
        "encodings",
        "min_string_hits",
        "purl",
        "cpe",
        "version_symbols",
        "packed_version_symbols",
        "numeric_version_symbols",
        "numeric_version_format",
        "ported_by",
    }
)
_DISABLED_KEYS = frozenset({"name", "disabled"})
_PATTERN_KEYS = frozenset(
    {"regex", "group", "anchor", "template", "weak", "identifier", "label", "near", "distance", "encodings"}
)
_STRING_KEYS = frozenset({"text", "terminated", "weight"})
_CONSTANT_KEYS = frozenset({"hex", "label", "weight"})
_LIST_KEYS = (
    "symbols",
    "symbol_prefixes",
    "path_names",
    "supersedes",
    "encodings",
    "version_symbols",
    "packed_version_symbols",
    "numeric_version_symbols",
    "ported_by",
)
_HEX = frozenset(string.hexdigits)
_MAX_LIST = 512


def _pattern_to_dict(pattern: VersionPattern) -> dict[str, Any]:
    out: dict[str, Any] = {"regex": pattern.regex, "group": pattern.group}
    if pattern.anchor:
        out["anchor"] = pattern.anchor
    if pattern.template:
        out["template"] = pattern.template
    if pattern.weak:
        out["weak"] = True
    if pattern.identifier:
        out["identifier"] = True
    if pattern.label:
        out["label"] = pattern.label
    if pattern.near:
        out["near"] = pattern.near
        out["distance"] = pattern.distance
    if pattern.encodings:
        out["encodings"] = list(pattern.encodings)
    return out


def signature_to_dict(sig: LibSignature) -> dict[str, Any]:
    """The JSON object of ``sig``; optional keys are written only when they differ from their default."""
    constants = []
    for index, value in enumerate(sig.constants):
        item: dict[str, Any] = {"hex": value.hex()}
        if sig.constant_labels and sig.constant_labels[index]:
            item["label"] = sig.constant_labels[index]
        if sig.constant_weight(index) != 1.0:
            item["weight"] = sig.constant_weight(index)
        constants.append(item)
    strings: list[Any] = []
    terminated = set(sig.terminated_strings)
    for index, text in enumerate(sig.error_strings):
        weight = sig.string_weight(index)
        if text in terminated or weight != 1.0:
            entry: dict[str, Any] = {"text": text}
            if text in terminated:
                entry["terminated"] = True
            if weight != 1.0:
                entry["weight"] = weight
            strings.append(entry)
        else:
            strings.append(text)
    out: dict[str, Any] = {
        "name": sig.name,
        "category": sig.category,
        "confidence_weight": sig.confidence_weight,
        "version_patterns": [_pattern_to_dict(pattern) for pattern in sig.version_patterns],
        "error_strings": strings,
        "constants": constants,
    }
    if sig.extractor:
        out["extractor"] = sig.extractor
    for key in _LIST_KEYS:
        values = getattr(sig, key)
        if values:
            out[key] = list(values)
    if sig.min_string_hits:
        out["min_string_hits"] = sig.min_string_hits
    if sig.numeric_version_format:
        out["numeric_version_format"] = sig.numeric_version_format
    if sig.purl:
        out["purl"] = sig.purl
    if sig.cpe:
        out["cpe"] = sig.cpe
    return out


def signatures_to_json(signatures: Iterable[LibSignature]) -> str:
    """Deterministic signature file for ``signatures``."""
    items = []
    for sig in signatures:
        if not isinstance(sig, LibSignature):
            raise SignatureError("signatures must be LibSignature objects")
        items.append(signature_to_dict(sig))
    return jsonsafe.dumps({"format": FORMAT, "format_version": FORMAT_VERSION, "signatures": items})


def signature_digest(signatures: Iterable[LibSignature]) -> str:
    """SHA-256 (hex) of the canonical signature file of ``signatures``: identifies a signature set."""
    return hashlib.sha256(signatures_to_json(signatures).encode("ascii")).hexdigest()


def _require_keys(obj: dict[str, Any], allowed: frozenset[str], path: str) -> None:
    unknown = sorted(set(obj) - allowed)
    if unknown:
        raise ParseError(f"{path}: unknown key(s) {', '.join(repr(key[:40]) for key in unknown[:5])}")


def _get(obj: dict[str, Any], key: str, kind: type | tuple[type, ...], path: str, default: Any = ...) -> Any:
    if key not in obj:
        if default is ...:
            raise ParseError(f"{path}: missing key {key!r}")
        return default
    value = obj[key]
    kinds = kind if isinstance(kind, tuple) else (kind,)
    if isinstance(value, bool) and bool not in kinds:
        raise ParseError(f"{path}.{key}: unexpected boolean")
    if not isinstance(value, kinds):
        raise ParseError(f"{path}.{key}: unexpected type {type(value).__name__}")
    return value


def _pattern_from_dict(obj: Any, path: str) -> VersionPattern:
    if not isinstance(obj, dict):
        raise ParseError(f"{path}: expected an object")
    _require_keys(obj, _PATTERN_KEYS, path)
    return VersionPattern(
        regex=_get(obj, "regex", str, path),
        group=_get(obj, "group", int, path, 1),
        anchor=_get(obj, "anchor", str, path, ""),
        template=_get(obj, "template", str, path, ""),
        weak=_get(obj, "weak", bool, path, False),
        identifier=_get(obj, "identifier", bool, path, False),
        near=_get(obj, "near", str, path, ""),
        distance=_get(obj, "distance", int, path, 0),
        encodings=_string_list(obj, "encodings", path),
        label=_get(obj, "label", str, path, ""),
    )


def _constant_from_dict(obj: Any, path: str) -> tuple[bytes, str, float]:
    if not isinstance(obj, dict):
        raise ParseError(f"{path}: expected an object")
    _require_keys(obj, _CONSTANT_KEYS, path)
    text = _get(obj, "hex", str, path)
    if len(text) > 2 * MAX_CONSTANT_LENGTH:
        raise ParseError(f"{path}.hex: longer than {MAX_CONSTANT_LENGTH} bytes")
    if len(text) % 2 or not all(ch in _HEX for ch in text):
        raise ParseError(f"{path}.hex: expected an even number of hex digits")
    return bytes.fromhex(text), _get(obj, "label", str, path, ""), _get(obj, "weight", (int, float), path, 1.0)


def _string_from_item(item: Any, path: str) -> tuple[str, bool, float]:
    if isinstance(item, str):
        return item, False, 1.0
    if not isinstance(item, dict):
        raise ParseError(f"{path}: expected a string or an object")
    _require_keys(item, _STRING_KEYS, path)
    return (
        _get(item, "text", str, path),
        _get(item, "terminated", bool, path, False),
        _get(item, "weight", (int, float), path, 1.0),
    )


def _string_list(obj: dict[str, Any], key: str, path: str) -> tuple[str, ...]:
    values = _get(obj, key, list, path, [])
    if len(values) > _MAX_LIST:
        raise ParseError(f"{path}.{key}: more than {_MAX_LIST} entries")
    for index, value in enumerate(values):
        if not isinstance(value, str):
            raise ParseError(f"{path}.{key}[{index}]: expected a string")
    return tuple(values)


def signature_from_dict(obj: Any, path: str = "signature") -> LibSignature:
    """Inverse of :func:`signature_to_dict`."""
    if not isinstance(obj, dict):
        raise ParseError(f"{path}: expected an object")
    _require_keys(obj, _SIG_KEYS, path)
    patterns_raw = _get(obj, "version_patterns", list, path, [])
    strings_raw = _get(obj, "error_strings", list, path, [])
    constants_raw = _get(obj, "constants", list, path, [])
    lists = {key: _string_list(obj, key, path) for key in _LIST_KEYS}
    try:
        patterns = tuple(
            _pattern_from_dict(item, f"{path}.version_patterns[{index}]") for index, item in enumerate(patterns_raw[:64])
        )
        if len(patterns_raw) > 64:
            raise SignatureError("too many version patterns")
        strings = [_string_from_item(item, f"{path}.error_strings[{index}]") for index, item in enumerate(strings_raw[:256])]
        if len(strings_raw) > 256:
            raise SignatureError("too many error strings")
        constants = [_constant_from_dict(item, f"{path}.constants[{index}]") for index, item in enumerate(constants_raw[:128])]
        if len(constants_raw) > 128:
            raise SignatureError("too many constants")
        labels = tuple(label for _value, label, _weight in constants)
        string_weights = tuple(float(weight) for _text, _term, weight in strings)
        constant_weights = tuple(float(weight) for _value, _label, weight in constants)
        return LibSignature(
            name=_get(obj, "name", str, path),
            version_patterns=patterns,
            constants=tuple(value for value, _label, _weight in constants),
            error_strings=tuple(text for text, _term, _weight in strings),
            confidence_weight=_get(obj, "confidence_weight", (int, float), path, 1.0),
            category=_get(obj, "category", str, path, "other"),
            constant_labels=labels if any(labels) else (),
            extractor=_get(obj, "extractor", str, path, ""),
            string_weights=string_weights if any(weight != 1.0 for weight in string_weights) else (),
            constant_weights=constant_weights if any(weight != 1.0 for weight in constant_weights) else (),
            terminated_strings=tuple(text for text, term, _weight in strings if term),
            min_string_hits=_get(obj, "min_string_hits", int, path, 0),
            numeric_version_format=_get(obj, "numeric_version_format", str, path, ""),
            purl=_get(obj, "purl", str, path, ""),
            cpe=_get(obj, "cpe", str, path, ""),
            **lists,
        )
    except ParseError as exc:
        message = str(exc)
        if message.startswith(path):
            raise
        raise SignatureError(f"{path}: {message}") from None


def _disabled_entry(obj: dict[str, Any], path: str) -> str:
    _require_keys(obj, _DISABLED_KEYS, path)
    name = _get(obj, "name", str, path)
    if _get(obj, "disabled", bool, path) is not True:
        raise ParseError(f"{path}.disabled: must be true (leave the key out to keep the signature)")
    if not name.strip() or len(name) > 80:
        raise ParseError(f"{path}.name: expected a signature name")
    return name.strip()


def parse_signature_file(
    text: str | bytes, *, max_bytes: int = MAX_SIGNATURE_FILE_BYTES
) -> tuple[tuple[LibSignature, ...], tuple[str, ...]]:
    """Load and validate a signature file: ``(signatures, names of disabled built-ins)``."""
    document = jsonsafe.loads(text, max_bytes=max_bytes)
    if not isinstance(document, dict):
        raise ParseError("signature file: expected a JSON object")
    _require_keys(document, _TOP_KEYS, "signature file")
    if document.get("format") != FORMAT:
        raise ParseError(f"signature file: not a {FORMAT} document")
    version = _get(document, "format_version", int, "signature file")
    if not 1 <= version <= FORMAT_VERSION:
        raise ParseError(f"signature file: unsupported format_version {version}")
    items = _get(document, "signatures", list, "signature file")
    if len(items) > MAX_SIGNATURES:
        raise ParseError(f"signature file: more than {MAX_SIGNATURES} signatures")
    signatures = []
    disabled = []
    for index, item in enumerate(items):
        path = f"signatures[{index}]"
        if isinstance(item, dict) and "disabled" in item:
            disabled.append(_disabled_entry(item, path))
        else:
            signatures.append(signature_from_dict(item, path))
    names: set[str] = set()
    for name in [sig.name for sig in signatures] + disabled:
        key = name.casefold()
        if key in names:
            raise SignatureError(f"signature file: duplicate signature name {name!r}")
        names.add(key)
    return tuple(signatures), tuple(disabled)


def signatures_from_json(text: str | bytes, *, max_bytes: int = MAX_SIGNATURE_FILE_BYTES) -> tuple[LibSignature, ...]:
    """Load and validate a signature file; ``disabled`` entries are checked but not returned."""
    return parse_signature_file(text, max_bytes=max_bytes)[0]
