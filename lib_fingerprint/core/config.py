"""Plugin settings: schema definitions and validation of the values read back.

The settings live in the group ``lib_fingerprint`` (keys
``lib_fingerprint.<name>``). Earlier releases used the group
``libfingerprint``; every setting names its earlier key as an alias
(:func:`legacy_key`), so values saved under it keep applying.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from .models import MAX_DETAIL_VALUE, clip_text
from .scanner import ScanOptions

__all__ = [
    "DEFAULT_MAX_SCAN_MIB",
    "KEY_CONSTANTS_ALONE",
    "KEY_CUSTOM_SIGNATURES",
    "KEY_DISABLED_SIGNATURES",
    "KEY_GO_BUILDINFO",
    "KEY_MAX_SCAN_MIB",
    "KEY_MIN_CONFIDENCE",
    "KEY_MIN_STRING_HITS",
    "KEY_MIN_SYMBOL_HITS",
    "KEY_RUST_CRATES",
    "KEY_SCAN_SOURCE",
    "KEY_SOURCE_PATHS",
    "KEY_STORE_RESULTS",
    "KEY_TAG_FUNCTIONS",
    "KEY_USE_SYMBOLS",
    "KEY_WIDE_STRINGS",
    "LEGACY_SETTINGS_GROUP",
    "SCAN_SOURCES",
    "SETTINGS",
    "SETTINGS_GROUP",
    "SETTINGS_GROUP_TITLE",
    "RunConfig",
    "SettingSpec",
    "config_from_values",
    "legacy_key",
    "setting_properties",
    "settings_summary",
]

SETTINGS_GROUP = "lib_fingerprint"
SETTINGS_GROUP_TITLE = "Library Fingerprint"
#: Settings group of earlier releases; its keys are aliases of the current ones (see :func:`legacy_key`).
LEGACY_SETTINGS_GROUP = "libfingerprint"
KEY_MIN_CONFIDENCE = "lib_fingerprint.minConfidence"
KEY_MIN_STRING_HITS = "lib_fingerprint.minStringHits"
KEY_MIN_SYMBOL_HITS = "lib_fingerprint.minSymbolHits"
KEY_CONSTANTS_ALONE = "lib_fingerprint.constantsAlone"
KEY_SCAN_SOURCE = "lib_fingerprint.scanSource"
KEY_MAX_SCAN_MIB = "lib_fingerprint.maxScanMegabytes"
KEY_WIDE_STRINGS = "lib_fingerprint.wideStrings"
KEY_USE_SYMBOLS = "lib_fingerprint.useSymbols"
KEY_SOURCE_PATHS = "lib_fingerprint.sourcePaths"
KEY_CUSTOM_SIGNATURES = "lib_fingerprint.customSignatures"
KEY_DISABLED_SIGNATURES = "lib_fingerprint.disabledSignatures"
KEY_GO_BUILDINFO = "lib_fingerprint.goBuildInfo"
KEY_RUST_CRATES = "lib_fingerprint.rustCrates"
KEY_TAG_FUNCTIONS = "lib_fingerprint.tagFunctions"
KEY_STORE_RESULTS = "lib_fingerprint.storeResults"

#: ``mapped+unmapped`` scans the segments by address and then the file data no segment maps.
SCAN_SOURCES = ("mapped+unmapped", "mapped", "raw")
DEFAULT_SCAN_SOURCE = "mapped+unmapped"
DEFAULT_MIN_CONFIDENCE = 0.3
DEFAULT_MIN_STRING_HITS = 2
DEFAULT_MIN_SYMBOL_HITS = 3
DEFAULT_MAX_SCAN_MIB = 512
MAX_SCAN_MIB_LIMIT = 16384
MAX_PATH_LENGTH = 4096
MAX_DISABLED = 256


@dataclass(frozen=True)
class SettingSpec:
    """One Binary Ninja setting."""

    key: str
    kind: str
    title: str
    description: str
    default: object
    minimum: float | None = None
    maximum: float | None = None
    enum: tuple[str, ...] = ()
    enum_descriptions: tuple[str, ...] = ()
    #: ``uiSelectionAction`` ("file" adds a file chooser button in the settings UI).
    ui_selection: str = ""


SETTINGS: tuple[SettingSpec, ...] = (
    SettingSpec(
        KEY_MIN_CONFIDENCE, "number", "Minimum confidence",
        "Libraries with a lower confidence (0-1) are left out of the report; the report says how many were hidden.",
        DEFAULT_MIN_CONFIDENCE, 0.0, 1.0,
    ),
    SettingSpec(
        KEY_MIN_STRING_HITS, "number", "Strings needed without a version",
        "Distinct characteristic strings needed to report a library whose version string was not found.",
        DEFAULT_MIN_STRING_HITS, 1, 64,
    ),
    SettingSpec(
        KEY_MIN_SYMBOL_HITS, "number", "Symbols needed without a version",
        "Distinct matching symbol names (such as sqlite3_open) needed to report a library by its symbols alone.",
        DEFAULT_MIN_SYMBOL_HITS, 1, 64,
    ),
    SettingSpec(
        KEY_CONSTANTS_ALONE, "boolean", "Report constant-only matches",
        "Also report libraries seen only through lookup tables such as the AES S-box. Tables that several "
        "libraries share are reported once as an unattributed implementation. The minimum confidence does "
        "not apply to these matches.",
        False,
    ),
    SettingSpec(
        KEY_SCAN_SOURCE, "string", "Data to scan",
        "Which bytes 'Scan binary' reads.",
        DEFAULT_SCAN_SOURCE, enum=SCAN_SOURCES,
        enum_descriptions=(
            "The loaded segments (offsets are addresses), then file data that no segment maps, such as "
            "ELF .comment and PE overlays (offsets are file offsets).",
            "Only the loaded segments; offsets are addresses.",
            "The whole file as stored on disk; offsets are file offsets.",
        ),
    ),
    SettingSpec(
        KEY_MAX_SCAN_MIB, "number", "Maximum data to scan (MiB)",
        "Scanning stops after this many mebibytes; the report notes when data was skipped.",
        DEFAULT_MAX_SCAN_MIB, 1, MAX_SCAN_MIB_LIMIT,
    ),
    SettingSpec(
        KEY_WIDE_STRINGS, "boolean", "Search UTF-16 text",
        "Also search strings and version banners stored as UTF-16LE (wide) text, as on Windows.",
        True,
    ),
    SettingSpec(
        KEY_USE_SYMBOLS, "boolean", "Use symbol names",
        "Use the names Binary Ninja knows (symbol tables, exports, debug information, signature matches) as "
        "evidence, and derive Go packages and Rust crates from function names.",
        True,
    ),
    SettingSpec(
        KEY_SOURCE_PATHS, "boolean", "Read versions from source paths",
        "Report versions named by build paths such as /build/zlib-1.2.13/ and vcpkg, Conan or Nix directories.",
        True,
    ),
    SettingSpec(
        KEY_CUSTOM_SIGNATURES, "string", "Custom signature file",
        "Optional path of a JSON signature file ('Export built-in signatures' writes a starting point); its "
        "signatures are added to, replace or disable the built-in ones.",
        "", ui_selection="file",
    ),
    SettingSpec(
        KEY_DISABLED_SIGNATURES, "array", "Disabled signatures",
        "Built-in signatures to skip: names (for example 'OpenSSL') or categories (for example 'category:crypto').",
        [],
    ),
    SettingSpec(
        KEY_GO_BUILDINFO, "boolean", "Decode Go build information",
        "Report the Go toolchain version, build settings and module dependencies from the build information.",
        True,
    ),
    SettingSpec(
        KEY_RUST_CRATES, "boolean", "Report Rust crates",
        "Report crates named by Cargo registry, git and vendor source paths, and the Rust toolchain commit.",
        True,
    ),
    SettingSpec(
        KEY_TAG_FUNCTIONS, "boolean", "Tag referencing functions",
        "'Tag evidence' also tags the functions that reference an evidence location with the library name.",
        True,
    ),
    SettingSpec(
        KEY_STORE_RESULTS, "boolean", "Save results in the database",
        "Keep the last whole-binary report in the analysis database so it survives reopening the file. "
        "Selection scans are never saved.",
        True,
    ),
)

_SPECS = MappingProxyType({spec.key: spec for spec in SETTINGS})


def legacy_key(key: str) -> str:
    """The key that the setting ``key`` had in earlier releases (``libfingerprint.<name>``).

    ``""`` for a key outside the plugin's settings group.
    """
    group, dot, name = str(key).partition(".")
    if group != SETTINGS_GROUP or not dot or not name:
        return ""
    return LEGACY_SETTINGS_GROUP + "." + name


def setting_properties(spec: SettingSpec) -> str:
    """JSON properties string for ``Settings.register_setting``.

    ``aliases`` names the setting's key of earlier releases: Binary Ninja then
    reads a value saved under that key as the value of the current one (and
    rewrites the settings file with the current key), so renaming the
    settings group loses no user value.
    """
    props: dict[str, object] = {
        "title": spec.title,
        "type": spec.kind,
        "default": spec.default,
        "description": spec.description,
        "ignore": ["SettingsProjectScope"],
    }
    legacy = legacy_key(spec.key)
    if legacy:
        props["aliases"] = [legacy]
    if spec.minimum is not None:
        props["minValue"] = spec.minimum
    if spec.maximum is not None:
        props["maxValue"] = spec.maximum
    if spec.enum:
        props["enum"] = list(spec.enum)
    if spec.enum_descriptions:
        props["enumDescriptions"] = list(spec.enum_descriptions)
    if spec.ui_selection:
        props["uiSelectionAction"] = spec.ui_selection
    return json.dumps(props, sort_keys=True)


@dataclass(frozen=True)
class RunConfig:
    """Validated settings of one run."""

    scan: ScanOptions
    source: str = DEFAULT_SCAN_SOURCE
    max_scan_bytes: int = DEFAULT_MAX_SCAN_MIB << 20
    custom_signatures: str = ""
    store_results: bool = True
    disabled: tuple[str, ...] = ()
    use_symbols: bool = True
    tag_functions: bool = True


_MAX_SHOWN = 80


def _show(value: object) -> str:
    """Bounded ``repr`` for problem messages (values come from user settings)."""
    try:
        text = repr(value)
    except Exception:  # e.g. an int with more digits than ``sys.get_int_max_str_digits``
        return f"<{type(value).__name__}>"
    return text if len(text) <= _MAX_SHOWN else text[: _MAX_SHOWN - 3] + "..."


def _number(value: object, spec: SettingSpec, problems: list[str], integer: bool) -> float:
    default = float(spec.default)  # type: ignore[arg-type]
    # ``math.isfinite`` converts to float, which overflows for huge ints; ints are always finite.
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or (isinstance(value, float) and not math.isfinite(value))
    ):
        problems.append(f"{spec.key}: {_show(value)} is not a number; using {spec.default}")
        return default
    if integer and value != int(value):
        problems.append(f"{spec.key}: {_show(value)} is not a whole number; using {spec.default}")
        return default
    low = spec.minimum if spec.minimum is not None else -math.inf
    high = spec.maximum if spec.maximum is not None else math.inf
    if not low <= value <= high:
        problems.append(f"{spec.key}: {_show(value)} is outside [{low:g}, {high:g}]; using {spec.default}")
        return default
    return float(value)


def _flag(value: object, spec: SettingSpec, problems: list[str]) -> bool:
    if isinstance(value, bool):
        return value
    problems.append(f"{spec.key}: {_show(value)} is not a boolean; using {spec.default}")
    return bool(spec.default)


def _names(value: object, spec: SettingSpec, problems: list[str]) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        problems.append(f"{spec.key}: {_show(value)} is not a list of names; ignoring it")
        return ()
    out = []
    for item in value:
        if not isinstance(item, str) or len(item) > 120 or "\x00" in item:
            problems.append(f"{spec.key}: entry {_show(item)} is not a usable name; ignoring it")
            continue
        text = item.strip()
        if text and text not in out:
            out.append(text)
    if len(out) > MAX_DISABLED:
        problems.append(f"{spec.key}: only the first {MAX_DISABLED} entries are used")
        out = out[:MAX_DISABLED]
    return tuple(out)


def config_from_values(values: Mapping[str, object]) -> tuple[RunConfig, list[str]]:
    """Build a :class:`RunConfig` from raw setting values.

    Missing keys use their defaults; invalid values fall back to the default
    and add a message to the returned problem list.
    """
    problems: list[str] = []

    def get(key: str) -> object:
        return values.get(key, _SPECS[key].default)

    min_confidence = _number(get(KEY_MIN_CONFIDENCE), _SPECS[KEY_MIN_CONFIDENCE], problems, False)
    min_strings = int(_number(get(KEY_MIN_STRING_HITS), _SPECS[KEY_MIN_STRING_HITS], problems, True))
    min_symbols = int(_number(get(KEY_MIN_SYMBOL_HITS), _SPECS[KEY_MIN_SYMBOL_HITS], problems, True))
    max_mib = int(_number(get(KEY_MAX_SCAN_MIB), _SPECS[KEY_MAX_SCAN_MIB], problems, True))
    constants_alone = _flag(get(KEY_CONSTANTS_ALONE), _SPECS[KEY_CONSTANTS_ALONE], problems)
    wide = _flag(get(KEY_WIDE_STRINGS), _SPECS[KEY_WIDE_STRINGS], problems)
    use_symbols = _flag(get(KEY_USE_SYMBOLS), _SPECS[KEY_USE_SYMBOLS], problems)
    source_paths = _flag(get(KEY_SOURCE_PATHS), _SPECS[KEY_SOURCE_PATHS], problems)
    go_buildinfo = _flag(get(KEY_GO_BUILDINFO), _SPECS[KEY_GO_BUILDINFO], problems)
    rust_crates = _flag(get(KEY_RUST_CRATES), _SPECS[KEY_RUST_CRATES], problems)
    tag_functions = _flag(get(KEY_TAG_FUNCTIONS), _SPECS[KEY_TAG_FUNCTIONS], problems)
    store_results = _flag(get(KEY_STORE_RESULTS), _SPECS[KEY_STORE_RESULTS], problems)
    disabled = _names(get(KEY_DISABLED_SIGNATURES), _SPECS[KEY_DISABLED_SIGNATURES], problems)
    source = get(KEY_SCAN_SOURCE)
    if source not in SCAN_SOURCES:
        problems.append(
            f"{KEY_SCAN_SOURCE}: {_show(source)} is not one of {', '.join(SCAN_SOURCES)}; using '{DEFAULT_SCAN_SOURCE}'"
        )
        source = DEFAULT_SCAN_SOURCE
    custom = get(KEY_CUSTOM_SIGNATURES)
    if not isinstance(custom, str) or len(custom) > MAX_PATH_LENGTH or "\x00" in custom:
        problems.append(f"{KEY_CUSTOM_SIGNATURES}: not a usable path; ignoring it")
        custom = ""
    # Every value was range-checked above, so ScanOptions accepts it.
    options = ScanOptions(
        min_confidence=min_confidence,
        min_string_hits=min_strings,
        constants_alone=constants_alone,
        go_buildinfo=go_buildinfo,
        rust_crates=rust_crates,
        min_symbol_hits=min_symbols,
        encodings=("ascii", "utf16le") if wide else ("ascii",),
        source_paths=source_paths,
        symbol_modules=use_symbols,
    )
    config = RunConfig(
        scan=options,
        source=str(source),
        max_scan_bytes=max_mib << 20,
        custom_signatures=custom.strip(),
        store_results=store_results,
        disabled=disabled,
        use_symbols=use_symbols,
        tag_functions=tag_functions,
    )
    return config, problems


def _onoff(value: bool) -> str:
    return "on" if value else "off"


def settings_summary(config: RunConfig) -> tuple[tuple[str, str], ...]:
    """The options of a run as ``(name, value)`` pairs for the report header."""
    scan = config.scan
    pairs = [
        ("min confidence", f"{scan.min_confidence:.2f}"),
        ("strings needed", str(scan.min_string_hits)),
        ("symbols needed", str(scan.min_symbol_hits)),
        ("constants alone", _onoff(scan.constants_alone)),
        ("data", config.source),
        ("limit", f"{config.max_scan_bytes >> 20} MiB"),
        ("UTF-16", _onoff("utf16le" in scan.encodings)),
        ("symbols", _onoff(config.use_symbols)),
        ("source paths", _onoff(scan.source_paths)),
        ("Go build info", _onoff(scan.go_buildinfo)),
        ("Rust crates", _onoff(scan.rust_crates)),
        # A path may be longer than a report setting value can be.
        ("custom signatures", clip_text(config.custom_signatures, MAX_DETAIL_VALUE) or "none"),
    ]
    if config.disabled:
        pairs.append(("disabled", ", ".join(config.disabled)[:400]))
    return tuple(pairs)
