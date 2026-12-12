from __future__ import annotations

import dataclasses
import json
import math

import pytest

from lib_fingerprint.core import config
from lib_fingerprint.core.config import (
    DEFAULT_MAX_SCAN_MIB,
    KEY_CONSTANTS_ALONE,
    KEY_CUSTOM_SIGNATURES,
    KEY_DISABLED_SIGNATURES,
    KEY_GO_BUILDINFO,
    KEY_MAX_SCAN_MIB,
    KEY_MIN_CONFIDENCE,
    KEY_MIN_STRING_HITS,
    KEY_MIN_SYMBOL_HITS,
    KEY_RUST_CRATES,
    KEY_SCAN_SOURCE,
    KEY_SOURCE_PATHS,
    KEY_STORE_RESULTS,
    KEY_TAG_FUNCTIONS,
    KEY_USE_SYMBOLS,
    KEY_WIDE_STRINGS,
    SCAN_SOURCES,
    SETTINGS,
    SETTINGS_GROUP,
    SETTINGS_GROUP_TITLE,
    RunConfig,
    SettingSpec,
    config_from_values,
    legacy_key,
    setting_properties,
    settings_summary,
)
from lib_fingerprint.core.scanner import ScanOptions

BOOL_KEYS = (
    KEY_CONSTANTS_ALONE, KEY_GO_BUILDINFO, KEY_RUST_CRATES, KEY_STORE_RESULTS, KEY_WIDE_STRINGS, KEY_USE_SYMBOLS,
    KEY_SOURCE_PATHS, KEY_TAG_FUNCTIONS,
)
NUMBER_KEYS = (KEY_MIN_CONFIDENCE, KEY_MIN_STRING_HITS, KEY_MIN_SYMBOL_HITS, KEY_MAX_SCAN_MIB)


def spec_for(key):
    return next(spec for spec in SETTINGS if spec.key == key)


def only_problem(problems, key):
    assert len(problems) == 1, problems
    assert problems[0].startswith(key + ":")
    return problems[0]


# --- schema -----------------------------------------------------------------


def test_every_key_is_in_the_group_and_unique():
    keys = [spec.key for spec in SETTINGS]
    assert len(keys) == len(set(keys)) == 15
    assert all(key.startswith(SETTINGS_GROUP + ".") for key in keys)
    assert SETTINGS_GROUP_TITLE == "Library Fingerprint"
    assert set(keys) == {
        KEY_MIN_CONFIDENCE, KEY_MIN_STRING_HITS, KEY_MIN_SYMBOL_HITS, KEY_CONSTANTS_ALONE, KEY_SCAN_SOURCE,
        KEY_MAX_SCAN_MIB, KEY_WIDE_STRINGS, KEY_USE_SYMBOLS, KEY_SOURCE_PATHS, KEY_CUSTOM_SIGNATURES,
        KEY_DISABLED_SIGNATURES, KEY_GO_BUILDINFO, KEY_RUST_CRATES, KEY_TAG_FUNCTIONS, KEY_STORE_RESULTS,
    }
    assert set(config.__all__) <= set(dir(config))


def test_spec_kinds_match_their_defaults():
    for spec in SETTINGS:
        assert spec.kind in {"number", "boolean", "string", "array"}
        assert spec.title and spec.description
        if spec.kind == "boolean":
            assert isinstance(spec.default, bool)
        elif spec.kind == "string":
            assert isinstance(spec.default, str)
        elif spec.kind == "array":
            assert spec.default == []
        else:
            assert isinstance(spec.default, (int, float)) and not isinstance(spec.default, bool)
            assert spec.minimum is not None and spec.maximum is not None
            assert spec.minimum <= spec.default <= spec.maximum
    assert spec_for(KEY_SCAN_SOURCE).enum == SCAN_SOURCES == ("mapped+unmapped", "mapped", "raw")
    assert spec_for(KEY_SCAN_SOURCE).default == "mapped+unmapped"
    assert len(spec_for(KEY_SCAN_SOURCE).enum_descriptions) == len(SCAN_SOURCES)
    assert spec_for(KEY_MAX_SCAN_MIB).default == DEFAULT_MAX_SCAN_MIB


def test_setting_spec_is_frozen():
    spec = spec_for(KEY_MIN_CONFIDENCE)
    with pytest.raises(dataclasses.FrozenInstanceError):
        spec.default = 0.9  # type: ignore[misc]


def test_setting_properties_number_with_bounds():
    props = json.loads(setting_properties(spec_for(KEY_MIN_CONFIDENCE)))
    assert props == {
        "title": "Minimum confidence",
        "type": "number",
        "default": 0.3,
        "description": spec_for(KEY_MIN_CONFIDENCE).description,
        "ignore": ["SettingsProjectScope"],
        "aliases": ["libfingerprint.minConfidence"],
        "minValue": 0.0,
        "maxValue": 1.0,
    }


def test_setting_properties_enum_string():
    props = json.loads(setting_properties(spec_for(KEY_SCAN_SOURCE)))
    assert props["type"] == "string"
    assert props["enum"] == ["mapped+unmapped", "mapped", "raw"]
    assert props["default"] == "mapped+unmapped"
    assert len(props["enumDescriptions"]) == 3 and "file offsets" in props["enumDescriptions"][0]
    assert "minValue" not in props and "maxValue" not in props


def test_setting_properties_array():
    props = json.loads(setting_properties(spec_for(KEY_DISABLED_SIGNATURES)))
    assert props["type"] == "array" and props["default"] == []
    # Only properties of Binary Ninja's documented settings schema are used.
    assert set(props) == {"title", "type", "default", "description", "ignore", "aliases"}


def test_custom_signature_file_has_a_file_chooser():
    props = json.loads(setting_properties(spec_for(KEY_CUSTOM_SIGNATURES)))
    assert props["uiSelectionAction"] == "file"


def test_only_documented_schema_properties_are_used():
    documented = {"title", "type", "default", "description", "ignore", "minValue", "maxValue", "enum",
                  "enumDescriptions", "uiSelectionAction", "aliases"}
    for spec in SETTINGS:
        assert set(json.loads(setting_properties(spec))) <= documented


#: The keys released versions used (group ``libfingerprint``). Values users saved under them must keep applying.
RELEASED_KEYS = {
    "libfingerprint.minConfidence", "libfingerprint.minStringHits", "libfingerprint.minSymbolHits",
    "libfingerprint.constantsAlone", "libfingerprint.scanSource", "libfingerprint.maxScanMegabytes",
    "libfingerprint.wideStrings", "libfingerprint.useSymbols", "libfingerprint.sourcePaths",
    "libfingerprint.customSignatures", "libfingerprint.disabledSignatures", "libfingerprint.goBuildInfo",
    "libfingerprint.rustCrates", "libfingerprint.tagFunctions", "libfingerprint.storeResults",
}


def test_settings_use_the_package_name_and_alias_every_released_key():
    assert SETTINGS_GROUP == "lib_fingerprint" and config.LEGACY_SETTINGS_GROUP == "libfingerprint"
    aliases = {}
    for spec in SETTINGS:
        assert spec.key.startswith("lib_fingerprint.")
        (alias,) = json.loads(setting_properties(spec))["aliases"]
        assert alias == legacy_key(spec.key) == "libfingerprint." + spec.key.split(".", 1)[1]
        aliases[alias] = spec.key
    # Every key a released version registered is the alias of exactly one current key.
    assert set(aliases) == RELEASED_KEYS and len(set(aliases.values())) == len(RELEASED_KEYS)


@pytest.mark.parametrize("key", ["other.minConfidence", "lib_fingerprint", "lib_fingerprint.", "", "libfingerprint.x"])
def test_legacy_key_is_empty_outside_the_settings_group(key):
    assert legacy_key(key) == ""
    assert "aliases" not in json.loads(setting_properties(SettingSpec(key, "boolean", "T", "D", True)))


def test_setting_properties_plain_boolean_and_string():
    props = json.loads(setting_properties(spec_for(KEY_STORE_RESULTS)))
    assert props["type"] == "boolean" and props["default"] is True
    assert not {"minValue", "maxValue", "enum"} & set(props)
    props = json.loads(setting_properties(spec_for(KEY_CUSTOM_SIGNATURES)))
    assert props["type"] == "string" and props["default"] == ""
    assert not {"minValue", "maxValue", "enum"} & set(props)


def test_setting_properties_only_one_bound_and_is_deterministic():
    low_only = SettingSpec("g.low", "number", "Low", "only a minimum", 5, minimum=0)
    high_only = SettingSpec("g.high", "number", "High", "only a maximum", 5, maximum=10)
    low = json.loads(setting_properties(low_only))
    high = json.loads(setting_properties(high_only))
    assert low["minValue"] == 0 and "maxValue" not in low
    assert high["maxValue"] == 10 and "minValue" not in high
    # sort_keys makes the string stable, so re-registration compares equal.
    text = setting_properties(low_only)
    assert text == setting_properties(low_only)
    assert list(json.loads(text)) == sorted(json.loads(text))


def test_every_builtin_spec_serializes():
    for spec in SETTINGS:
        props = json.loads(setting_properties(spec))
        assert props["title"] == spec.title and props["type"] == spec.kind


# --- config_from_values: valid input ------------------------------------------


def test_defaults_when_nothing_is_set():
    cfg, problems = config_from_values({})
    assert problems == []
    assert cfg == RunConfig(
        scan=ScanOptions(min_confidence=0.3, min_string_hits=2, constants_alone=False,
                         go_buildinfo=True, rust_crates=True, min_symbol_hits=3,
                         encodings=("ascii", "utf16le"), source_paths=True, symbol_modules=True),
        source="mapped+unmapped",
        max_scan_bytes=512 << 20,
        custom_signatures="",
        store_results=True,
        disabled=(),
        use_symbols=True,
        tag_functions=True,
    )
    assert cfg.max_scan_bytes == 536_870_912


def test_all_values_applied():
    cfg, problems = config_from_values({
        KEY_MIN_CONFIDENCE: 0.75,
        KEY_MIN_STRING_HITS: 5,
        KEY_CONSTANTS_ALONE: True,
        KEY_SCAN_SOURCE: "raw",
        KEY_MAX_SCAN_MIB: 3,
        KEY_CUSTOM_SIGNATURES: "  sigs/extra.json \n",
        KEY_GO_BUILDINFO: False,
        KEY_RUST_CRATES: False,
        KEY_STORE_RESULTS: False,
        KEY_MIN_SYMBOL_HITS: 5.0,
        KEY_WIDE_STRINGS: False,
        KEY_USE_SYMBOLS: False,
        KEY_SOURCE_PATHS: False,
        KEY_TAG_FUNCTIONS: False,
        KEY_DISABLED_SIGNATURES: ["OpenSSL", " category:crypto ", "", "OpenSSL"],
    })
    assert problems == []
    assert cfg.scan.min_symbol_hits == 5 and cfg.scan.encodings == ("ascii",)
    assert cfg.use_symbols is False and cfg.scan.symbol_modules is False and cfg.scan.source_paths is False
    assert cfg.tag_functions is False
    assert cfg.disabled == ("OpenSSL", "category:crypto")
    assert cfg.scan.min_confidence == 0.75
    assert cfg.scan.min_string_hits == 5 and type(cfg.scan.min_string_hits) is int
    assert cfg.scan.constants_alone is True
    assert cfg.scan.go_buildinfo is False and cfg.scan.rust_crates is False
    assert cfg.source == "raw"
    assert cfg.max_scan_bytes == 3 * 1024 * 1024
    assert cfg.custom_signatures == "sigs/extra.json"
    assert cfg.store_results is False


def test_unrelated_keys_are_ignored():
    cfg, problems = config_from_values({"other.plugin.key": "junk", KEY_SCAN_SOURCE: "raw"})
    assert problems == [] and cfg.source == "raw"


@pytest.mark.parametrize("key,value,attr,expected", [
    (KEY_MIN_CONFIDENCE, 0, "min_confidence", 0.0),
    (KEY_MIN_CONFIDENCE, 1, "min_confidence", 1.0),
    (KEY_MIN_CONFIDENCE, 0.0, "min_confidence", 0.0),
    (KEY_MIN_CONFIDENCE, 1.0, "min_confidence", 1.0),
    (KEY_MIN_STRING_HITS, 1, "min_string_hits", 1),
    (KEY_MIN_STRING_HITS, 64, "min_string_hits", 64),
    (KEY_MIN_STRING_HITS, 7.0, "min_string_hits", 7),  # Binary Ninja hands numbers back as doubles
])
def test_number_bounds_are_inclusive(key, value, attr, expected):
    cfg, problems = config_from_values({key: value})
    assert problems == []
    got = getattr(cfg.scan, attr)
    assert got == expected and type(got) is type(expected)


@pytest.mark.parametrize("mib", [1, 1.0, 16384, 16384.0])
def test_max_scan_bounds_are_inclusive(mib):
    cfg, problems = config_from_values({KEY_MAX_SCAN_MIB: mib})
    assert problems == []
    assert cfg.max_scan_bytes == int(mib) << 20 and type(cfg.max_scan_bytes) is int


@pytest.mark.parametrize("source", SCAN_SOURCES)
def test_each_scan_source_accepted(source):
    cfg, problems = config_from_values({KEY_SCAN_SOURCE: source})
    assert problems == [] and cfg.source == source


def test_custom_path_at_length_limit_is_kept():
    path = "a" * config.MAX_PATH_LENGTH
    cfg, problems = config_from_values({KEY_CUSTOM_SIGNATURES: path})
    assert problems == [] and cfg.custom_signatures == path


def test_whitespace_only_custom_path_means_none():
    cfg, problems = config_from_values({KEY_CUSTOM_SIGNATURES: " \t\n"})
    assert problems == [] and cfg.custom_signatures == ""


# --- config_from_values: invalid input falls back -----------------------------


@pytest.mark.parametrize("value", ["0.5", None, [0.5], True, False, math.nan, math.inf, -math.inf, 1 + 2j])
def test_min_confidence_not_a_number(value):
    cfg, problems = config_from_values({KEY_MIN_CONFIDENCE: value})
    message = only_problem(problems, KEY_MIN_CONFIDENCE)
    assert "is not a number; using 0.3" in message
    assert cfg.scan.min_confidence == 0.3


@pytest.mark.parametrize("value,shown", [(-0.01, "-0.01"), (1.0000001, "1.0000001"), (2, "2")])
def test_min_confidence_out_of_range(value, shown):
    cfg, problems = config_from_values({KEY_MIN_CONFIDENCE: value})
    message = only_problem(problems, KEY_MIN_CONFIDENCE)
    assert message == f"{KEY_MIN_CONFIDENCE}: {shown} is outside [0, 1]; using 0.3"
    assert cfg.scan.min_confidence == 0.3


@pytest.mark.parametrize("value", [2.5, 0.1, 63.999])
def test_min_string_hits_must_be_whole(value):
    cfg, problems = config_from_values({KEY_MIN_STRING_HITS: value})
    message = only_problem(problems, KEY_MIN_STRING_HITS)
    assert message == f"{KEY_MIN_STRING_HITS}: {value!r} is not a whole number; using 2"
    assert cfg.scan.min_string_hits == 2


@pytest.mark.parametrize("value", [0, -1, 65, 1000.0])
def test_min_string_hits_out_of_range(value):
    cfg, problems = config_from_values({KEY_MIN_STRING_HITS: value})
    message = only_problem(problems, KEY_MIN_STRING_HITS)
    assert "is outside [1, 64]; using 2" in message
    assert cfg.scan.min_string_hits == 2


@pytest.mark.parametrize("value", [0, 16385, -512, 1e18])
def test_max_scan_out_of_range(value):
    cfg, problems = config_from_values({KEY_MAX_SCAN_MIB: value})
    message = only_problem(problems, KEY_MAX_SCAN_MIB)
    assert "is outside [1, 16384]; using 512" in message
    assert cfg.max_scan_bytes == DEFAULT_MAX_SCAN_MIB << 20


@pytest.mark.parametrize("value", ["64", None, True, math.inf, math.nan])
def test_max_scan_not_a_number(value):
    cfg, problems = config_from_values({KEY_MAX_SCAN_MIB: value})
    assert "is not a number; using 512" in only_problem(problems, KEY_MAX_SCAN_MIB)
    assert cfg.max_scan_bytes == DEFAULT_MAX_SCAN_MIB << 20


def test_max_scan_fractional():
    cfg, problems = config_from_values({KEY_MAX_SCAN_MIB: 1.5})
    assert "is not a whole number; using 512" in only_problem(problems, KEY_MAX_SCAN_MIB)
    assert cfg.max_scan_bytes == 512 << 20


@pytest.mark.parametrize("key", NUMBER_KEYS)
def test_huge_ints_fall_back_instead_of_overflowing(key):
    # math.isfinite(10**400) raises OverflowError; the value must be reported, not crash the run.
    spec = spec_for(key)
    cfg, problems = config_from_values({key: 10**400})
    message = only_problem(problems, key)
    assert "is outside" in message and f"using {spec.default}" in message
    assert len(message) < 200  # the 401-digit value is shortened in the message
    defaults, _ = config_from_values({})
    assert cfg == defaults


def test_int_too_long_to_print_is_described_by_type():
    cfg, problems = config_from_values({KEY_MAX_SCAN_MIB: 10**5000})
    message = only_problem(problems, KEY_MAX_SCAN_MIB)
    assert message.startswith(f"{KEY_MAX_SCAN_MIB}: <int> is outside")
    assert cfg.max_scan_bytes == 512 << 20


@pytest.mark.parametrize("key", BOOL_KEYS)
@pytest.mark.parametrize("value", [1, 0, "true", None, 1.0])
def test_flags_must_be_real_booleans(key, value):
    spec = spec_for(key)
    cfg, problems = config_from_values({key: value})
    message = only_problem(problems, key)
    assert message == f"{key}: {value!r} is not a boolean; using {spec.default}"
    defaults, _ = config_from_values({})
    assert cfg == defaults


@pytest.mark.parametrize("value", ["Mapped", "RAW", "", "file", None, 1, ("mapped",)])
def test_bad_scan_source(value):
    cfg, problems = config_from_values({KEY_SCAN_SOURCE: value})
    message = only_problem(problems, KEY_SCAN_SOURCE)
    assert message == (
        f"{KEY_SCAN_SOURCE}: {value!r} is not one of mapped+unmapped, mapped, raw; using 'mapped+unmapped'"
    )
    assert cfg.source == "mapped+unmapped"


def test_long_bad_value_is_truncated_in_message():
    value = "x" * 10_000
    cfg, problems = config_from_values({KEY_SCAN_SOURCE: value})
    message = only_problem(problems, KEY_SCAN_SOURCE)
    assert "'xxx" in message and "...' is" not in message and "... is not one of" in message
    assert len(message) < 220
    assert cfg.source == "mapped+unmapped"


@pytest.mark.parametrize("value", [None, 5, b"sigs.json", ["a"], "a" * 4097, "sigs\x00.json"])
def test_bad_custom_path_is_ignored(value):
    cfg, problems = config_from_values({KEY_CUSTOM_SIGNATURES: value})
    assert problems == [f"{KEY_CUSTOM_SIGNATURES}: not a usable path; ignoring it"]
    assert cfg.custom_signatures == ""


def test_unreprable_value_is_described_by_type():
    class Hostile:
        def __repr__(self):
            raise RuntimeError("no repr for you")

    cfg, problems = config_from_values({KEY_STORE_RESULTS: Hostile()})
    assert problems == [f"{KEY_STORE_RESULTS}: <Hostile> is not a boolean; using True"]
    assert cfg.store_results is True


def test_every_problem_is_reported_and_order_is_stable():
    cfg, problems = config_from_values({
        KEY_MIN_CONFIDENCE: "high",
        KEY_MIN_STRING_HITS: 0,
        KEY_MAX_SCAN_MIB: 0.5,
        KEY_CONSTANTS_ALONE: "yes",
        KEY_GO_BUILDINFO: None,
        KEY_RUST_CRATES: 1,
        KEY_STORE_RESULTS: 0,
        KEY_SCAN_SOURCE: "disk",
        KEY_CUSTOM_SIGNATURES: 42,
    })
    assert [p.split(":", 1)[0] for p in problems] == [
        KEY_MIN_CONFIDENCE, KEY_MIN_STRING_HITS, KEY_MAX_SCAN_MIB, KEY_CONSTANTS_ALONE, KEY_GO_BUILDINFO,
        KEY_RUST_CRATES, KEY_STORE_RESULTS, KEY_SCAN_SOURCE, KEY_CUSTOM_SIGNATURES,
    ]
    defaults, none = config_from_values({})
    assert none == [] and cfg == defaults


def test_one_bad_value_does_not_reset_good_ones():
    cfg, problems = config_from_values({KEY_MIN_CONFIDENCE: 0.9, KEY_MIN_STRING_HITS: -3, KEY_SCAN_SOURCE: "raw"})
    only_problem(problems, KEY_MIN_STRING_HITS)
    assert cfg.scan.min_confidence == 0.9 and cfg.scan.min_string_hits == 2 and cfg.source == "raw"


def test_problem_list_is_fresh_per_call():
    _, first = config_from_values({KEY_SCAN_SOURCE: "bad"})
    _, second = config_from_values({})
    assert len(first) == 1 and second == [] and first is not second


def test_run_config_defaults_and_frozen():
    cfg = RunConfig(scan=ScanOptions())
    assert (cfg.source, cfg.max_scan_bytes, cfg.custom_signatures, cfg.store_results) == (
        "mapped+unmapped", DEFAULT_MAX_SCAN_MIB << 20, "", True,
    )
    assert (cfg.disabled, cfg.use_symbols, cfg.tag_functions) == ((), True, True)
    with pytest.raises(dataclasses.FrozenInstanceError):
        cfg.source = "raw"  # type: ignore[misc]


# --- disabled signatures and the settings summary ------------------------------


@pytest.mark.parametrize("value", ["OpenSSL", None, 5, {"a": 1}])
def test_disabled_must_be_a_list(value):
    cfg, problems = config_from_values({KEY_DISABLED_SIGNATURES: value})
    assert problems == [f"{KEY_DISABLED_SIGNATURES}: {value!r} is not a list of names; ignoring it"]
    assert cfg.disabled == ()


def test_disabled_bad_entries_are_dropped_one_by_one():
    cfg, problems = config_from_values({KEY_DISABLED_SIGNATURES: ["zlib", 3, "x" * 121, "a\x00b", "  LZ4 "]})
    assert cfg.disabled == ("zlib", "LZ4")
    assert len(problems) == 3 and all("is not a usable name; ignoring it" in p for p in problems)


def test_disabled_list_is_capped():
    names = [f"lib{index}" for index in range(config.MAX_DISABLED + 5)]
    cfg, problems = config_from_values({KEY_DISABLED_SIGNATURES: tuple(names)})
    assert len(cfg.disabled) == config.MAX_DISABLED
    assert problems == [f"{KEY_DISABLED_SIGNATURES}: only the first {config.MAX_DISABLED} entries are used"]


def test_settings_summary_lists_every_option():
    cfg, _ = config_from_values({KEY_CUSTOM_SIGNATURES: "x.json", KEY_WIDE_STRINGS: False})
    pairs = dict(settings_summary(cfg))
    assert pairs["min confidence"] == "0.30" and pairs["strings needed"] == "2"
    assert pairs["symbols needed"] == "3" and pairs["constants alone"] == "off"
    assert pairs["data"] == "mapped+unmapped" and pairs["limit"] == "512 MiB"
    assert pairs["UTF-16"] == "off" and pairs["symbols"] == "on" and pairs["source paths"] == "on"
    assert pairs["Go build info"] == "on" and pairs["Rust crates"] == "on"
    assert pairs["custom signatures"] == "x.json"
    assert "disabled" not in pairs
    cfg, _ = config_from_values({KEY_DISABLED_SIGNATURES: ["zlib", "category:media"]})
    assert dict(settings_summary(cfg))["disabled"] == "zlib, category:media"
    assert dict(settings_summary(cfg))["custom signatures"] == "none"
