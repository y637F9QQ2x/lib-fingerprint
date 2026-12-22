from __future__ import annotations

import pytest

from lib_fingerprint.core import scanner as scanner_module
from lib_fingerprint.core.errors import ParseError, SignatureError
from lib_fingerprint.core.extractors import GO_BUILDINFO_MAGIC, build_go_buildinfo, format_modinfo
from lib_fingerprint.core.models import MAX_HITS, MAX_LIB_LENGTH, MAX_TEXT_LENGTH, Hit, LibSignature, VersionPattern
from lib_fingerprint.core.scanner import (
    GO_MODULE_CONFIDENCE,
    MAX_ANCHOR_BACK,
    MAX_LIMIT_NOTES,
    MAX_MATCH_AFTER,
    MAX_SIGNATURES,
    P_CONSTANT,
    P_STRING,
    P_VERSION,
    P_WEAK_VERSION,
    RUST_CRATE_CONFIDENCE,
    ScanOptions,
    Scanner,
    scan,
    scan_regions,
    score,
)

CRC_TABLE = bytes.fromhex("00000000963007772c610eeeba510999")
ZLIB_STRINGS = ("incorrect header check", "invalid distance too far back", "invalid block type")
ZLIB_BANNER = b" inflate 1.3.1 Copyright 1995-2024 Mark Adler "
SERDE_PATH = b"/opt/rs/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.197/src/de.rs"
SERDE_TEXT = "registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.197/"


def zlib_sig(**changes):
    values = {
        "name": "zlib",
        "version_patterns": (VersionPattern(r"inflate (\d+\.\d+(?:\.\d+)?) Copyright"),),
        "error_strings": ZLIB_STRINGS,
        "constants": (CRC_TABLE,),
        "constant_labels": ("crc32 table",),
        "category": "compression",
    }
    values.update(changes)
    return LibSignature(**values)


def strings_sig(name, *strings, **changes):
    return LibSignature(name=name, error_strings=strings, **changes)


def version_sig(name, regex, **changes):
    pattern_args = {key: changes.pop(key) for key in ("anchor", "group", "template", "weak") if key in changes}
    return LibSignature(name=name, version_patterns=(VersionPattern(regex, **pattern_args),), **changes)


def go_sig():
    return LibSignature(name="Go runtime", extractor="go-buildinfo", category="runtime")


def by_lib(matches):
    return {match.lib: match for match in matches}


# ------------------------------------------------------------------ score


@pytest.mark.parametrize(
    "kwargs,expected",
    [
        ({"strong": False, "weak": False, "strings": 0, "constants": 0}, 0.0),
        ({"strong": True, "weak": False, "strings": 0, "constants": 0}, P_VERSION),
        ({"strong": False, "weak": True, "strings": 0, "constants": 0}, P_WEAK_VERSION),
        # A strong version makes the weak one irrelevant.
        ({"strong": True, "weak": True, "strings": 0, "constants": 0}, P_VERSION),
        ({"strong": False, "weak": False, "strings": 1, "constants": 0}, P_STRING),
        ({"strong": False, "weak": False, "strings": 0, "constants": 1}, P_CONSTANT),
        ({"strong": False, "weak": False, "strings": 2, "constants": 0}, 0.36),
        ({"strong": False, "weak": True, "strings": 2, "constants": 0}, 0.424),
        ({"strong": True, "weak": False, "strings": 2, "constants": 1}, 0.7696),
        ({"strong": True, "weak": False, "strings": 2, "constants": 1, "weight": 0.5}, 0.3848),
        # Negative counts are clamped to zero.
        ({"strong": False, "weak": False, "strings": -5, "constants": -1}, 0.0),
        # A weight above 1 still yields at most 1; a negative weight at least 0.
        ({"strong": True, "weak": False, "strings": 0, "constants": 0, "weight": 5.0}, 1.0),
        ({"strong": True, "weak": False, "strings": 0, "constants": 0, "weight": -1.0}, 0.0),
    ],
)
def test_score(kwargs, expected):
    assert score(**kwargs) == pytest.approx(expected, abs=1e-12)


def test_score_caps_counts_and_rounds():
    capped = score(strong=False, weak=False, strings=32, constants=0)
    assert capped == round(1 - 0.8**32, 4) == 0.9992
    assert score(strong=False, weak=False, strings=10_000, constants=0) == capped
    assert score(strong=False, weak=False, strings=0, constants=10_000) == round(1 - 0.9**32, 4)
    value = score(strong=False, weak=False, strings=3, constants=0)  # 1 - 0.8**3 = 0.488
    assert value == 0.488 and round(value, 4) == value
    assert score(strong=False, weak=False, strings=7, constants=0) == round(1 - 0.8**7, 4)


# ------------------------------------------------------------------ ScanOptions


def test_options_defaults_and_conversion():
    options = ScanOptions()
    assert options.min_confidence == 0.0 and options.min_string_hits == 2
    assert options.constants_alone is False and options.go_buildinfo and options.rust_crates
    assert options.max_hits_per_item == 8 and options.max_version_hits == 64
    converted = ScanOptions(min_confidence=1)
    assert converted.min_confidence == 1.0 and type(converted.min_confidence) is float
    edges = ScanOptions(min_string_hits=64, max_hits_per_item=1024, max_version_hits=4096, max_anchor_candidates=1)
    assert edges.max_anchor_candidates == 1


@pytest.mark.parametrize(
    "kwargs,message",
    [
        ({"min_confidence": True}, "min_confidence"),
        ({"min_confidence": "0.5"}, "min_confidence"),
        ({"min_confidence": -0.01}, "min_confidence"),
        ({"min_confidence": 1.01}, "min_confidence"),
        ({"min_confidence": float("nan")}, "min_confidence"),
        ({"min_string_hits": 0}, "min_string_hits"),
        ({"min_string_hits": 65}, "min_string_hits"),
        ({"min_string_hits": True}, "min_string_hits"),
        ({"min_string_hits": 2.0}, "min_string_hits"),
        ({"max_hits_per_item": 0}, "max_hits_per_item"),
        ({"max_hits_per_item": 1025}, "max_hits_per_item"),
        ({"max_version_hits": 0}, "max_version_hits"),
        ({"max_version_hits": 4097}, "max_version_hits"),
        ({"max_anchor_candidates": 0}, "max_anchor_candidates"),
        ({"max_anchor_candidates": 10_000_001}, "max_anchor_candidates"),
        ({"constants_alone": 1}, "constants_alone"),
        ({"go_buildinfo": "yes"}, "go_buildinfo"),
        ({"rust_crates": None}, "rust_crates"),
    ],
)
def test_options_validation(kwargs, message):
    with pytest.raises(ParseError, match=message):
        ScanOptions(**kwargs)


# ------------------------------------------------------------------ Scanner construction


def test_scanner_defaults_and_initial_stats():
    scanner = Scanner([zlib_sig()])
    assert scanner.options == ScanOptions()
    stats = scanner.stats
    assert (stats.bytes_scanned, stats.regions, stats.signatures, stats.limited, stats.cancelled) == (0, 0, 1, (), False)
    assert scanner.results() == []


def test_scanner_accepts_generators_and_custom_options():
    options = ScanOptions(min_string_hits=1)
    scanner = Scanner((sig for sig in [zlib_sig(), strings_sig("other", "other: failure one", "other: failure two")]), options)
    assert scanner.options is options and scanner.stats.signatures == 2


def test_scanner_rejects_bad_options_and_signatures():
    with pytest.raises(ParseError, match="ScanOptions"):
        Scanner([], {"min_confidence": 0.5})  # type: ignore[arg-type]
    with pytest.raises(SignatureError, match="LibSignature objects, not str"):
        Scanner([zlib_sig(), "zlib"])  # type: ignore[list-item]
    with pytest.raises(SignatureError, match="duplicate signature name 'ZLIB'"):
        Scanner([zlib_sig(), zlib_sig(name="ZLIB")])


def test_scanner_signature_limit():
    sigs = [strings_sig(f"lib{index}", f"lib{index}: first failure", f"lib{index}: second failure") for index in range(MAX_SIGNATURES + 1)]
    assert Scanner(sigs[:MAX_SIGNATURES]).stats.signatures == MAX_SIGNATURES
    with pytest.raises(SignatureError, match=f"more than {MAX_SIGNATURES} signatures"):
        Scanner(sigs)


# ------------------------------------------------------------------ feed argument checks


@pytest.mark.parametrize("data", ["text", None, 12, [1, 2]])
def test_feed_rejects_non_bytes(data):
    with pytest.raises(ParseError, match="data must be bytes"):
        Scanner([zlib_sig()]).feed(data)  # type: ignore[arg-type]


@pytest.mark.parametrize("base", [-1, True, 1.0, "0", None])
def test_feed_rejects_bad_base(base):
    with pytest.raises(ParseError, match="base must be a non-negative int"):
        Scanner([zlib_sig()]).feed(b"data", base)  # type: ignore[arg-type]


@pytest.mark.parametrize("wrap", [bytes, bytearray, memoryview])
def test_feed_accepts_bytes_like(wrap):
    scanner = Scanner([zlib_sig()])
    assert scanner.feed(wrap(b"\x00" + ZLIB_BANNER), 0x1000) is True
    (match,) = scanner.results()
    assert match.version == "1.3.1" and match.hits[0].offset == 0x1001 + ZLIB_BANNER.index(b"inflate")
    assert scanner.stats.bytes_scanned == len(ZLIB_BANNER) + 1 and scanner.stats.regions == 1


# ------------------------------------------------------------------ detection and evidence


def test_full_zlib_detection():
    data = (
        b"\x00\x01" + ZLIB_BANNER + b"\x00" * 10
        + b"incorrect header check\x00invalid block type\x00"
        + CRC_TABLE + b"\x00incorrect header check\x00"
    )
    (match,) = scan(data, [zlib_sig()])
    assert match.lib == "zlib" and match.version == "1.3.1" and match.versions == ("1.3.1",)
    assert match.category == "compression"
    assert match.confidence == score(strong=True, weak=False, strings=2, constants=1)
    banner = data.index(b"inflate")
    first_string = data.index(b"incorrect header check")
    second_string = data.rindex(b"incorrect header check")
    block = data.index(b"invalid block type")
    crc = data.index(CRC_TABLE)
    assert match.evidence == (
        f'version 1.3.1 in "inflate 1.3.1 Copyright 1995-2024 Mark Adler" at {banner:#x}',
        f'string "incorrect header check" at {first_string:#x} (+1 more)',
        f'string "invalid block type" at {block:#x}',
        f"constant crc32 table at {crc:#x}",
    )
    assert match.hits == (
        Hit("version", banner, len("inflate 1.3.1 Copyright"), "inflate 1.3.1 Copyright 1995-2024 Mark Adler"),
        Hit("string", first_string, 22, "incorrect header check"),
        Hit("string", block, 18, "invalid block type"),
        Hit("constant", crc, 16, "crc32 table"),
        Hit("string", second_string, 22, "incorrect header check"),
    )
    assert match.first_offset == banner


def test_no_evidence_no_match():
    assert scan(b"\x00" * 64, [zlib_sig()]) == []
    assert scan(b"", [zlib_sig()]) == []


def test_strings_need_min_string_hits():
    data = b"incorrect header check\x00"
    assert scan(data, [zlib_sig()]) == []
    (match,) = scan(data, [zlib_sig()], ScanOptions(min_string_hits=1))
    assert match.version is None and match.versions == ()
    assert match.confidence == P_STRING
    assert match.evidence == ('string "incorrect header check" at 0x0',)
    two = scan(data + b"invalid block type", [zlib_sig()])
    assert len(two) == 1 and two[0].confidence == 0.36


def test_constants_alone_option_and_default_label():
    sig = strings_sig("crcuser", "crcuser: first failure", "crcuser: second failure", constants=(CRC_TABLE,))
    data = b"\x00" * 3 + CRC_TABLE
    assert scan(data, [sig]) == []
    (match,) = scan(data, [sig], ScanOptions(constants_alone=True))
    assert match.confidence == P_CONSTANT and match.version is None
    label = "16-byte constant 0000000096300777"
    assert match.evidence == (f"constant {label} at 0x3",)
    assert match.hits == (Hit("constant", 3, 16, label),)


def test_version_alone_detects_and_weight_scales():
    sig = zlib_sig(confidence_weight=0.5)
    (match,) = scan(ZLIB_BANNER, [sig])
    assert match.confidence == 0.3 and match.version == "1.3.1"


def test_context_is_shown_as_stored_and_limited_to_printable_run():
    # Quotes and backslashes are shown as they are (no escapes); control bytes end the context.
    data = b"\x01\x02" + b'say "hi" \\ inflate 1.2.13 Copyright\x00tail'
    (match,) = scan(data, [zlib_sig()])
    assert match.hits[0].text == 'say "hi" \\ inflate 1.2.13 Copyright'
    assert match.evidence[0].startswith('version 1.2.13 in "say "hi" \\ inflate')


def test_tab_in_a_context_becomes_a_question_mark():
    (match,) = scan(b"\x01a\tb inflate 1.2.13 Copyright\x00", [zlib_sig()])
    assert match.hits[0].text == "a?b inflate 1.2.13 Copyright"


def test_most_frequent_version_wins_and_versions_by_first_offset():
    pad = b"\x00" * 400
    data = b"inflate 1.0 Copyright" + pad + b"inflate 2.0 Copyright" + pad + b"inflate 2.0 Copyright"
    (match,) = scan(data, [zlib_sig()])
    assert match.version == "2.0" and match.versions == ("1.0", "2.0")
    second = data.index(b"inflate 2.0")
    assert match.evidence == (
        'version 1.0 in "inflate 1.0 Copyright" at 0x0',
        f'version 2.0 in "inflate 2.0 Copyright" at {second:#x} (+1 more)',
    )
    assert [hit.offset for hit in match.hits] == [0, second, data.rindex(b"inflate 2.0")]


def test_version_tie_prefers_earliest():
    data = b"inflate 9.9 Copyright" + b"\x00" * 400 + b"inflate 1.1 Copyright"
    (match,) = scan(data, [zlib_sig()])
    assert match.version == "9.9" and match.versions == ("9.9", "1.1")


def test_versions_are_capped():
    sig = version_sig("many", r"many v(\d+\.\d+)")
    data = b"".join(b"many v1.%d\x00" % index for index in range(70))
    (match,) = scan(data, [sig], ScanOptions(max_version_hits=100))
    assert len(match.versions) == 64 and match.versions[0] == "1.0" and match.versions[-1] == "1.63"
    assert len(match.evidence) == 64
    assert sum(1 for hit in match.hits if hit.kind == "version") == 70


def test_weak_version_only_counts_for_detected_library():
    sig = LibSignature(
        name="pcre",
        version_patterns=(
            VersionPattern(r"PCRE (\d+\.\d+) \d{4}-\d\d-\d\d"),
            VersionPattern(r"pcre-(\d+\.\d+)", weak=True),
        ),
        error_strings=("missing terminating ] for character class", "quantifier does not follow a repeatable item"),
    )
    weak_only = b"pcre-8.45\x00"
    assert scan(weak_only, [sig]) == []
    data = weak_only + b"missing terminating ] for character class\x00quantifier does not follow a repeatable item"
    (match,) = scan(data, [sig])
    assert match.version == "8.45"
    assert match.confidence == score(strong=False, weak=True, strings=2, constants=0)
    assert match.evidence[0] == 'weak version 8.45 in "pcre-8.45" at 0x0'
    assert match.hits[0] == Hit("version", 0, 9, "pcre-8.45")
    strong = scan(b"PCRE 10.42 2022-12-11\x00" + data, [sig])[0]
    # A strong version takes precedence over the weak one for version and evidence.
    assert strong.version == "10.42" and strong.versions == ("10.42",)
    assert strong.evidence[0].startswith("version 10.42 in")
    assert all(hit.text != "pcre-8.45" for hit in strong.hits)
    assert strong.confidence == score(strong=True, weak=True, strings=2, constants=0)


def test_template_version_pattern():
    sig = version_sig("perl", r"This is perl (\d), version (\d+), subversion (\d+)", template="{1}.{2}.{3}")
    (match,) = scan(b"\x00This is perl 5, version 36, subversion 0 (v5.36.0)", [sig])
    assert match.version == "5.36.0"


# ------------------------------------------------------------------ anchors and windows


def test_anchor_in_the_middle_of_the_match():
    sig = version_sig("foolib", r"v(\d+\.\d+) of foolib", anchor=" of foolib")
    data = b"\x00" * 200 + b"v4.2 of foolib" + b"\x00" * 10
    (match,) = scan(data, [sig])
    assert match.version == "4.2" and match.hits[0].offset == 200
    near_start = scan(b"v4.3 of foolib", [sig])[0]
    assert near_start.version == "4.3" and near_start.hits[0].offset == 0


def test_far_apart_and_nearby_anchors():
    sig = version_sig("barlib", r"barlib (\d+\.\d+)")
    gap = b"\x00" * (MAX_ANCHOR_BACK + MAX_MATCH_AFTER + 100)
    data = b"barlib 1.1 barlib 1.2" + gap + b"barlib 1.3"
    (match,) = scan(data, [sig])
    assert match.versions == ("1.1", "1.2", "1.3")
    assert [hit.offset for hit in match.hits] == [0, 11, data.rindex(b"barlib")]


def test_match_running_past_window_is_extended():
    sig = version_sig("padlib", r"pad: a*v(\d+)")
    data = b"pad: " + b"a" * 250 + b"v123456789\x00"
    assert len(b"pad: ") + MAX_MATCH_AFTER < data.index(b"9")  # the window ends inside the digits
    (match,) = scan(data, [sig])
    assert match.version == "123456789"
    assert match.hits[0].length == data.index(b"\x00")


def test_window_match_kept_when_longer_match_fails():
    # ``$`` holds at the window end but not in the full buffer, so the
    # windowed match is kept as it is.
    sig = version_sig("padlib", r"pad: a*v(\d+)$")
    data = b"pad: " + b"a" * 250 + b"v123456789x"
    (match,) = scan(data, [sig])
    window_end = len(b"pad: ") + MAX_MATCH_AFTER
    assert match.version == data[256:window_end].decode()
    assert match.hits[0].length == window_end


def test_empty_and_versionless_matches_are_skipped():
    sig = version_sig("ablib", r"(?:ab)?(\d*)", anchor="ab")
    (match,) = scan(b"xxab12 ab", [sig])
    assert match.version == "12" and [hit.offset for hit in match.hits] == [2]
    assert scan(b"ab ab", [sig]) == []


def test_capture_that_is_not_a_version_is_skipped():
    sig = version_sig("wordlib", r"wordlib ([a-z0-9.]+)")
    assert scan(b"wordlib abc", [sig]) == []
    assert scan(b"wordlib abc wordlib 2.1", [sig])[0].version == "2.1"


def test_anchor_candidate_limit():
    sig = version_sig("barlib", r"barlib (\d+\.\d+)")
    gap = b"\x00" * 1000
    data = b"barlib 1.1" + gap + b"barlib 1.2" + gap + b"barlib 1.3"
    matches, stats = scan_regions([(0, data)], [sig], ScanOptions(max_anchor_candidates=2))
    assert matches[0].versions == ("1.1", "1.2")
    assert stats.limited == ("barlib: anchor limit reached for version pattern 1",)
    _matches, unlimited = scan_regions([(0, data)], [sig])
    assert unlimited.limited == ()


def test_limit_notes_are_capped():
    sigs = [version_sig(f"lib{index:02d}", r"dup (\d+\.\d+)") for index in range(MAX_LIMIT_NOTES + 6)]
    _matches, stats = scan_regions([(0, b"dup 1.0 dup 1.1")], sigs, ScanOptions(max_anchor_candidates=1))
    assert len(stats.limited) == MAX_LIMIT_NOTES
    assert stats.limited[0] == "lib00: anchor limit reached for version pattern 1"
    assert stats.limited == tuple(sorted(stats.limited))


def test_version_hit_cap():
    sig = version_sig("barlib", r"barlib (\d+\.\d+)")
    gap = b"\x00" * 1000
    data = gap.join(b"barlib 1.%d" % index for index in range(4))
    scanner = Scanner([sig], ScanOptions(max_version_hits=2))
    scanner.feed(data)
    scanner.feed(data, 0x10000)  # store already full: nothing more is recorded
    (match,) = scanner.results()
    assert match.versions == ("1.0", "1.1") and len(match.hits) == 2


# ------------------------------------------------------------------ per-item caps and caching


def test_string_hit_cap_and_plural():
    data = b"incorrect header check\x00" * 5 + b"invalid block type"
    matches, stats = scan_regions([(0, data)], [zlib_sig()], ScanOptions(max_hits_per_item=2))
    (match,) = matches
    # Three occurrences were dropped by the cap, so the count is a lower bound and the limit is noted.
    assert match.evidence[0] == 'string "incorrect header check" at 0x0 (+at least 1 more)'
    assert "zlib: only the first 2 occurrences of string 1 are recorded" in stats.limited
    assert [hit.offset for hit in match.hits if hit.text == "incorrect header check"] == [0, 23]


def test_cap_across_regions():
    data = b"incorrect header check\x00invalid block type\x00"
    scanner = Scanner([zlib_sig()], ScanOptions(max_hits_per_item=2))
    scanner.feed(data[:23], 0)  # one occurrence of the first string
    scanner.feed(data * 3, 0x100)  # only one more fits
    scanner.feed(data, 0x1000)  # already full
    (match,) = scanner.results()
    offsets = [hit.offset for hit in match.hits if hit.text == "incorrect header check"]
    assert offsets == [0, 0x100]
    assert [hit.offset for hit in match.hits if hit.text == "invalid block type"] == [0x100 + 23, 0x100 + 23 + 42]


def test_needle_shared_between_signatures():
    shared = "shared failure text"
    first = strings_sig("first", shared, "first only text")
    second = strings_sig("second", shared, "second only text")
    data = b"shared failure text\x00first only text\x00second only text"
    found = by_lib(scan(data, [first, second]))
    assert set(found) == {"first", "second"}
    assert found["first"].hits[0] == found["second"].hits[0] == Hit("string", 0, len(shared), shared)


def test_hits_are_capped():
    sig = strings_sig("hitlib", "alpha-error", "bravo-error", "charlie-error")
    data = b"alpha-error\x00bravo-error\x00charlie-error\x00" * 1024
    (match,) = scan(data, [sig], ScanOptions(max_hits_per_item=1024))
    assert len(match.hits) == MAX_HITS
    assert match.hits[0].offset == 0 and match.hits == tuple(sorted(match.hits, key=lambda hit: hit.offset))
    assert match.evidence[0] == 'string "alpha-error" at 0x0 (+1023 more)'


# ------------------------------------------------------------------ regions, overlap and cancellation


def test_overlapping_regions_count_once():
    data = b"\x00" * 8 + ZLIB_BANNER + b"incorrect header check\x00invalid block type"
    matches, stats = scan_regions([(0x400000, data), (0x400008, data[8:]), (0x400000, data)], [zlib_sig()])
    (match,) = matches
    assert len(match.hits) == 3 and match.evidence[0].endswith("at 0x400009")
    assert "(+" not in " ".join(match.evidence)
    assert stats.regions == 3 and stats.bytes_scanned == 2 * len(data) + len(data) - 8


def test_cancel_before_first_signature():
    scanner = Scanner([zlib_sig()])
    assert scanner.feed(ZLIB_BANNER, 0, lambda: True) is False
    stats = scanner.stats
    assert stats.cancelled and stats.regions == 0 and stats.bytes_scanned == 0
    assert scanner.results() == []


def test_scan_regions_stops_on_cancel():
    calls = []

    def should_cancel():
        calls.append(None)
        return len(calls) > 1

    regions = [(0, ZLIB_BANNER), (0x1000, b"incorrect header check invalid block type")]
    matches, stats = scan_regions(regions, [zlib_sig()], should_cancel=should_cancel)
    assert stats.cancelled and stats.regions == 1 and stats.bytes_scanned == len(ZLIB_BANNER)
    (match,) = matches
    assert [hit.kind for hit in match.hits] == ["version"]


def test_cancel_between_signatures_keeps_partial_evidence():
    calls = []

    def should_cancel():
        calls.append(None)
        return len(calls) == 2

    other = strings_sig("other", "other: failure one", "other: failure two")
    scanner = Scanner([zlib_sig(), other])
    assert scanner.feed(ZLIB_BANNER + b"other: failure one other: failure two", 0, should_cancel) is False
    assert [match.lib for match in scanner.results()] == ["zlib"]
    assert scanner.stats.cancelled and scanner.stats.bytes_scanned == 0


def test_scan_regions_without_cancel():
    matches, stats = scan_regions([], [zlib_sig()])
    assert matches == [] and stats.regions == 0 and not stats.cancelled


# ------------------------------------------------------------------ result ordering and filtering


def test_results_sorted_by_confidence_then_name():
    alpha = strings_sig("alpha", "alpha failure one", "alpha failure two")
    beta = strings_sig("Beta", "beta failure one", "beta failure two")
    gamma = strings_sig("gamma", "gamma failure one", "gamma failure two", "gamma failure three")
    data = b"\x00".join(
        text.encode() for sig in (gamma, beta, alpha) for text in sig.error_strings
    )
    assert [match.lib for match in scan(data, [gamma, beta, alpha])] == ["gamma", "alpha", "Beta"]


def test_min_confidence_filter():
    other = strings_sig("other", "other: failure one", "other: failure two")
    data = ZLIB_BANNER + b"other: failure one other: failure two"
    assert [m.lib for m in scan(data, [zlib_sig(), other])] == ["zlib", "other"]
    assert [m.lib for m in scan(data, [zlib_sig(), other], ScanOptions(min_confidence=0.5))] == ["zlib"]
    assert scan(data, [zlib_sig(), other], ScanOptions(min_confidence=1.0)) == []


# ------------------------------------------------------------------ Go build information


def go_blob(go_version="go1.21.5", modinfo=None):
    if modinfo is None:
        modinfo = format_modinfo("example.com/app", "v1.2.3", [("golang.org/x/text", "v0.14.0")])
    return build_go_buildinfo(go_version, modinfo)


def test_go_buildinfo_modules_and_runtime():
    blob = go_blob()
    data = b"\x00" * 16 + blob + b"\x00" * 8
    matches = scan(data, [go_sig(), zlib_sig()])
    assert [(m.lib, m.category) for m in matches] == [
        ("Go runtime", "runtime"),
        ("example.com/app", "go-module"),
        ("golang.org/x/text", "go-module"),
    ]
    runtime, app, text = matches
    assert runtime.version == "1.21.5" and runtime.confidence == P_VERSION
    assert runtime.evidence == ('Go build info at 0x10: "go1.21.5"',)
    assert runtime.hits == (Hit("buildinfo", 16, len(blob), "go1.21.5"),)
    assert app.version == "v1.2.3" and app.versions == ("v1.2.3",) and app.confidence == GO_MODULE_CONFIDENCE
    assert app.evidence == ("main module example.com/app v1.2.3 in Go build info at 0x10",)
    assert app.hits == (Hit("buildinfo", 16, len(blob), app.evidence[0]),)
    assert text.evidence == ("dependency golang.org/x/text v0.14.0 in Go build info at 0x10",)


def test_go_buildinfo_found_twice_and_deduplicated():
    blob = go_blob()
    blob += b"\x00" * (-len(blob) % 16)  # Go aligns build information to 16 bytes
    data = blob + b"\x00" * 16 + blob
    scanner = Scanner([go_sig()])
    scanner.feed(data, 0x1000)
    scanner.feed(data, 0x1000)  # same blobs again: one info per offset
    matches = scanner.results()
    runtime = matches[0]
    assert runtime.version == "1.21.5" and runtime.evidence == ('Go build info at 0x1000: "go1.21.5" (+1 more)',)
    assert [hit.offset for hit in runtime.hits] == [0x1000, 0x1000 + len(blob) + 16]
    # Modules are reported once, from the first blob.
    modules = [m for m in matches if m.category == "go-module"]
    assert [m.lib for m in modules] == ["example.com/app", "golang.org/x/text"]
    assert all(m.evidence[0].endswith("at 0x1000") for m in modules)


def test_go_devel_toolchain_and_versionless_modules():
    modinfo = (
        "path\texample.com/tool\n"
        "dep\tgithub.com/a/b\tv1.0.0\th1:\n"
        "=>\t../b\t\n"
    )
    data = go_blob("devel go1.22-abcdef", modinfo)
    matches = scan(data, [go_sig()])
    # A development toolchain is reported with its base release and commit.
    assert [m.lib for m in matches] == ["Go runtime", "example.com/tool", "github.com/a/b"]
    runtime, tool, dep = matches
    assert runtime.version == "1.22-devel+abcdef"
    assert runtime.evidence == ('Go build info at 0x0: "devel go1.22-abcdef"',)
    assert tool.version is None and tool.versions == ()
    assert tool.evidence == ("main module example.com/tool (no version) in Go build info at 0x0",)
    assert dep.version is None and dep.versions == ()
    assert dep.evidence == ("dependency github.com/a/b (no version) in Go build info at 0x0 (replaced by ../b)",)


def test_go_deps_without_main_module():
    data = go_blob("go1.20", "dep\tgithub.com/x/y\tv0.1.0\th1:\n")
    matches = scan(data, [])
    assert [(m.lib, m.version) for m in matches] == [("github.com/x/y", "v0.1.0")]


def test_go_long_and_non_ascii_text_is_clipped():
    path = "é" * 120
    replacement = "ü" * 100
    modinfo = f"dep\t{path}\tv1.0.0\th1:\n=>\t{replacement}\tv2.0.0\n"
    (match,) = scan(go_blob("go1.21", modinfo), [])
    assert len(match.lib) == MAX_LIB_LENGTH and match.lib.endswith("...") and match.lib.startswith("\\xc3\\xa9")
    assert len(match.evidence[0]) == MAX_TEXT_LENGTH and match.evidence[0].endswith("...")
    assert match.version == "v2.0.0"
    assert match.lib.isascii() and match.evidence[0].isascii()


def test_go_rejected_headers_are_noted():
    # Valid, aligned inline headers whose version length overflows: really undecodable.
    data = GO_BUILDINFO_MAGIC + b"\x08\x02" + bytes(16) + b"\xff" * 12
    matches, stats = scan_regions([(0, data), (0x100, data)], [go_sig()])
    assert [m.lib for m in matches] == []
    assert stats.limited == ("2 Go build info header(s) could not be decoded",)


def test_go_truncated_or_bare_magic_is_not_a_rejected_header():
    # A bare magic (a program embedding debug/buildinfo) or a header cut off by the region end is no note.
    bare = GO_BUILDINFO_MAGIC + b"\x08"
    _matches, stats = scan_regions([(0, bare), (0x100, GO_BUILDINFO_MAGIC + b"\x07\x02" + bytes(32))], [go_sig()])
    assert stats.limited == ()


def test_go_blob_split_by_a_region_boundary_is_not_reported_as_rejected():
    blob = go_blob()
    cut = len(blob) - 5
    scanner = Scanner([go_sig()])
    scanner.feed(blob[:cut], 0x1000)  # the first chunk ends inside the blob
    scanner.feed(blob, 0x1000)  # the overlapping next chunk holds all of it
    assert scanner.stats.limited == ()
    assert scanner.results()[0].version == "1.21.5"


def test_go_buildinfo_can_be_disabled():
    data = go_blob() + GO_BUILDINFO_MAGIC
    matches, stats = scan_regions([(0, data)], [go_sig()], ScanOptions(go_buildinfo=False))
    assert matches == [] and stats.limited == ()


# ------------------------------------------------------------------ Rust crates


def test_rust_crate_paths():
    data = b"\x00" * 4 + SERDE_PATH + b"\x00" + SERDE_PATH.replace(b"de.rs", b"ser.rs")
    (match,) = scan(data, [zlib_sig()])
    offset = data.index(b"registry")
    assert (match.lib, match.version, match.versions, match.category) == ("serde", "1.0.197", ("1.0.197",), "rust-crate")
    assert match.confidence == RUST_CRATE_CONFIDENCE
    assert match.evidence == (f'Rust source path "{SERDE_TEXT}" at {offset:#x} (2 occurrences)',)
    assert match.hits == (Hit("path", offset, len(SERDE_TEXT), SERDE_TEXT),)
    assert match.detail("occurrences") == "2" and match.detail("source") == "registry"
    assert match.purl == "pkg:cargo/serde@1.0.197"


def test_rust_crates_keep_lowest_offset_across_regions():
    scanner = Scanner([])
    scanner.feed(SERDE_PATH, 0x2000)
    scanner.feed(SERDE_PATH, 0x1000)
    scanner.feed(SERDE_PATH, 0x3000)
    (match,) = scanner.results()
    assert match.hits[0].offset == 0x1000 + SERDE_PATH.index(b"registry")


def test_results_order_libraries_go_rust():
    head = SERDE_PATH + b"\x00"
    head += b"\x00" * (-len(head) % 16)
    data = head + go_blob() + b"\x00" + ZLIB_BANNER
    matches = scan(data, [zlib_sig(), go_sig()])
    # Equal confidence (one strong version each): libraries are ordered by name.
    assert [(m.lib, m.category) for m in matches] == [
        ("Go runtime", "runtime"),
        ("zlib", "compression"),
        ("example.com/app", "go-module"),
        ("golang.org/x/text", "go-module"),
        ("serde", "rust-crate"),
    ]


def test_rust_crate_order_and_disable():
    data = SERDE_PATH + b"\x00" + SERDE_PATH.replace(b"serde-1.0.197", b"anyhow-1.0.80")
    assert [m.lib for m in scan(data, [])] == ["anyhow", "serde"]
    assert scan(data, [], ScanOptions(rust_crates=False)) == []


def test_rust_match_limit_is_noted():
    path = b"registry/src/x/a-1.0.0/"
    matches, stats = scan_regions([(0, path * 65537)], [])
    assert stats.limited == ("Rust crate paths: match limit reached",)
    assert [(m.lib, m.version) for m in matches] == [("a", "1.0.0")]
    _matches, below = scan_regions([(0, path * 10)], [])
    assert below.limited == ()


def test_module_constants_are_consistent():
    assert scanner_module.MAX_MATCH_EXTEND > MAX_MATCH_AFTER > MAX_ANCHOR_BACK
    assert set(scanner_module.__all__) <= set(dir(scanner_module))
