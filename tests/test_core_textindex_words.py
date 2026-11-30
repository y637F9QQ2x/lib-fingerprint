"""The word index of large text views: it only skips searches, results never change."""

from __future__ import annotations

import random

import pytest

from lib_fingerprint.core import textindex
from lib_fingerprint.core.scanner import Scanner
from lib_fingerprint.core.signatures import SIGNATURES
from lib_fingerprint.core.textindex import TextView, needle_words


def plain_find_all(text: bytes, needle: bytes, cap: int) -> list[int]:
    found = []
    position = text.find(needle)
    while position >= 0 and len(found) < cap:
        found.append(position)
        position = text.find(needle, position + 1)
    return found


NEEDLES = [
    b"database disk image is malformed",  # inner words
    b"incorrect header check",
    b"OpenSSL ",  # a word at the start that may end a longer word
    b"libcurl/",
    b" deflate",  # a word at the end that may start a longer word
    b"fipsmodule",  # one word: may lie inside any longer word
    b"absent needle words",
    b"zz top zz",
    b"_ERROR_FORMAT_PADDING_1",
    b"Mike Pall",
]


def make_text(seed: int, size: int) -> bytes:
    rng = random.Random(seed)
    vocab = [b"database", b"disk", b"image", b"is", b"malformed", b"incorrect", b"header", b"check", b"OpenSSL",
             b"XOpenSSL", b"libcurl", b"deflate", b"deflater", b"fipsmodules", b"zz", b"top", b"Mike", b"Pall",
             b"ERROR", b"FORMAT", b"PADDING", b"1", b"the", b"of", b"a"]
    separators = [b" ", b"  ", b"/", b"_", b"\n", b"\x00", b".", b": "]
    parts = []
    length = 0
    while length < size:
        word = rng.choice(vocab)
        if rng.random() < 0.01:
            word = rng.choice(NEEDLES)
        parts.append(word + rng.choice(separators))
        length += len(parts[-1])
    return b"".join(parts)[:size]


@pytest.fixture
def small_blocks(monkeypatch):
    monkeypatch.setattr(textindex, "WORD_INDEX_MIN", 1024)
    monkeypatch.setattr(textindex, "WORD_BLOCK", 997)


@pytest.mark.parametrize("seed", range(6))
def test_index_gives_the_same_positions_as_plain_search(small_blocks, seed):
    text = make_text(seed, 60_000)
    view = TextView([(0, text)], 1, needle_words(NEEDLES))
    assert view.indexed
    for needle in NEEDLES:
        for cap in (1, 3, 1000):
            assert view.find_all(needle, cap) == plain_find_all(text, needle, cap), needle


def test_occurrences_across_block_boundaries_are_found(small_blocks):
    filler = b"x " * 600
    needle = b"database disk image is malformed"
    text = filler[:-3] + b" " + needle + b" " + filler  # the needle straddles the first block end
    view = TextView([(0, text)], 1, needle_words([needle]))
    assert view.find_all(needle, 8) == plain_find_all(text, needle, 8) != []


def test_absent_words_rule_a_needle_out(small_blocks):
    text = b"alpha beta gamma " * 200
    view = TextView([(0, text)], 1, needle_words([b"alpha delta gamma"]))
    assert not view.may_contain(b"alpha delta gamma")  # inner word missing
    assert not view.may_contain(b"xbeta ")  # no word ends with "xbeta"
    assert not view.may_contain(b" gammaz")  # no word starts with "gammaz"
    assert view.may_contain(b" gam")  # "gamma" starts with "gam"
    assert view.may_contain(b"eta ")  # "beta" ends with "eta"
    assert view.may_contain(b"lph")  # a single word can be inside a longer one
    assert view.find_all(b"", 3) == [0, 1, 2]


def test_too_many_distinct_words_keeps_only_the_exact_tests(small_blocks, monkeypatch):
    monkeypatch.setattr(textindex, "MAX_WORDS", 50)
    rng = random.Random(9)
    words = [bytes(rng.choice(b"abcdefghij") for _ in range(8)) for _ in range(400)]
    text = b" ".join(words) + b" inner word here "
    view = TextView([(0, text)], 1, needle_words([b"x inner word here x", b" missing inner "]))
    assert view.indexed
    assert view.may_contain(b"OpenSSL ")  # start/end tests are skipped without the full word list
    assert not view.may_contain(b" missing inner ")  # "missing" is a tracked inner word that does not occur
    assert view.find_all(b" inner word here ", 4) == plain_find_all(text, b" inner word here ", 4)


def test_inner_words_that_are_not_tracked_use_the_word_list(small_blocks):
    text = b"one two three " * 100
    view = TextView([(0, text)], 1, frozenset())
    assert view.may_contain(b"one two three")
    assert not view.may_contain(b"one four three")


def test_small_views_have_no_index():
    view = TextView([(0, b"some text here")], 1, needle_words([b"a b c"]))
    assert not view.indexed and view.may_contain(b"anything at all")


def test_needle_words():
    assert needle_words([b"a bc d", b"OpenSSL ", b"single", b"x_y"]) == frozenset({b"a", b"bc", b"d", b"OpenSSL", b"x", b"y"})


def test_scanner_results_do_not_depend_on_the_index(monkeypatch):
    text = make_text(3, 200_000) + b"\x00inflate 1.3.1 Copyright 1995-2024 Mark Adler\x00"
    plain = [(m.lib, m.version, m.evidence) for m in Scanner(SIGNATURES).results()]
    scanner = Scanner(SIGNATURES)
    scanner.feed(text)
    without = [(m.lib, m.version, m.evidence) for m in scanner.results()]
    monkeypatch.setattr(textindex, "WORD_INDEX_MIN", 1024)
    monkeypatch.setattr(textindex, "WORD_BLOCK", 4096)
    scanner = Scanner(SIGNATURES)
    scanner.feed(text)
    with_index = [(m.lib, m.version, m.evidence) for m in scanner.results()]
    assert plain == [] and with_index == without and any(lib == "zlib" for lib, _v, _e in with_index)
