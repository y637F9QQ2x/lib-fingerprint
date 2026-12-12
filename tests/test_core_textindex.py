from __future__ import annotations

import random
import re

import pytest

from lib_fingerprint.core import extractors, textindex
from lib_fingerprint.core.textindex import RUN_MIN, TextIndex, TextView, find, find_all, finditer


def le(text: str) -> bytes:
    return text.encode("utf-16-le")


def be(text: str) -> bytes:
    return text.encode("utf-16-be")


def test_ascii_runs_are_joined_and_mapped_back():
    data = b"\x01\x02hello world\x00\x90abc\x00\xffsecond run here\x00"
    index = TextIndex(data)
    assert index.ascii.text == b"hello world\x00second run here"
    assert len(index.ascii) == 2
    for needle in (b"hello", b"world", b"second", b"here"):
        (position,) = index.ascii.find_all(needle, 8)
        assert data[index.ascii.to_offset(position) :].startswith(needle)


def test_short_runs_are_not_indexed():
    data = b"\x00" + b"a" * (RUN_MIN - 1) + b"\x00" + b"b" * RUN_MIN + b"\x00"
    index = TextIndex(data)
    assert index.ascii.text == b"b" * RUN_MIN


def test_tab_newline_and_carriage_return_belong_to_runs():
    data = b"\xffline one\n\tline two\r\n\xff"
    assert TextIndex(data).ascii.text == b"line one\n\tline two\r\n"


def test_utf16le_runs_in_the_same_pass():
    data = b"\x00\x00" + le("Microsoft Visual C++") + b"\x00\x00" + b"plain ascii text\x00"
    index = TextIndex(data)
    assert index.utf16le.text == b"Microsoft Visual C++"
    assert index.ascii.text == b"plain ascii text"
    (position,) = index.utf16le.find_all(b"Visual", 4)
    offset = index.utf16le.to_offset(position)
    assert data[offset : offset + 12] == le("Visual")
    assert index.utf16le.scale == 2 and index.ascii.scale == 1


def test_wide_runs_can_be_skipped():
    data = le("wide string text") + b"\x00\x00"
    index = TextIndex(data, wide=False)
    assert index.utf16le.text == b"" and len(index.utf16le) == 0


def test_utf16be_only_when_asked():
    data = b"\x00\x00" + be("big endian text") + b"\x00\x00"
    assert TextIndex(data).utf16be.text == b""
    index = TextIndex(data, big_endian=True)
    assert index.utf16be.text == b"big endian text"
    (position,) = index.utf16be.find_all(b"endian", 4)
    offset = index.utf16be.to_offset(position)
    assert data[offset : offset + 12] == be("endian")
    assert index.view("utf16be") is index.utf16be and index.view("ascii") is index.ascii


def test_find_all_respects_the_cap_and_separators():
    index = TextIndex(b"\x00".join([b"needle stack"] * 5))
    assert len(index.ascii.find_all(b"needle", 3)) == 3
    assert len(index.ascii.find_all(b"needle", 10)) == 5
    # Runs are joined by NUL, so a needle never matches across two runs.
    assert TextIndex(b"abcdef\x01ghijkl").ascii.find_all(b"efgh", 5) == []
    assert TextIndex(b"").ascii.find_all(b"x", 5) == []


def test_to_offset_before_the_first_run_clamps():
    view = TextView([(100, b"abcdef")], 1)
    assert view.to_offset(0) == 100 and view.to_offset(3) == 103
    assert view.to_offset(-1) == 99  # never raises, maps relative to the first run


@pytest.mark.parametrize("size", [0, 1, RUN_MIN, 4096])
def test_index_of_noise_is_empty(size):
    index = TextIndex(bytes(range(0x80, 0x100)) * (size // 128 + 1))
    assert index.ascii.text == b"" and index.utf16le.text == b""


# ------------------------------------------------------------------ window-by-window scanning (GIL)

PATHS = [
    b"/opt/rs/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.197/src/de.rs",
    b"/work/.cargo/git/checkouts/tokio-a1b2c3d4e5f60718/7d4a9f2/tokio/src/lib.rs",
    b"/src/vendor/ring-0.17.8/src/lib.rs",
    b"/rustc/82e1608dfa6e0b5569232559e3d385fea5a93112/library/std/src/io.rs",
    b"/build/zlib-1.2.13/inflate.c",
    b"/vcpkg/buildtrees/libpng/src/v1.6.43-abc/png.c",
    b"/opt/cc/.conan/data/openssl/3.1.4/_/_/package",
    b"/nix/store/0c1zyfy3ar8m0q2f8w8kqv6b1x2gpk4v-curl-8.4.0/lib",
    b"sqlite-autoconf-3420000",
]


def mixed_buffer(seed: int) -> bytes:
    """ASCII, UTF-16LE and UTF-16BE runs, paths, NUL padding and noise in random order."""
    rng = random.Random(seed)
    parts = []
    for _ in range(rng.randint(1, 80)):
        kind = rng.random()
        text = bytes(rng.choice(b"abc def\t\n./-_0123") for _ in range(rng.randint(0, 90)))
        if kind < 0.25:
            parts.append(text)
        elif kind < 0.4:
            parts.append(text.decode("ascii").encode("utf-16-le"))
        elif kind < 0.55:
            parts.append(text.decode("ascii").encode("utf-16-be"))
        elif kind < 0.75:
            parts.append(rng.choice(PATHS) + bytes(rng.randint(0, 2)))
        elif kind < 0.88:
            parts.append(bytes(rng.randint(0, 40)))
        else:
            parts.append(bytes(rng.randrange(256) for _ in range(rng.randint(0, 24))))
    return b"".join(parts)


def whole_buffer_runs(buffer: bytes) -> tuple[list, list]:
    """The runs one regular-expression call over the whole buffer finds (the reference)."""
    return (
        [match.span() for match in textindex._RUN_RE.finditer(buffer)],
        [match.span() for match in textindex._BE_RE.finditer(buffer)],
    )


def windowed_runs(buffer: bytes, window: int) -> tuple[list, list]:
    def mixed(start):
        return (2, textindex._LE_FOLLOW) if buffer[start + 1] == 0 else (1, textindex._ASCII_FOLLOW)

    return (
        list(textindex._runs(textindex._RUN_RE, buffer, mixed, window)),
        list(textindex._runs(textindex._BE_RE, buffer, lambda _start: (2, textindex._BE_FOLLOW), window)),
    )


@pytest.mark.parametrize("window", [13, 14, 17, 64, 97, 1000])
def test_text_runs_are_the_same_window_by_window(window):
    for seed in range(60):
        buffer = mixed_buffer(seed)
        assert windowed_runs(buffer, window) == whole_buffer_runs(buffer), seed
        whole = TextIndex(buffer, big_endian=True)
        windowed = TextIndex(buffer, big_endian=True, window=window)
        for name in ("ascii", "utf16le", "utf16be"):
            assert getattr(windowed, name).text == getattr(whole, name).text, (seed, name)
            assert getattr(windowed, name)._o_starts == getattr(whole, name)._o_starts, (seed, name)


def test_runs_crossing_many_windows_are_followed():
    buffer = b"\x00" + b"a" * 1000 + b"\x00" + "wide text run".encode("utf-16-le") * 20 + b"\x01"
    whole = TextIndex(buffer)
    for window in (13, 50, 333):
        windowed = TextIndex(buffer, window=window)
        assert windowed.ascii.text == whole.ascii.text == b"a" * 1000
        assert windowed.utf16le.text == whole.utf16le.text
    with pytest.raises(ValueError):
        TextIndex(buffer, window=2 * RUN_MIN)


@pytest.mark.parametrize("window", [1, 3, 64, 97])
def test_find_and_find_all_are_the_same_window_by_window(window):
    rng = random.Random(window)
    for _ in range(200):
        data = bytes(rng.choice(b"ab\x00") for _ in range(rng.randint(0, 400)))
        for needle in (b"a", b"ab", b"aba\x00", b"bbb", b""):
            start = rng.randint(0, 20)
            end = rng.choice([None, rng.randint(0, len(data) + 5)])
            limit = len(data) if end is None else min(end, len(data))
            assert find(data, needle, start, end, window) == data.find(needle, start, limit)
            expected = []
            position = data.find(needle, start, limit)
            while position >= 0 and len(expected) < 7:
                expected.append(position)
                position = data.find(needle, position + 1, limit)
            assert find_all(data, needle, 7, start, end, window) == expected
    assert find_all(b"aaa", b"a", 0) == []


EXTRACTOR_REGEXES = [
    extractors._CRATE_RE,
    extractors._GIT_RE,
    extractors._VENDOR_RE,
    extractors._RUSTC_RE,
    extractors._GENERIC_PATH_RE,
    extractors._VCPKG_RE,
    extractors._CONAN_RE,
    extractors._NIX_RE,
    extractors._SQLITE_PATH_RE,
]


@pytest.mark.parametrize("window", [64, 97, 1000])
def test_windowed_finditer_gives_the_whole_buffer_matches(window):
    for seed in range(40):
        data = mixed_buffer(seed)
        for regex in EXTRACTOR_REGEXES:
            expected = [(m.span(), m.groups()) for m in regex.finditer(data)]
            got = [(m.span(), m.groups()) for m in finditer(regex, data, extractors.REGEX_REACH, window)]
            assert got == expected, (seed, regex.pattern)


def test_windowed_finditer_keeps_look_behind_context():
    regex = re.compile(rb"(?<![a-z])x\d")
    data = b"ax1 " * 40 + b" x2"
    assert [m.start() for m in finditer(regex, data, 8, window=4)] == [m.start() for m in regex.finditer(data)]
