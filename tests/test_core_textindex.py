from __future__ import annotations

import pytest

from lib_fingerprint.core.textindex import RUN_MIN, TextIndex, TextView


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
