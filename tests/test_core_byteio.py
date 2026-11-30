from __future__ import annotations

import pytest

from lib_fingerprint.core.byteio import ByteReader, encode_uvarint, escape_bytes, printable_span
from lib_fingerprint.core.errors import ParseError


def test_sequential_reads_and_position():
    reader = ByteReader(b"\x01\x02\x03\x04\x05\x06\x07\x08\x09")
    assert reader.u8() == 1
    assert reader.uint(2) == 0x0302
    assert reader.uint(2, big_endian=True) == 0x0405
    assert reader.pos == 5 and reader.remaining == 4
    assert reader.peek(2) == b"\x06\x07" and reader.pos == 5
    assert reader.read(4) == b"\x06\x07\x08\x09"
    assert reader.remaining == 0
    with pytest.raises(ParseError):
        reader.u8()


@pytest.mark.parametrize("size,expected", [(1, 0x11), (2, 0x2211), (4, 0x44332211), (8, 0x8877665544332211)])
def test_uint_sizes(size, expected):
    reader = ByteReader(bytes.fromhex("1122334455667788"))
    assert reader.uint(size) == expected


def test_uint_rejects_odd_sizes():
    with pytest.raises(ParseError):
        ByteReader(b"\x00" * 8).uint(3)


def test_window_limits_reads():
    reader = ByteReader(b"abcdefgh", start=2, end=5)
    assert (reader.start, reader.end, reader.pos) == (2, 5, 2)
    assert reader.read(3) == b"cde"
    with pytest.raises(ParseError):
        reader.read(1)
    reader.seek(2)
    with pytest.raises(ParseError):
        reader.seek(6)
    with pytest.raises(ParseError):
        reader.seek(1)


@pytest.mark.parametrize("start,end", [(-1, None), (5, 3), (0, 99), (9, None)])
def test_bad_windows(start, end):
    with pytest.raises(ParseError):
        ByteReader(b"12345678", start=start, end=end)


def test_type_checks():
    with pytest.raises(ParseError):
        ByteReader("text")  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        ByteReader(b"x", start=True)  # bool is not an index
    reader = ByteReader(bytearray(b"abc"))
    with pytest.raises(ParseError):
        reader.read(1.0)  # type: ignore[arg-type]
    assert ByteReader(memoryview(b"xy")).read(2) == b"xy"


def test_skip_and_negative_counts():
    reader = ByteReader(b"abcdef")
    reader.skip(2)
    assert reader.read(1) == b"c"
    for bad in (-1, 4):
        with pytest.raises(ParseError):
            reader.skip(bad)
    with pytest.raises(ParseError):
        reader.peek(-1)


def test_reader_copies_mutable_input():
    data = bytearray(b"abc")
    reader = ByteReader(data)
    data[0] = 0x7A
    assert reader.read(1) == b"a"


# Known answers from Go's encoding/binary (PutUvarint) documentation and tests.
UVARINT_VECTORS = [
    (0, "00"),
    (1, "01"),
    (127, "7f"),
    (128, "8001"),
    (255, "ff01"),
    (300, "ac02"),
    (16384, "808001"),
    ((1 << 63), "80808080808080808001"),
    ((1 << 64) - 1, "ffffffffffffffffff01"),
]


@pytest.mark.parametrize("value,encoded", UVARINT_VECTORS)
def test_uvarint_known_answers(value, encoded):
    raw = bytes.fromhex(encoded)
    assert encode_uvarint(value) == raw
    reader = ByteReader(raw + b"\xee")
    assert reader.uvarint() == value
    assert reader.read(1) == b"\xee"


@pytest.mark.parametrize(
    "raw",
    [
        "ffffffffffffffffff02",  # tenth byte > 1 overflows 64 bits
        "ffffffffffffffffff81",  # tenth byte continues
        "ffffffffffffffffffff01",  # eleven bytes
        "80",  # truncated
        "",
    ],
)
def test_uvarint_rejects_bad_encodings(raw):
    with pytest.raises(ParseError):
        ByteReader(bytes.fromhex(raw)).uvarint()


def test_uvarint_custom_length_limit():
    with pytest.raises(ParseError):
        ByteReader(bytes.fromhex("808001")).uvarint(max_bytes=2)


@pytest.mark.parametrize("value", [-1, 1 << 64, 1.5, True, "1"])
def test_encode_uvarint_range(value):
    with pytest.raises(ParseError):
        encode_uvarint(value)  # type: ignore[arg-type]


def test_escape_bytes():
    assert escape_bytes(b'plain "quoted" \\ text') == 'plain \\"quoted\\" \\\\ text'
    assert escape_bytes(b"\x00\x09\x0a\x0d\x7f\xff") == "\\x00\\t\\n\\r\\x7f\\xff"
    assert escape_bytes(b"abcdef", 3) == "abc..."
    assert escape_bytes(b"abc", -5) == "..."
    assert escape_bytes(b"") == ""


def test_printable_span():
    data = b"\x00\x01hello world\x00tail"
    start = data.index(b"world")
    assert printable_span(data, start, start + 5) == (2, 13)
    assert printable_span(data, start, start + 5, max_before=2, max_after=0) == (start - 2, start + 5)
    assert printable_span(data, -10, 200) == (0, len(data))
    assert printable_span(data, 5, 2) == (2, 13)
    assert printable_span(b"", 0, 0) == (0, 0)
