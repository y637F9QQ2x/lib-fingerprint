"""Bounds-checked byte access.

Every read goes through :class:`ByteReader`, which raises
:class:`~.errors.ParseError` for out-of-range access instead of
``IndexError`` or ``struct.error``.
"""

from __future__ import annotations

from .errors import ParseError

__all__ = [
    "ByteReader",
    "MAX_UVARINT_BYTES",
    "encode_uvarint",
    "escape_bytes",
    "plain_text",
    "printable_span",
]

#: Longest unsigned varint accepted (enough for 64-bit values, as in Go).
MAX_UVARINT_BYTES = 10

_PRINTABLE = frozenset(range(0x20, 0x7F)) | {0x09}


def _check_index(name: str, value: object) -> int:
    if type(value) is not int:
        raise ParseError(f"{name} must be an int, not {type(value).__name__}")
    return value


class ByteReader:
    """Sequential reader over an immutable byte buffer.

    ``start`` and ``end`` limit the readable window; positions are absolute
    offsets into ``data``.
    """

    __slots__ = ("_data", "_start", "_end", "_pos")

    def __init__(self, data: bytes | bytearray | memoryview, start: int = 0, end: int | None = None) -> None:
        if isinstance(data, bytes):
            buffer = data
        elif isinstance(data, (bytearray, memoryview)):
            buffer = bytes(data)
        else:
            raise ParseError(f"ByteReader needs bytes, not {type(data).__name__}")
        size = len(buffer)
        start = _check_index("start", start)
        end = size if end is None else _check_index("end", end)
        if not 0 <= start <= end <= size:
            raise ParseError(f"window [{start}, {end}) is outside a buffer of {size} bytes")
        self._data = buffer
        self._start = start
        self._end = end
        self._pos = start

    @property
    def pos(self) -> int:
        """Absolute offset of the next byte to read."""
        return self._pos

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._end

    @property
    def remaining(self) -> int:
        return self._end - self._pos

    def seek(self, pos: int) -> None:
        """Move to absolute offset ``pos`` (which must be inside the window)."""
        pos = _check_index("position", pos)
        if not self._start <= pos <= self._end:
            raise ParseError(f"seek to {pos} is outside [{self._start}, {self._end}]")
        self._pos = pos

    def skip(self, count: int) -> None:
        count = _check_index("count", count)
        if count < 0 or count > self.remaining:
            raise ParseError(f"cannot skip {count} bytes at offset {self._pos} ({self.remaining} left)")
        self._pos += count

    def peek(self, count: int) -> bytes:
        count = _check_index("count", count)
        if count < 0 or count > self.remaining:
            raise ParseError(f"cannot read {count} bytes at offset {self._pos} ({self.remaining} left)")
        return self._data[self._pos : self._pos + count]

    def read(self, count: int) -> bytes:
        chunk = self.peek(count)
        self._pos += len(chunk)
        return chunk

    def u8(self) -> int:
        return self.read(1)[0]

    def uint(self, size: int, big_endian: bool = False) -> int:
        """Unsigned integer of ``size`` bytes (1, 2, 4 or 8)."""
        if size not in (1, 2, 4, 8):
            raise ParseError(f"unsupported integer size {size!r}")
        return int.from_bytes(self.read(size), "big" if big_endian else "little")

    def uvarint(self, max_bytes: int = MAX_UVARINT_BYTES) -> int:
        """Unsigned LEB128 varint (Go ``encoding/binary.Uvarint``), at most 64 bits."""
        value = 0
        shift = 0
        start = self._pos
        for index in range(max_bytes):
            byte = self.u8()
            if index == MAX_UVARINT_BYTES - 1 and byte > 1:
                raise ParseError(f"varint at offset {start} overflows 64 bits")
            value |= (byte & 0x7F) << shift
            if byte < 0x80:
                return value
            shift += 7
        raise ParseError(f"varint at offset {start} is longer than {max_bytes} bytes")


def encode_uvarint(value: int) -> bytes:
    """Inverse of :meth:`ByteReader.uvarint`."""
    if type(value) is not int or not 0 <= value < (1 << 64):
        raise ParseError(f"varint value out of range: {value!r}")
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def escape_bytes(raw: bytes, max_len: int = 160) -> str:
    """Printable ASCII text for ``raw``: ``\\`` and ``"`` escaped, other bytes as ``\\xNN``.

    The result is deterministic and truncated (with ``...``) after ``max_len``
    input bytes.
    """
    if max_len < 0:
        max_len = 0
    data = bytes(raw[:max_len])
    parts = []
    for byte in data:
        if byte == 0x5C:
            parts.append("\\\\")
        elif byte == 0x22:
            parts.append('\\"')
        elif 0x20 <= byte < 0x7F:
            parts.append(chr(byte))
        elif byte == 0x09:
            parts.append("\\t")
        elif byte == 0x0A:
            parts.append("\\n")
        elif byte == 0x0D:
            parts.append("\\r")
        else:
            parts.append(f"\\x{byte:02x}")
    if len(raw) > max_len:
        parts.append("...")
    return "".join(parts)


def plain_text(raw: bytes, max_len: int = 160) -> str:
    """``raw`` as text: printable ASCII unchanged (``\\`` and ``"`` too), every other byte as ``?``.

    For showing text taken from a binary as it is, without escapes, while
    control characters and non-ASCII bytes still cannot reach the output.
    The result is truncated (with ``...``) after ``max_len`` input bytes.
    """
    if max_len < 0:
        max_len = 0
    text = "".join(chr(byte) if 0x20 <= byte < 0x7F else "?" for byte in bytes(raw[:max_len]))
    return text + "..." if len(raw) > max_len else text


def printable_span(data: bytes, start: int, end: int, max_before: int = 48, max_after: int = 48) -> tuple[int, int]:
    """Grow ``[start, end)`` over the printable ASCII run around it.

    At most ``max_before`` bytes are added in front and ``max_after`` bytes
    behind. Out-of-range arguments are clamped, never rejected.
    """
    size = len(data)
    start = min(max(start, 0), size)
    end = min(max(end, start), size)
    low = start
    limit = max(start - max(max_before, 0), 0)
    while low > limit and data[low - 1] in _PRINTABLE:
        low -= 1
    high = end
    limit = min(end + max(max_after, 0), size)
    while high < limit and data[high] in _PRINTABLE:
        high += 1
    return low, high
