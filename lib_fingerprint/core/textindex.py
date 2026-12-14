"""Text runs of a buffer, extracted once so that many needles can be searched cheaply.

Searching hundreds of error strings with one ``bytes.find`` pass each over a
64 MiB region costs hundreds of full passes. Every error string is printable
text of at least :data:`RUN_MIN` characters, so it can only occur inside a
run of at least that many printable characters. :class:`TextIndex` finds
those runs in one regular-expression pass (plain ASCII and UTF-16LE runs in
the same pass, UTF-16BE runs in a second pass when asked for), joins each
kind with NUL separators into a small text and maps positions in that text
back to buffer offsets. Needles are then searched in the joined text, which
is usually a few percent of the buffer.

When the data is mostly text, the joined text is almost as large as the
buffer, and one search per needle would again cost hundreds of full passes.
A view of at least :data:`WORD_INDEX_MIN` characters is therefore split into
blocks of about :data:`WORD_BLOCK` characters (cut between words) and
indexed in one pass: the distinct *words* (runs of letters and digits) of
the whole view, and for every word of interest (the words of the needles the
caller will search, given as ``words``) the blocks it occurs in. A needle is
then only searched where it can occur:

* a word of the needle with a non-word character on both sides must be a
  word of the text, in the block where the occurrence starts or the next
  one (an occurrence spans at most two blocks);
* a word at the end of the needle must start a word of the text, and one
  at its start must end a word.

These tests never rule out an occurrence, so the results are the same with
and without the index.

Python's regular expressions and ``bytes.find`` hold the GIL for a whole
call, so no call here examines a whole region at once: :func:`find`,
:func:`find_all`, :func:`finditer` and the run scan of :class:`TextIndex`
work in windows of :data:`SCAN_WINDOW` bytes that overlap by what the
longest possible match needs, and give exactly what one call over the whole
buffer gives.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterable, Iterator

__all__ = [
    "MAX_WORDS",
    "RUN_MIN",
    "SCAN_WINDOW",
    "WORD_BLOCK",
    "WORD_INDEX_MIN",
    "TextIndex",
    "TextView",
    "find",
    "find_all",
    "finditer",
    "needle_words",
]

#: Shortest run that is indexed (the minimum error-string length).
RUN_MIN = 6
#: Views of at least this many characters get a word index.
WORD_INDEX_MIN = 4 << 20
#: Approximate size of an index block (it must exceed the longest needle).
WORD_BLOCK = 256 << 10
#: Distinct words kept at most for the start/end tests; with more (random-looking text) those tests are skipped.
MAX_WORDS = 1 << 19
#: Bytes one search or regular-expression call examines (plus what a match reaching past them needs).
SCAN_WINDOW = 1 << 20
_WORD = frozenset(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_TO_SPACE = bytes(byte if byte in _WORD else 0x20 for byte in range(256))
_NON_WORD_RE = re.compile(rb"[^0-9A-Za-z]")
_WORD_RE = re.compile(rb"[0-9A-Za-z]+")

_CLASS = rb"[\t\n\r\x20-\x7e]"
# One pass for both: a printable byte followed by more printable bytes
# (ASCII) or by NUL and further (printable, NUL) pairs (UTF-16LE).
_RUN_RE = re.compile(
    _CLASS + rb"(?:" + _CLASS + rb"{%d,}|\x00(?:" % (RUN_MIN - 1) + _CLASS + rb"\x00){%d,})" % (RUN_MIN - 1)
)
_BE_RE = re.compile(rb"(?:\x00" + _CLASS + rb"){%d,}" % RUN_MIN)
# The units the run regexes repeat, used to follow a run past the end of a window.
_ASCII_FOLLOW = re.compile(_CLASS + rb"*")
_LE_FOLLOW = re.compile(rb"(?:" + _CLASS + rb"\x00)*")
_BE_FOLLOW = re.compile(rb"(?:\x00" + _CLASS + rb")*")
# The shortest run either regex matches, in bytes (a UTF-16 run of RUN_MIN characters).
_SHORTEST_RUN = 2 * RUN_MIN


def _window(window: int | None) -> int:
    """``window``, or :data:`SCAN_WINDOW` (read at call time) when it is ``None``."""
    step = SCAN_WINDOW if window is None else window
    if type(step) is not int or step < 1:
        raise ValueError("the scan window must be a positive int")
    return step


def find(data: bytes, needle: bytes, start: int = 0, end: int | None = None, window: int | None = None) -> int:
    """``data.find(needle, start, end)`` (``start >= 0``) from calls that each examine about ``window`` bytes.

    A call covers ``window`` possible start positions plus the
    ``len(needle) - 1`` bytes an occurrence starting at the last of them
    needs, so the result is the same as one call over the whole range.
    """
    size = len(data) if end is None else max(0, min(end, len(data)))
    start = max(start, 0)
    if not needle:
        return data.find(needle, start, size)
    step = _window(window)
    reach = len(needle) - 1
    position = start
    while position + len(needle) <= size:
        found = data.find(needle, position, min(size, position + step + reach))
        if found >= 0:
            return found
        position += step
    return -1


def find_all(
    data: bytes, needle: bytes, cap: int, start: int = 0, end: int | None = None, window: int | None = None
) -> list[int]:
    """Offsets of up to ``cap`` (possibly overlapping) occurrences of ``needle`` in ``data[start:end]``, in order."""
    found: list[int] = []
    if cap <= 0:
        return found
    position = find(data, needle, start, end, window)
    while position >= 0:
        found.append(position)
        if len(found) >= cap:
            break
        position = find(data, needle, position + 1, end, window)
    return found


def finditer(
    regex: re.Pattern[bytes],
    data: bytes,
    reach: int,
    window: int | None = None,
    should_cancel: Callable[[], bool] | None = None,
) -> Iterator[re.Match[bytes]]:
    """The matches ``regex.finditer(data)`` gives, from calls that each examine about ``window + reach`` bytes.

    Every call starts where the previous one stopped and keeps the matches
    that start in its first ``window`` bytes; it sees ``reach`` bytes more,
    and the bytes before its start for look-behind. The result is exactly
    that of one call over the whole buffer when no match (with its
    look-ahead) is longer than ``reach`` bytes and ``regex`` cannot match
    the empty string. Before every call after the first, ``should_cancel()``
    is asked and a true answer ends the iteration early.
    """
    step = _window(window)
    size = len(data)
    position = 0
    while position < size:
        if position and should_cancel is not None and should_cancel():
            return
        stop = position + step
        if stop + reach >= size:
            yield from regex.finditer(data, position)
            return
        resume = stop
        for match in regex.finditer(data, position, stop + reach):
            if match.start() >= stop:
                break
            yield match
            resume = max(resume, match.end())
        position = resume


def _search_byte(
    regex: re.Pattern[bytes], data: bytes, start: int, window: int | None = None
) -> re.Match[bytes] | None:
    """``regex.search(data, start)`` for a regex that matches exactly one byte, window by window."""
    step = _window(window)
    size = len(data)
    position = start
    while position < size:
        found = regex.search(data, position, min(size, position + step))
        if found is not None:
            return found
        position += step
    return None


def _runs(
    regex: re.Pattern[bytes],
    buffer: bytes,
    unit: Callable[[int], tuple[int, re.Pattern[bytes]]],
    window: int | None = None,
) -> Iterator[tuple[int, int]]:
    """``(start, end)`` of every match ``regex.finditer(buffer)`` gives, from calls of about ``window`` bytes.

    ``regex`` matches maximal runs of a unit of 1 or 2 bytes, at least
    :data:`_SHORTEST_RUN` bytes long; ``unit(start)`` gives the width of the
    unit of the run starting at ``start`` and a regex matching any number of
    those units. A run that ends less than one unit before the end of a
    window may go on, so it is followed window by window with that regex. A
    run starting less than :data:`_SHORTEST_RUN` bytes before the end of a
    window may not be seen in it, so the next window starts there. Anything
    else is exactly what one call over the whole buffer finds.
    """
    step = _window(window)
    if step <= _SHORTEST_RUN:
        raise ValueError("the scan window must be longer than the shortest run")
    size = len(buffer)
    position = 0
    while position < size:
        stop = position + step
        if stop >= size:
            for match in regex.finditer(buffer, position):
                yield match.span()
            return
        resume = max(position, stop - _SHORTEST_RUN + 1)
        for match in regex.finditer(buffer, position, stop):
            start, end = match.span()
            width, follow = unit(start)
            if end + width > stop:
                while True:  # the run reaches the end of the window: follow it
                    limit = min(size, end + step)
                    end = follow.match(buffer, end, limit).end()  # type: ignore[union-attr]
                    if end + width <= limit or limit >= size:
                        break
                yield start, end
                resume = end
                break
            yield start, end
            resume = max(end, stop - _SHORTEST_RUN + 1)
        position = resume


def needle_words(needles: Iterable[bytes]) -> frozenset[bytes]:
    """The words of ``needles`` whose blocks the index tracks: every word with a non-word character on at least one side."""
    out: set[bytes] = set()
    for needle in needles:
        for match in _WORD_RE.finditer(needle):
            if match.start() > 0 or match.end() < len(needle):
                out.add(match.group(0))
    return frozenset(out)


class _WordIndex:
    """Blocks of a view, the blocks of every word of interest and (if not too many) all distinct words."""

    __slots__ = ("starts", "masks", "words", "_prefixes", "_suffixes")

    def __init__(self, text: bytes, interest: frozenset[bytes]) -> None:
        starts: list[int] = []
        masks: dict[bytes, int] = {}
        words: set[bytes] | None = set()
        start = 0
        size = len(text)
        while start < size:
            # Blocks end on a non-word byte, so no word is cut in two.
            cut = _search_byte(_NON_WORD_RE, text, min(start + WORD_BLOCK, size))
            end = cut.start() if cut is not None else size
            block = set(text[start:end].translate(_TO_SPACE).split())
            bit = 1 << len(starts)
            starts.append(start)
            for word in block & interest:
                masks[word] = masks.get(word, 0) | bit
            if words is not None:
                words |= block
                if len(words) > MAX_WORDS:
                    words = None
            start = end + 1 if cut is not None else end
        self.starts = starts
        self.masks = masks
        self.words = words
        self._prefixes: list[bytes] | None = None
        self._suffixes: list[bytes] | None = None

    def _extensions(self, word: bytes, at_end: bool) -> int:
        """How many words of the text start (``at_end``) or end with ``word``, counting at most two."""
        if at_end:
            if self._prefixes is None:
                self._prefixes = sorted(self.words or ())
            items, key = self._prefixes, word
        else:
            if self._suffixes is None:
                self._suffixes = sorted(item[::-1] for item in self.words or ())
            items, key = self._suffixes, word[::-1]
        position = bisect_left(items, key)
        count = 0
        while count < 2 and position + count < len(items) and items[position + count].startswith(key):
            count += 1
        return count

    def blocks(self, needle: bytes, interest: frozenset[bytes]) -> int:
        """Bit mask of the blocks an occurrence of ``needle`` may start in."""
        mask = (1 << len(self.starts)) - 1
        for match in _WORD_RE.finditer(needle):
            word = match.group(0)
            left, right = match.start() > 0, match.end() < len(needle)
            if not (left or right):
                continue  # the needle is one word: it may lie inside any longer word
            exact = left and right
            if not exact:
                # A word at the start (end) of the needle may be the tail (head) of a longer word.
                if self.words is None:
                    continue
                count = self._extensions(word, at_end=left)
                if count == 0:
                    return 0
                exact = count == 1 and word in self.words
            if exact:
                if word in interest:
                    found = self.masks.get(word, 0)
                    # The word lies in the starting block or the next one.
                    mask &= found | (found >> 1)
                elif self.words is not None and word not in self.words:
                    return 0
            if not mask:
                return 0
        return mask


class TextView:
    """Runs of one encoding, joined by NUL; positions map back to buffer offsets.

    ``scale`` is the number of buffer bytes per character (1 or 2);
    ``words`` are the needle words the word index tracks (see
    :func:`needle_words`).
    """

    __slots__ = ("text", "scale", "_t_starts", "_o_starts", "_interest", "_index", "_built")

    def __init__(self, runs: list[tuple[int, bytes]], scale: int, words: frozenset[bytes] = frozenset()) -> None:
        t_starts = []
        o_starts = []
        position = 0
        for origin, text in runs:
            t_starts.append(position)
            o_starts.append(origin)
            position += len(text) + 1
        self.text = b"\x00".join(text for _origin, text in runs)
        self.scale = scale
        self._t_starts = t_starts
        self._o_starts = o_starts
        self._interest = words
        self._index: _WordIndex | None = None
        self._built = False

    def __len__(self) -> int:
        return len(self._t_starts)

    @property
    def indexed(self) -> bool:
        """True when the view is large enough to use a word index."""
        return self._word_index() is not None

    def to_offset(self, position: int) -> int:
        """Buffer offset of character ``position`` of :attr:`text`."""
        index = bisect_right(self._t_starts, position) - 1
        if index < 0:
            index = 0
        return self._o_starts[index] + (position - self._t_starts[index]) * self.scale

    def _word_index(self) -> _WordIndex | None:
        if not self._built:
            self._built = True
            if len(self.text) >= WORD_INDEX_MIN:
                self._index = _WordIndex(self.text, self._interest)
        return self._index

    def may_contain(self, needle: bytes) -> bool:
        """False only when ``needle`` certainly does not occur in :attr:`text`."""
        index = self._word_index()
        return index is None or index.blocks(needle, self._interest) != 0

    def find_all(self, needle: bytes, cap: int) -> list[int]:
        """Positions in :attr:`text` of up to ``cap`` occurrences of ``needle``, in order."""
        found: list[int] = []
        text = self.text
        index = self._word_index()
        if index is None or not needle:
            ranges = [(0, len(text))]
        else:
            mask = index.blocks(needle, self._interest)
            ranges = []
            starts = index.starts
            block = 0
            while mask:
                if mask & 1:
                    low = starts[block]
                    high = starts[block + 1] if block + 1 < len(starts) else len(text)
                    # An occurrence that starts in this block may end in the next one.
                    high = min(len(text), high + len(needle) - 1)
                    if ranges and low <= ranges[-1][1]:
                        ranges[-1] = (ranges[-1][0], max(ranges[-1][1], high))
                    else:
                        ranges.append((low, high))
                mask >>= 1
                block += 1
        for low, high in ranges:
            position = find(text, needle, low, high)
            while position >= 0 and len(found) < cap:
                found.append(position)
                position = find(text, needle, position + 1, high)
            if len(found) >= cap:
                break
        return found


class TextIndex:
    """ASCII, UTF-16LE and (optionally) UTF-16BE text runs of ``buffer``.

    ``words`` (see :func:`needle_words`) are passed to every view for its
    word index. The runs are found window by window (``window``, default
    :data:`SCAN_WINDOW`), with the same result as one pass over the buffer.
    """

    __slots__ = ("ascii", "utf16le", "utf16be")

    def __init__(
        self,
        buffer: bytes,
        *,
        wide: bool = True,
        big_endian: bool = False,
        words: frozenset[bytes] = frozenset(),
        window: int | None = None,
    ) -> None:
        ascii_runs: list[tuple[int, bytes]] = []
        wide_runs: list[tuple[int, bytes]] = []

        def mixed_unit(start: int) -> tuple[int, re.Pattern[bytes]]:
            return (2, _LE_FOLLOW) if buffer[start + 1] == 0 else (1, _ASCII_FOLLOW)

        for start, end in _runs(_RUN_RE, buffer, mixed_unit, window):
            if buffer[start + 1] == 0:
                if wide:
                    wide_runs.append((start, buffer[start:end:2]))
            else:
                ascii_runs.append((start, buffer[start:end]))
        self.ascii = TextView(ascii_runs, 1, words)
        self.utf16le = TextView(wide_runs, 2, words)
        be_runs: list[tuple[int, bytes]] = []
        if big_endian:
            for start, end in _runs(_BE_RE, buffer, lambda _start: (2, _BE_FOLLOW), window):
                be_runs.append((start, buffer[start + 1 : end : 2]))
        self.utf16be = TextView(be_runs, 2, words)

    def view(self, encoding: str) -> TextView:
        """The view of ``encoding`` (``"ascii"``, ``"utf16le"`` or ``"utf16be"``)."""
        return getattr(self, encoding)
