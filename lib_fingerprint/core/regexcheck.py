"""Static checks for the regular expressions used by version patterns.

Version patterns may come from user-supplied signature files, so they are
restricted to a regex subset whose matching cost stays small:

* printable ASCII only (other bytes are written as ``\\xNN``), at most
  :data:`MAX_REGEX_LENGTH` characters and :data:`MAX_GROUP_DEPTH` nested groups;
* no backreferences, inline flags, comments, conditionals, atomic groups or
  possessive quantifiers;
* a group that contains a repeat or an alternation may itself be repeated
  only a bounded number of times (at most :data:`MAX_NESTED_REPEAT`), which
  rules out the classic exponential-backtracking shapes such as ``(a+)+``;
* repeat counts of at most :data:`MAX_REPEAT` and at most
  :data:`MAX_UNBOUNDED` unbounded repeats (``*``, ``+``, ``{m,}``).

The scanner additionally runs every pattern only on small windows around a
literal *anchor*, see :func:`literal_prefix` and :func:`literal_runs`.
"""

from __future__ import annotations

import re
import string
from dataclasses import dataclass

from .errors import SignatureError

__all__ = [
    "MAX_GROUPS",
    "MAX_GROUP_DEPTH",
    "MAX_NESTED_REPEAT",
    "MAX_REGEX_LENGTH",
    "MAX_REPEAT",
    "MAX_UNBOUNDED",
    "anchor_in_regex",
    "check_regex",
    "compile_regex",
    "literal_prefix",
    "literal_runs",
]

MAX_REGEX_LENGTH = 512
MAX_REPEAT = 255
MAX_UNBOUNDED = 8
MAX_GROUPS = 9
MAX_GROUP_DEPTH = 8
MAX_NESTED_REPEAT = 4

_HEX = frozenset(string.hexdigits)
_CLASS_ESCAPES = frozenset("dDwWsS")
_ASSERT_ESCAPES = frozenset("bBAZ")
_CHAR_ESCAPES = {"t": "\t", "n": "\n", "r": "\r", "f": "\f", "v": "\v", "a": "\a"}
_IN_CLASS_LETTERS = frozenset("dDwWsStnrfvab")
_META = frozenset(".^$*+?{}[]()|")
_QUANT_RE = re.compile(r"\{(\d{1,4})(,(\d{0,4}))?\}")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,31}")

# Kinds of the item a following quantifier would apply to.
_CHAR, _GROUP, _ASSERT, _REPEAT = range(4)


@dataclass
class _Frame:
    lookaround: bool = False
    has_repeat: bool = False
    has_alternation: bool = False


def _printable_ascii(text: str) -> bool:
    return all(0x20 <= ord(ch) < 0x7F for ch in text)


def _escape(regex: str, i: int) -> tuple[int, int]:
    """Validate the escape at ``regex[i]`` (a backslash); return (next index, kind)."""
    if i + 1 >= len(regex):
        raise SignatureError("regex ends with a lone backslash")
    esc = regex[i + 1]
    if esc.isdigit():
        raise SignatureError(f"backreference or octal escape \\{esc} is not supported")
    if esc == "x":
        digits = regex[i + 2 : i + 4]
        if len(digits) != 2 or not all(ch in _HEX for ch in digits):
            raise SignatureError("\\x must be followed by two hex digits")
        return i + 4, _CHAR
    if esc in _ASSERT_ESCAPES:
        return i + 2, _ASSERT
    if esc in _CLASS_ESCAPES or esc in _CHAR_ESCAPES:
        return i + 2, _CHAR
    if esc.isalpha():
        raise SignatureError(f"escape \\{esc} is not supported")
    return i + 2, _CHAR


def _class_end(regex: str, i: int) -> int:
    """Index just past the character class starting at ``regex[i] == '['``."""
    n = len(regex)
    j = i + 1
    if j < n and regex[j] == "^":
        j += 1
    if j < n and regex[j] == "]":
        j += 1
    while j < n:
        ch = regex[j]
        if ch == "\\":
            if j + 1 >= n:
                break
            esc = regex[j + 1]
            if esc.isdigit():
                raise SignatureError("octal escapes are not supported in character classes")
            if esc == "x":
                digits = regex[j + 2 : j + 4]
                if len(digits) != 2 or not all(c in _HEX for c in digits):
                    raise SignatureError("\\x must be followed by two hex digits")
                j += 4
                continue
            if esc.isalpha() and esc not in _IN_CLASS_LETTERS:
                raise SignatureError(f"escape \\{esc} is not supported in character classes")
            j += 2
            continue
        if ch == "]":
            return j + 1
        if ch == "[":
            raise SignatureError("'[' inside a character class must be escaped")
        if regex.startswith(("--", "&&", "~~", "||"), j):
            raise SignatureError("ambiguous set operation inside a character class")
        j += 1
    raise SignatureError("unterminated character class")


def _group_open(regex: str, i: int) -> tuple[int, bool]:
    """Validate the group opening at ``regex[i] == '('``; return (next index, is_lookaround)."""
    if not regex.startswith("(?", i):
        return i + 1, False
    if regex.startswith("(?:", i):
        return i + 3, False
    if regex.startswith(("(?=", "(?!"), i):
        return i + 3, True
    if regex.startswith(("(?<=", "(?<!"), i):
        return i + 4, True
    if regex.startswith("(?P<", i):
        close = regex.find(">", i + 4)
        if close < 0 or not _NAME_RE.fullmatch(regex[i + 4 : close]):
            raise SignatureError("invalid group name")
        return close + 1, False
    raise SignatureError(
        "unsupported group syntax: inline flags, comments, conditionals, "
        "backreferences and atomic groups are not allowed"
    )


def _quantifier(regex: str, i: int) -> tuple[int, int | None, int]:
    """Parse the quantifier at ``regex[i]``; return (min, max or None, next index)."""
    ch = regex[i]
    if ch == "*":
        return 0, None, i + 1
    if ch == "+":
        return 1, None, i + 1
    if ch == "?":
        return 0, 1, i + 1
    match = _QUANT_RE.match(regex, i)
    if match is None:
        raise SignatureError("an unescaped '{' must start a {m}, {m,} or {m,n} repeat")
    low = int(match.group(1))
    if match.group(2) is None:
        high: int | None = low
    elif match.group(3):
        high = int(match.group(3))
    else:
        high = None
    if low > MAX_REPEAT or (high is not None and high > MAX_REPEAT):
        raise SignatureError(f"repeat counts are limited to {MAX_REPEAT}")
    if high is not None and high < low:
        raise SignatureError("repeat range is reversed")
    return low, high, match.end()


def check_regex(regex: object) -> str:
    """Raise :class:`SignatureError` unless ``regex`` is in the safe subset; return it."""
    if not isinstance(regex, str):
        raise SignatureError(f"regex must be a string, not {type(regex).__name__}")
    if not regex:
        raise SignatureError("regex is empty")
    if len(regex) > MAX_REGEX_LENGTH:
        raise SignatureError(f"regex is longer than {MAX_REGEX_LENGTH} characters")
    if not _printable_ascii(regex):
        raise SignatureError("regex must be printable ASCII (write other bytes as \\xNN)")
    frames = [_Frame()]
    last: tuple[int, _Frame | None] | None = None
    unbounded = 0
    i = 0
    n = len(regex)
    while i < n:
        ch = regex[i]
        if ch == "\\":
            i, kind = _escape(regex, i)
            last = (kind, None)
        elif ch == "[":
            i = _class_end(regex, i)
            last = (_CHAR, None)
        elif ch == "(":
            i, lookaround = _group_open(regex, i)
            frames.append(_Frame(lookaround=lookaround))
            if len(frames) - 1 > MAX_GROUP_DEPTH:
                raise SignatureError(f"groups may be nested at most {MAX_GROUP_DEPTH} deep")
            last = None
        elif ch == ")":
            if len(frames) == 1:
                raise SignatureError("unbalanced ')'")
            frame = frames.pop()
            frames[-1].has_repeat |= frame.has_repeat
            frames[-1].has_alternation |= frame.has_alternation
            last = (_ASSERT, None) if frame.lookaround else (_GROUP, frame)
            i += 1
        elif ch == "|":
            frames[-1].has_alternation = True
            last = None
            i += 1
        elif ch in "*+?{":
            low, high, end = _quantifier(regex, i)
            if last is None:
                raise SignatureError(f"quantifier at position {i} has nothing to repeat")
            kind, group = last
            if kind == _ASSERT:
                raise SignatureError(f"quantifier at position {i} follows an assertion")
            if kind == _REPEAT:
                raise SignatureError(f"multiple repeat at position {i}")
            if kind == _GROUP and group is not None and (group.has_repeat or group.has_alternation):
                if high is None or high > MAX_NESTED_REPEAT:
                    raise SignatureError(
                        "a group containing a repeat or an alternation may be repeated at most "
                        f"{MAX_NESTED_REPEAT} times (nested quantifiers)"
                    )
            if high is None:
                unbounded += 1
                if unbounded > MAX_UNBOUNDED:
                    raise SignatureError(f"at most {MAX_UNBOUNDED} unbounded repeats are allowed")
            frames[-1].has_repeat = True
            if end < n and regex[end] == "?":
                end += 1
            if end < n and regex[end] == "+":
                raise SignatureError("possessive quantifiers are not supported")
            last = (_REPEAT, None)
            i = end
        elif ch == "}":
            raise SignatureError("unescaped '}'")
        elif ch in "^$":
            last = (_ASSERT, None)
            i += 1
        else:
            last = (_CHAR, None)
            i += 1
    if len(frames) != 1:
        raise SignatureError("unbalanced '('")
    return regex


def compile_regex(regex: object) -> re.Pattern[bytes]:
    """Check ``regex`` and compile it as a bytes pattern."""
    text = check_regex(regex)
    try:
        compiled = re.compile(text.encode("ascii"))
    except (re.error, ValueError, OverflowError, RecursionError, MemoryError) as exc:
        raise SignatureError(f"regex does not compile: {exc}") from None
    if compiled.groups > MAX_GROUPS:
        raise SignatureError(f"at most {MAX_GROUPS} capture groups are allowed")
    return compiled


def _top_level_alternation(regex: str) -> bool:
    depth = 0
    i = 0
    n = len(regex)
    while i < n:
        ch = regex[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            try:
                i = _class_end(regex, i)
            except SignatureError:
                return True
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            return True
        i += 1
    return False


def _literal_at(regex: str, i: int) -> tuple[str | None, int]:
    """The literal character at ``regex[i]`` (``None`` if it is not one) and the next index."""
    ch = regex[i]
    if ch == "\\":
        if i + 1 >= len(regex):
            return None, i + 1
        esc = regex[i + 1]
        if esc == "x":
            digits = regex[i + 2 : i + 4]
            if len(digits) == 2 and all(c in _HEX for c in digits):
                return chr(int(digits, 16)), i + 4
            return None, i + 2
        if esc in _CHAR_ESCAPES:
            return _CHAR_ESCAPES[esc], i + 2
        if not esc.isalnum():
            return esc, i + 2
        return None, i + 2
    if ch in _META:
        return None, i + 1
    return ch, i + 1


def _optional_quantifier(regex: str, i: int) -> tuple[bool, bool, int]:
    """At ``regex[i]``: (is a quantifier, allows zero repetitions, index after it)."""
    if i >= len(regex):
        return False, False, i
    ch = regex[i]
    if ch in "*?":
        return True, True, i + 1
    if ch == "+":
        return True, False, i + 1
    if ch == "{":
        match = _QUANT_RE.match(regex, i)
        if match is None:
            return False, False, i
        return True, int(match.group(1)) == 0, match.end()
    return False, False, i


def literal_prefix(regex: str) -> str:
    """Literal text that every match of ``regex`` starts with (``''`` if there is none)."""
    if not isinstance(regex, str) or _top_level_alternation(regex):
        return ""
    out = []
    i = 0
    while i < len(regex):
        lit, nxt = _literal_at(regex, i)
        if lit is None:
            break
        is_quant, optional, _after = _optional_quantifier(regex, nxt)
        if is_quant:
            if not optional:
                out.append(lit)
            break
        out.append(lit)
        i = nxt
    return "".join(out)


def _skip_group(regex: str, i: int) -> int:
    """Index just past the group starting at ``regex[i] == '('`` (best effort)."""
    depth = 0
    n = len(regex)
    while i < n:
        ch = regex[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            try:
                i = _class_end(regex, i)
            except SignatureError:
                return n
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def literal_runs(regex: str) -> list[str]:
    """Runs of literal text in ``regex``.

    Plain and non-capturing group brackets are transparent; classes, escapes
    for character classes, assertions, lookarounds, alternation and optional
    characters break a run. This is a best-effort view used to check that an
    explicit anchor is written in the pattern.
    """
    runs: list[str] = []
    current: list[str] = []

    def flush() -> None:
        if current:
            runs.append("".join(current))
            current.clear()

    i = 0
    n = len(regex)
    while i < n:
        ch = regex[i]
        if ch == "(":
            if regex.startswith(("(?=", "(?!", "(?<=", "(?<!"), i):
                flush()
                i = _skip_group(regex, i)
            elif regex.startswith("(?P<", i):
                close = regex.find(">", i)
                i = n if close < 0 else close + 1
            elif regex.startswith("(?:", i):
                i += 3
            else:
                i += 1
            continue
        if ch == ")":
            i += 1
            is_quant, _optional, after = _optional_quantifier(regex, i)
            if is_quant:
                flush()
                i = after
            continue
        if ch == "[":
            flush()
            try:
                i = _class_end(regex, i)
            except SignatureError:
                i = n
            continue
        lit, nxt = _literal_at(regex, i)
        if lit is None:
            flush()
            i = nxt
            is_quant, _optional, after = _optional_quantifier(regex, i)
            if is_quant:
                i = after
            continue
        is_quant, optional, after = _optional_quantifier(regex, nxt)
        if is_quant:
            if optional:
                flush()
            else:
                current.append(lit)
                flush()
            i = after
            continue
        current.append(lit)
        i = nxt
    flush()
    return runs


def anchor_in_regex(regex: str, anchor: str) -> bool:
    """True when ``anchor`` is written as literal text inside ``regex``."""
    return bool(anchor) and any(anchor in run for run in literal_runs(regex))
