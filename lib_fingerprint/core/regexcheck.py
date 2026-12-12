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
  :data:`MAX_UNBOUNDED` unbounded repeats (``*``, ``+``, ``{m,}``);
* at most :data:`MAX_AMBIGUOUS` ambiguous repeat or alternation, so that
  matching is at most quadratic in the window it runs on.

A repeat is *ambiguous* when the character after its last repetition could
also start another repetition (``\\d{0,9}\\d``), an alternation when two
branches can start with the same character (``(?:\\d|\\d)``): the matcher
then has to try every split. Each ambiguous repeat or alternation counts
once per repetition of the groups around it, a later repeat (other than an
optional ``?``) that can take over its characters counts as another one
(``[0-9a]{0,255}[0-9]{0,255}``), and none may sit inside an unbounded
repeated group. Look-arounds and assertions are transparent; their own
contents are checked the same way.

The scanner additionally runs every pattern only on small windows around a
literal *anchor*, see :func:`literal_prefix` and :func:`literal_runs`.
"""

from __future__ import annotations

import re
import string
from dataclasses import dataclass, field
from types import MappingProxyType

from .errors import SignatureError

__all__ = [
    "MAX_AMBIGUOUS",
    "MAX_GROUPS",
    "MAX_GROUP_DEPTH",
    "MAX_NESTED_REPEAT",
    "MAX_REGEX_LENGTH",
    "MAX_REPEAT",
    "MAX_UNBOUNDED",
    "ambiguity",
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
#: Ambiguous repeats and alternations allowed (weighted by the repetitions of the groups around them).
MAX_AMBIGUOUS = 1

_HEX = frozenset(string.hexdigits)
_CLASS_ESCAPES = frozenset("dDwWsS")
_ASSERT_ESCAPES = frozenset("bBAZ")
_CHAR_ESCAPES = MappingProxyType({"t": "\t", "n": "\n", "r": "\r", "f": "\f", "v": "\v", "a": "\a"})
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
    total, unbounded_choice = ambiguity(regex)
    if unbounded_choice:
        raise SignatureError(
            "an ambiguous repeat or alternation (two parts that can match the same text) inside an unbounded "
            "repeated group makes matching slow"
        )
    if total > MAX_AMBIGUOUS:
        raise SignatureError(
            f"the regex has {total} ambiguous repeats or alternations (parts that can match the same text, such "
            f"as \\d*\\d or (?:a|a)); at most {MAX_AMBIGUOUS} is allowed, because each one multiplies the "
            "matching cost"
        )
    return regex


# --------------------------------------------------------------------------- ambiguity analysis

_ALL = (1 << 256) - 1


def _span(low: int, high: int) -> int:
    """The set of bytes ``low..high`` (inclusive) as a 256-bit int."""
    return ((1 << (high + 1)) - 1) ^ ((1 << low) - 1)


_DIGITS = _span(0x30, 0x39)
_WORDS = _DIGITS | _span(0x41, 0x5A) | _span(0x61, 0x7A) | (1 << 0x5F)
_SPACES = _span(0x09, 0x0D) | (1 << 0x20)
_CLASS_SETS = MappingProxyType(
    {"d": _DIGITS, "D": _ALL ^ _DIGITS, "w": _WORDS, "W": _ALL ^ _WORDS, "s": _SPACES, "S": _ALL ^ _SPACES}
)
_DOT = _ALL ^ (1 << 0x0A)


@dataclass(eq=False)
class _Node:
    """One item of a parsed regex: a character set, a group, a look-around or an assertion, with its count."""

    kind: str  # "chars", "group", "look" or "assert"
    chars: int = 0
    branches: list[list[_Node]] = field(default_factory=list)
    low: int = 1
    high: int | None = 1
    #: Product of the counts of the groups around the item (None: inside an unbounded repeated group).
    weight: int | None = 1


def _class_set(regex: str, i: int) -> tuple[int, int]:
    """The byte set of the character class at ``regex[i] == '['`` and the index after it.

    Anything unusual gives the set of all bytes (more overlaps, so the
    analysis only gets stricter).
    """
    end = _class_end(regex, i)
    j = i + 1
    negate = j < end - 1 and regex[j] == "^"
    if negate:
        j += 1
    members = 0
    first = True

    def endpoint(k: int) -> tuple[int | None, int]:
        ch = regex[k]
        if ch == "\\":
            esc = regex[k + 1]
            if esc == "x":
                return int(regex[k + 2 : k + 4], 16), k + 4
            if esc in _CLASS_SETS:
                return None, k + 2
            if esc == "b":
                return 0x08, k + 2
            if esc in _CHAR_ESCAPES:
                return ord(_CHAR_ESCAPES[esc]), k + 2
            return ord(esc), k + 2
        return ord(ch), k + 1

    while j < end - 1:
        if regex[j] == "\\" and regex[j + 1] in _CLASS_SETS:
            members |= _CLASS_SETS[regex[j + 1]]
            j += 2
            first = False
            continue
        if first and regex[j] == "]":
            code: int | None = 0x5D
            j += 1
        else:
            code, j = endpoint(j)
        first = False
        if code is None:
            return _ALL, end
        if j < end - 2 and regex[j] == "-":  # a range (a '-' just before the closing ']' is literal)
            other, j = endpoint(j + 1)
            if other is None or other < code:
                return _ALL, end
            members |= _span(code, other)
            continue
        members |= 1 << code
    return (_ALL ^ members if negate else members), end


def _parse(regex: str) -> list[list[_Node]]:
    """The alternatives of ``regex`` (already accepted by the syntax checks) as lists of items."""
    position = 0
    size = len(regex)

    def atom() -> _Node:
        nonlocal position
        ch = regex[position]
        if ch == "\\":
            esc = regex[position + 1]
            if esc == "x":
                node = _Node("chars", 1 << int(regex[position + 2 : position + 4], 16))
                position += 4
                return node
            position += 2
            if esc in _ASSERT_ESCAPES:
                return _Node("assert")
            if esc in _CLASS_SETS:
                return _Node("chars", _CLASS_SETS[esc])
            if esc in _CHAR_ESCAPES:
                return _Node("chars", 1 << ord(_CHAR_ESCAPES[esc]))
            return _Node("chars", 1 << ord(esc))
        if ch == "[":
            chars, position = _class_set(regex, position)
            return _Node("chars", chars)
        if ch == "(":
            position, lookaround = _group_open(regex, position)
            branches = alternatives()
            position += 1  # the closing ')'
            return _Node("look" if lookaround else "group", branches=branches)
        position += 1
        if ch in "^$":
            return _Node("assert")
        if ch == ".":
            return _Node("chars", _DOT)
        return _Node("chars", 1 << ord(ch))

    def alternatives() -> list[list[_Node]]:
        nonlocal position
        branches: list[list[_Node]] = [[]]
        while position < size and regex[position] != ")":
            if regex[position] == "|":
                branches.append([])
                position += 1
                continue
            node = atom()
            if position < size and regex[position] in "*+?{":
                node.low, node.high, position = _quantifier(regex, position)
                if position < size and regex[position] == "?":
                    position += 1  # lazy: the same choices in another order
            branches[-1].append(node)
        return branches

    return alternatives()


def _nullable(node: _Node) -> bool:
    if node.low == 0 or node.kind in ("assert", "look"):
        return True
    return node.kind == "group" and any(all(_nullable(item) for item in branch) for branch in node.branches)


def _firsts(items: list[_Node]) -> list[tuple[_Node, int]]:
    """``(item, set)`` for every item, at any depth, that can match the first character of ``items``."""
    out: list[tuple[_Node, int]] = []
    for item in items:
        if item.high == 0:
            continue
        if item.kind == "chars":
            out.append((item, item.chars))
        elif item.kind == "group":
            inner = [pair for branch in item.branches for pair in _firsts(branch)]
            out.append((item, _union(inner)))
            out.extend(inner)
        if not _nullable(item):
            break
    return out


def _union(pairs: list[tuple[_Node, int]]) -> int:
    result = 0
    for _node, chars in pairs:
        result |= chars
    return result


def _repeats(node: _Node) -> bool:
    """True for a repeat that can take a varying number of characters, other than an optional ``?``."""
    return node.high is None or node.high - node.low > 1


def _times(weight: int | None, high: int | None) -> int | None:
    return None if weight is None or high is None else weight * high


def ambiguity(regex: str) -> tuple[int, bool]:
    """``(weighted count of ambiguous repeats and alternations, whether one is inside an unbounded group)``.

    ``regex`` must already pass the syntax checks of :func:`check_regex`.
    """
    top = _Node("group", branches=_parse(regex))
    counted: dict[int, int] = {}
    unbounded = False

    def count(node: _Node, weight: int | None) -> None:
        nonlocal unbounded
        if weight is None:
            unbounded = True
        else:
            counted[id(node)] = max(counted.get(id(node), 0), weight)

    def assign(items: list[_Node], weight: int | None) -> None:
        for item in items:
            item.weight = weight
            for branch in item.branches:
                assign(branch, weight if item.kind == "look" else _times(weight, item.high))

    def walk(items: list[_Node], follow_end: list[tuple[_Node, int]]) -> None:
        follow = follow_end
        for item in reversed(items):
            check(item, follow)
            follow = _firsts([item]) + (follow if _nullable(item) else [])

    def check(item: _Node, follow: list[tuple[_Node, int]]) -> None:
        if item.kind == "look":
            for branch in item.branches:
                walk(branch, [])
            alternation(item, [], item.weight)
            return
        if item.kind == "assert" or item.high == 0:
            return
        after = _union(follow)
        atom_first = item.chars if item.kind == "chars" else _union(_firsts([item])) if item.branches else 0
        if item.high is None or item.high > item.low:
            starts = atom_first | (after if item.kind == "group" and _nullable_atom(item) else 0)
            if starts & after:
                count(item, item.weight)
                for other, chars in follow:
                    if other is not item and _repeats(other) and chars & atom_first:
                        count(other, other.weight)
        if item.kind == "group":
            again = _firsts([item]) if item.high is None or item.high > 1 else []
            end = again + follow
            alternation(item, end, _times(item.weight, item.high))
            for branch in item.branches:
                walk(branch, end)

    def alternation(item: _Node, end: list[tuple[_Node, int]], weight: int | None) -> None:
        if len(item.branches) < 2:
            return
        seen = 0
        for branch in item.branches:
            predict = _union(_firsts(branch))
            if all(_nullable(node) for node in branch):
                predict |= _union(end)
            if predict & seen:
                count(item, weight)
                return
            seen |= predict

    assign([top], 1)
    walk([top], [])
    return sum(counted.values()), unbounded


def _nullable_atom(node: _Node) -> bool:
    """True when one repetition of the group ``node`` can match the empty string."""
    return any(all(_nullable(item) for item in branch) for branch in node.branches)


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
