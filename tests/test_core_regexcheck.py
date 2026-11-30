from __future__ import annotations

import re

import pytest

from lib_fingerprint.core.errors import SignatureError
from lib_fingerprint.core.regexcheck import (
    MAX_REGEX_LENGTH,
    anchor_in_regex,
    check_regex,
    compile_regex,
    literal_prefix,
    literal_runs,
)

ACCEPTED = [
    r"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2}(?:-[A-Za-z0-9]{1,16})?) {1,2}\d{1,2} [A-Z][a-z]{2} (?:19|20)\d\d",
    r"deflate (1\.\d{1,2}(?:\.\d{1,3}){0,2}) Copyright",
    r"(?<![\w.])go(1\.\d{1,2}(?:\.\d{1,2})?)(?![\w.])",
    r"(?P<ver>\d+\.\d+)-stable",
    r"pixman-(\d+\.\d+\.\d+)[/\\]pixman",
    r"GNU C Library [^\n]{0,80}?release version (\d+)",
    r"x\x00y\xff[\x00-\x1f\]]",
    r"a\.b\-c\ d\$e",
    r"[]a]b[^]c]",
    r"(?:ab){4}",
    r"(?:a|b)?c",
    r"a*?b+?c??",
    r"\bword\B\A\Z",
    r"tab\tnewline\n",
    r"(ab)(cd)(ef)(gh)(ij)(kl)(mn)(op)(qr)",
]

REJECTED = [
    ("", "empty"),
    ("a" * (MAX_REGEX_LENGTH + 1), "longer"),
    ("café", "printable ASCII"),
    ("a\nb", "printable ASCII"),
    (r"(a)\1", "backreference"),
    (r"\0", "backreference or octal"),
    (r"(?i)abc", "unsupported group"),
    (r"(?#comment)", "unsupported group"),
    (r"(?P=name)", "unsupported group"),
    (r"(?(1)a|b)", "unsupported group"),
    (r"(?>abc)", "unsupported group"),
    (r"(?P<1bad>x)", "group name"),
    (r"(a+)+", "nested quantifiers"),
    (r"(\d{1,3})+", "nested quantifiers"),
    (r"(a|b)*", "nested quantifiers"),
    (r"(?:(?:a+)?)+", "nested quantifiers"),
    (r"(?:a?){5}", "nested quantifiers"),
    (r"a**", "multiple repeat"),
    (r"a{2}{3}", "multiple repeat"),
    (r"a++", "possessive"),
    (r"a*+", "possessive"),
    (r"*a", "nothing to repeat"),
    (r"(*a)", "nothing to repeat"),
    (r"a|*", "nothing to repeat"),
    (r"^*", "assertion"),
    (r"(?=a)*", "assertion"),
    (r"\b+", "assertion"),
    (r"a{256}", "limited"),
    (r"a{3,2}", "reversed"),
    (r"a{,3}", "unescaped '{'"),
    (r"a{x}", "unescaped '{'"),
    (r"a}", "unescaped '}'"),
    (r"(abc", "unbalanced"),
    (r"abc)", "unbalanced"),
    (r"[abc", "unterminated"),
    (r"[a[b]", "must be escaped"),
    (r"[a--b]", "set operation"),
    (r"[a&&b]", "set operation"),
    (r"\x4", "two hex digits"),
    (r"[\xZZ]", "two hex digits"),
    (r"[\1]", "octal"),
    (r"\p", "not supported"),
    (r"[\p]", "not supported"),
    ("abc\\", "lone backslash"),
    (r"a+b+c+d+e+f+g+h+i+", "unbounded"),
    (r"((((((((((a))))))))))", "nested at most"),
    (r"(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)", "capture groups"),
    (r"(?<=a+)b", "does not compile"),
]


@pytest.mark.parametrize("regex", ACCEPTED)
def test_accepted_patterns_compile(regex):
    assert check_regex(regex) == regex
    compiled = compile_regex(regex)
    assert isinstance(compiled, re.Pattern) and isinstance(compiled.pattern, bytes)


@pytest.mark.parametrize("regex,message", REJECTED)
def test_rejected_patterns(regex, message):
    with pytest.raises(SignatureError, match=re.escape(message)):
        compile_regex(regex)


def test_non_string_regex():
    with pytest.raises(SignatureError):
        check_regex(b"abc")


def test_rejected_patterns_never_raise_foreign_errors():
    # Python's own re errors must be wrapped as SignatureError.
    for regex in (r"(?<=a|bc)x", r"[z-a]", r"a{2,1}"):
        with pytest.raises(SignatureError):
            compile_regex(regex)


@pytest.mark.parametrize(
    "regex,prefix",
    [
        (r"OpenSSL (\d+)", "OpenSSL "),
        (r"\$LuaVersion: Lua (5)", "$LuaVersion: Lua "),
        (r"SSH-2\.0-libssh2_(\d+)", "SSH-2.0-libssh2_"),
        (r"abc?d", "ab"),
        (r"abc*d", "ab"),
        (r"abc+d", "abc"),
        (r"abc{0,2}d", "ab"),
        (r"abc{2}d", "abc"),
        (r"ab\x41\x2e", "abA."),
        (r"tab\there", "tab\there"),
        (r"[Mm]bed TLS", ""),
        (r"(?:x)y", ""),
        (r"abc|def", ""),
        (r"ab(?:c|d)", "ab"),
        (r"a\db", "a"),
        (r"plain", "plain"),
    ],
)
def test_literal_prefix(regex, prefix):
    assert literal_prefix(regex) == prefix


def test_literal_prefix_of_non_string():
    assert literal_prefix(None) == ""  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "regex,runs",
    [
        (r"(?<![\w.])go(1\.\d{1,2})", ["go1."]),
        (r"[Mm]bed TLS (\d+)", ["bed TLS "]),
        (r"(2\.[01]\.\d{1,2})-stable", ["2.", ".", "-stable"]),
        (r"ab?cd", ["a", "cd"]),
        (r"ab+cd", ["ab", "cd"]),
        (r"x(?=yz)w", ["x", "w"]),
        (r"(?P<v>ab)c", ["abc"]),
        (r"(ab)?c", ["ab", "c"]),
        (r"a|b", ["a", "b"]),
        (r"a.b", ["a", "b"]),
    ],
)
def test_literal_runs(regex, runs):
    assert literal_runs(regex) == runs


def test_anchor_in_regex():
    assert anchor_in_regex(r"(?<![\w.])go(1\.\d)", "go1.")
    assert anchor_in_regex(r"(\d+) \(c\) 2003-20\d\d Aris", " (c) 2003-")
    assert not anchor_in_regex(r"(\d+) \(c\) 2003", "2004")
    assert not anchor_in_regex(r"abc", "")
