from __future__ import annotations

import json
import math

import pytest

from lib_fingerprint.core import jsonsafe
from lib_fingerprint.core.errors import ParseError
from lib_fingerprint.core.jsonsafe import MAX_DEPTH, MAX_INT_DIGITS, dumps, loads

BIG = 1 << 20


# ------------------------------------------------------------------ loads: accepted documents


@pytest.mark.parametrize(
    "text,expected",
    [
        ("null", None),
        ("true", True),
        ("false", False),
        ("0", 0),
        ("-17", -17),
        ("3.25", 3.25),
        ("-1.5e3", -1500.0),
        ('"text"', "text"),
        ('"\\u00e9\\n"', "é\n"),
        ("[]", []),
        ("{}", {}),
        ('  {"a": [1, 2, {"b": null}], "c": "d"}  ', {"a": [1, 2, {"b": None}], "c": "d"}),
    ],
)
def test_loads_valid_documents(text, expected):
    assert loads(text, max_bytes=BIG) == expected


def test_loads_preserves_types():
    value = loads('{"i": 10, "f": 10.0, "neg": -0.0}', max_bytes=BIG)
    assert type(value["i"]) is int and type(value["f"]) is float
    assert math.copysign(1.0, value["neg"]) == -1.0


def test_loads_accepts_bytes_and_bytearray():
    document = '{"name": "zlib é"}'.encode()
    assert loads(document, max_bytes=BIG) == {"name": "zlib é"}
    assert loads(bytearray(document), max_bytes=BIG) == {"name": "zlib é"}


def test_loads_strips_utf8_bom_from_bytes():
    assert loads(b"\xef\xbb\xbf[1, 2]", max_bytes=BIG) == [1, 2]


def test_loads_strips_bom_from_str():
    assert loads("\ufeff{\"k\": 1}", max_bytes=BIG) == {"k": 1}


def test_loads_only_strips_one_leading_bom():
    with pytest.raises(ParseError, match="invalid JSON"):
        loads("\ufeff\ufeff1", max_bytes=BIG)


def test_loads_bom_only_document_is_empty_json():
    with pytest.raises(ParseError, match="invalid JSON"):
        loads(b"\xef\xbb\xbf", max_bytes=BIG)


# ------------------------------------------------------------------ loads: size limits


def test_str_size_limit_is_inclusive():
    text = "[" + "1," * 9 + "1]"
    assert len(text) == 21
    assert loads(text, max_bytes=21) == [1] * 10
    with pytest.raises(ParseError, match="larger than 20 characters"):
        loads(text, max_bytes=20)


def test_bytes_size_limit_is_inclusive():
    document = b'"abcdef"'
    assert loads(document, max_bytes=len(document)) == "abcdef"
    with pytest.raises(ParseError, match=f"larger than {len(document) - 1} bytes"):
        loads(document, max_bytes=len(document) - 1)


def test_bytes_limit_counts_encoded_bytes_not_characters():
    document = '"ééé"'.encode()  # 5 characters, 8 bytes
    assert len(document) == 8
    with pytest.raises(ParseError, match="larger than 6 bytes"):
        loads(document, max_bytes=6)
    # The same text as str is measured in characters and fits.
    assert loads(document.decode(), max_bytes=6) == "ééé"


def test_bom_counts_towards_str_limit():
    with pytest.raises(ParseError, match="larger than 1 characters"):
        loads("\ufeff1", max_bytes=1)


# ------------------------------------------------------------------ loads: type and encoding errors


@pytest.mark.parametrize("value,type_name", [(None, "NoneType"), (42, "int"), (memoryview(b"1"), "memoryview"), (["1"], "list")])
def test_loads_rejects_non_text(value, type_name):
    with pytest.raises(ParseError, match=f"must be str or bytes, not {type_name}"):
        loads(value, max_bytes=BIG)  # type: ignore[arg-type]


@pytest.mark.parametrize("data", [b"\xff\xfe1", b'"\xc3"', b'"\xed\xa0\x80"', bytearray(b"[\x80]")])
def test_loads_rejects_invalid_utf8(data):
    with pytest.raises(ParseError, match="not valid UTF-8") as info:
        loads(data, max_bytes=BIG)
    assert info.value.__cause__ is None and info.value.__suppress_context__


# ------------------------------------------------------------------ loads: syntax errors


@pytest.mark.parametrize(
    "text",
    ["", "   ", "{", "[1, 2", '{"a": }', "[1,]", "{'a': 1}", '"unterminated', "1 2", "tru", '{"a" 1}', "]"],
)
def test_loads_rejects_malformed_json(text):
    with pytest.raises(ParseError, match="^invalid JSON: ") as info:
        loads(text, max_bytes=BIG)
    assert info.value.__cause__ is None


def test_parse_error_is_a_value_error():
    with pytest.raises(ValueError):
        loads("{", max_bytes=BIG)


# ------------------------------------------------------------------ loads: constants and numbers


@pytest.mark.parametrize("name", ["NaN", "Infinity", "-Infinity"])
def test_loads_rejects_nonstandard_constants(name):
    with pytest.raises(ParseError, match=f"^JSON constant {name} is not allowed$"):
        loads(f"[1, {name}]", max_bytes=BIG)


@pytest.mark.parametrize("text", ["1e400", "-1e400", "[2.5e999]", '{"w": 1E309}'])
def test_loads_rejects_floats_that_overflow_to_infinity(text):
    with pytest.raises(ParseError, match="out of range"):
        loads(text, max_bytes=BIG)


def test_loads_accepts_largest_finite_float_and_underflow():
    assert loads("1.7976931348623157e308", max_bytes=BIG) == 1.7976931348623157e308
    assert loads("1e-400", max_bytes=BIG) == 0.0


def test_integer_digit_limit_boundary():
    at_limit = "9" * MAX_INT_DIGITS
    assert loads(at_limit, max_bytes=BIG) == int(at_limit)
    assert loads("-" + at_limit, max_bytes=BIG) == -int(at_limit)
    with pytest.raises(ParseError, match=f"more than {MAX_INT_DIGITS} digits"):
        loads(at_limit + "9", max_bytes=BIG)
    with pytest.raises(ParseError, match=f"more than {MAX_INT_DIGITS} digits"):
        loads("-" + at_limit + "9", max_bytes=BIG)


def test_integer_limit_applies_inside_containers():
    with pytest.raises(ParseError, match="digits"):
        loads('{"a": [1, ' + "1" * 5000 + "]}", max_bytes=BIG)


def test_float_length_limit_boundary():
    at_limit = "1." + "0" * 62
    assert len(at_limit) == 64
    assert loads(at_limit, max_bytes=BIG) == 1.0
    with pytest.raises(ParseError, match="too long"):
        loads(at_limit + "0", max_bytes=BIG)


def test_float_length_limit_counts_exponent_and_sign():
    text = "-" + "1." + "2" * 58 + "e-10"
    assert len(text) == 65
    with pytest.raises(ParseError, match="too long"):
        loads(text, max_bytes=BIG)


# ------------------------------------------------------------------ loads: duplicate keys


def test_loads_rejects_duplicate_keys():
    with pytest.raises(ParseError, match="^duplicate JSON key 'a'$"):
        loads('{"a": 1, "b": 2, "a": 3}', max_bytes=BIG)


def test_loads_rejects_nested_duplicate_keys():
    with pytest.raises(ParseError, match="duplicate JSON key 'x'"):
        loads('{"outer": [{"x": 1, "x": 1}]}', max_bytes=BIG)


def test_duplicate_detection_uses_decoded_key():
    with pytest.raises(ParseError, match="duplicate JSON key 'ab'"):
        loads('{"ab": 1, "a\\u0062": 2}', max_bytes=BIG)


def test_same_key_in_sibling_objects_is_fine():
    assert loads('[{"k": 1}, {"k": 2}]', max_bytes=BIG) == [{"k": 1}, {"k": 2}]
    assert loads('{"k": {"k": 1}}', max_bytes=BIG) == {"k": {"k": 1}}


def test_duplicate_key_message_is_truncated():
    key = "K" * 100
    with pytest.raises(ParseError) as info:
        loads(f'{{"{key}": 1, "{key}": 2}}', max_bytes=BIG)
    assert str(info.value) == f"duplicate JSON key {'K' * 40!r}"


def test_hook_errors_are_not_rewrapped():
    with pytest.raises(ParseError) as info:
        loads('{"a": NaN}', max_bytes=BIG)
    assert not str(info.value).startswith("invalid JSON")


# ------------------------------------------------------------------ loads: nesting depth


def test_default_depth_limit():
    ok = "[" * MAX_DEPTH + "]" * MAX_DEPTH
    assert loads(ok, max_bytes=BIG) is not None
    too_deep = "[" * (MAX_DEPTH + 1) + "]" * (MAX_DEPTH + 1)
    with pytest.raises(ParseError, match=f"deeper than {MAX_DEPTH}"):
        loads(too_deep, max_bytes=BIG)


def test_custom_depth_limit_mixes_objects_and_arrays():
    assert loads('{"a": [{"b": 1}]}', max_bytes=BIG, max_depth=3) == {"a": [{"b": 1}]}
    with pytest.raises(ParseError, match="deeper than 2"):
        loads('{"a": [{"b": 1}]}', max_bytes=BIG, max_depth=2)
    with pytest.raises(ParseError, match="deeper than 0"):
        loads("[]", max_bytes=BIG, max_depth=0)
    assert loads("5", max_bytes=BIG, max_depth=0) == 5


def test_depth_resets_between_siblings():
    text = "[" + ",".join(["[[1]]"] * 50) + "]"
    assert loads(text, max_bytes=BIG, max_depth=3) == [[[1]]] * 50


def test_brackets_inside_strings_do_not_count():
    text = '["[[[[{{{{", {"k": "]]]]}}}}[[[["}]'
    assert loads(text, max_bytes=BIG, max_depth=2) == ["[[[[{{{{", {"k": "]]]]}}}}[[[["}]


def test_escaped_quote_keeps_string_open():
    # The \" must not end the string; otherwise "[[[" would be counted as nesting.
    text = r'["a\"[[[", 1]'
    assert loads(text, max_bytes=BIG, max_depth=1) == ['a"[[[', 1]


def test_escaped_backslash_then_quote_closes_string():
    # "\\" is a complete string; the brackets after it are real nesting.
    text = r'["\\", [[1]]]'
    assert loads(text, max_bytes=BIG, max_depth=3) == ["\\", [[1]]]
    with pytest.raises(ParseError, match="deeper than 2"):
        loads(text, max_bytes=BIG, max_depth=2)


def test_depth_check_runs_before_number_hooks():
    # Even a document full of oversized numbers is refused for depth first.
    text = "[" * 4 + "1" * 50 + "]" * 4
    with pytest.raises(ParseError, match="deeper than 3"):
        loads(text, max_bytes=BIG, max_depth=3)


def test_recursion_error_becomes_parse_error():
    # Lifting the depth limit lets the stdlib decoder exhaust its own stack guard.
    depth = 200_000
    text = "[" * depth + "]" * depth
    with pytest.raises(ParseError, match="^invalid JSON: "):
        loads(text, max_bytes=10 * depth, max_depth=10 * depth)


@pytest.mark.parametrize("exc_type", [TypeError, RecursionError, MemoryError, ValueError])
def test_stdlib_failures_are_translated(monkeypatch, exc_type):
    def boom(*args, **kwargs):
        raise exc_type("synthetic failure")

    monkeypatch.setattr(jsonsafe.json, "loads", boom)
    with pytest.raises(ParseError, match="^invalid JSON: synthetic failure$") as info:
        loads("1", max_bytes=BIG)
    assert info.value.__cause__ is None and info.value.__suppress_context__


def test_unexpected_exceptions_are_not_swallowed(monkeypatch):
    def boom(*args, **kwargs):
        raise KeyError("not a parse failure")

    monkeypatch.setattr(jsonsafe.json, "loads", boom)
    with pytest.raises(KeyError):
        loads("1", max_bytes=BIG)


# ------------------------------------------------------------------ dumps


def test_dumps_is_canonical():
    text = dumps({"b": [1, 2], "a": {"z": None, "y": True}})
    assert text == '{\n  "a": {\n    "y": true,\n    "z": null\n  },\n  "b": [\n    1,\n    2\n  ]\n}\n'


def test_dumps_key_order_does_not_matter():
    assert dumps({"x": 1, "y": 2, "z": 3}) == dumps({"z": 3, "x": 1, "y": 2})


def test_dumps_escapes_non_ascii():
    text = dumps({"name": "café \U0001f600"})
    assert text.isascii()
    assert "\\u00e9" in text and "\\ud83d\\ude00" in text


@pytest.mark.parametrize("value,expected", [(None, "null\n"), (1, "1\n"), ("s", '"s"\n'), ([], "[]\n"), ({}, "{}\n")])
def test_dumps_scalars_and_empty_containers(value, expected):
    assert dumps(value) == expected


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf, {"w": math.inf}])
def test_dumps_refuses_non_finite_floats(value):
    with pytest.raises(ValueError):
        dumps(value)


def test_dumps_refuses_unserialisable_objects():
    with pytest.raises(TypeError):
        dumps({"raw": b"bytes"})


def test_round_trip_through_bytes():
    document = {"format": "lfsig", "version": 1, "items": [{"name": "zlib", "w": 0.5, "s": "éü"}]}
    text = dumps(document)
    assert loads(text, max_bytes=BIG) == document
    assert loads(text.encode("ascii"), max_bytes=BIG) == document
    assert dumps(loads(text, max_bytes=BIG)) == text
    assert json.loads(text) == document
