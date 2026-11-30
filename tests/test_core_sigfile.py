from __future__ import annotations

import json

import pytest

from lib_fingerprint.core.errors import ParseError, SignatureError
from lib_fingerprint.core.models import MAX_CONSTANT_LENGTH, LibSignature, VersionPattern
from lib_fingerprint.core.signatures import SIGNATURES
from lib_fingerprint.core.sigfile import (
    FORMAT,
    FORMAT_VERSION,
    MAX_SIGNATURE_FILE_BYTES,
    MAX_SIGNATURES,
    signature_from_dict,
    signature_to_dict,
    signatures_from_json,
    signatures_to_json,
)

SBOX_HEAD = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")


def make_sig(**changes):
    values = {
        "name": "examplelib",
        "version_patterns": (VersionPattern(r"examplelib v(\d+\.\d+)"),),
        "error_strings": ("examplelib: out of memory", "examplelib: bad header"),
        "constants": (bytes(range(16)),),
    }
    values.update(changes)
    return LibSignature(**values)


def sig_dict(**changes):
    values = {
        "name": "examplelib",
        "category": "compression",
        "confidence_weight": 0.8,
        "version_patterns": [{"regex": r"examplelib v(\d+\.\d+)", "group": 1}],
        "error_strings": ["examplelib: out of memory", "examplelib: bad header"],
        "constants": [{"hex": "0011223344556677", "label": "example table"}],
    }
    values.update(changes)
    return values


def document(*signatures, **changes):
    values = {"format": FORMAT, "format_version": FORMAT_VERSION, "signatures": list(signatures)}
    values.update(changes)
    return json.dumps(values)


# ------------------------------------------------------------------ constants


def test_public_constants():
    assert FORMAT == "lib-fingerprint-signatures"
    assert FORMAT_VERSION == 2
    assert MAX_SIGNATURE_FILE_BYTES == 4 * 1024 * 1024
    assert MAX_SIGNATURES == 1024


# ------------------------------------------------------------------ signature_to_dict


def test_signature_to_dict_minimal_fields():
    out = signature_to_dict(make_sig())
    assert out == {
        "name": "examplelib",
        "category": "other",
        "confidence_weight": 1.0,
        "version_patterns": [{"regex": r"examplelib v(\d+\.\d+)", "group": 1}],
        "error_strings": ["examplelib: out of memory", "examplelib: bad header"],
        "constants": [{"hex": bytes(range(16)).hex()}],
    }
    # Optional pattern keys and "extractor" are omitted when they hold their defaults.
    assert "extractor" not in out


def test_signature_to_dict_optional_fields():
    sig = make_sig(
        version_patterns=(
            VersionPattern(r"zz (\d+)\.(\d+)", template="{1}.{2}", anchor="zz ", weak=True),
            VersionPattern(r"examplelib v(\d+)", group=0),
        ),
        constants=(bytes(range(16)), SBOX_HEAD),
        constant_labels=("", "AES S-box"),
        extractor="go-buildinfo",
        category="crypto",
        confidence_weight=0.5,
    )
    out = signature_to_dict(sig)
    assert out["version_patterns"] == [
        {"regex": r"zz (\d+)\.(\d+)", "group": 1, "anchor": "zz ", "template": "{1}.{2}", "weak": True},
        {"regex": r"examplelib v(\d+)", "group": 0},
    ]
    # An empty label is dropped; a non-empty one is written.
    assert out["constants"] == [{"hex": bytes(range(16)).hex()}, {"hex": SBOX_HEAD.hex(), "label": "AES S-box"}]
    assert out["extractor"] == "go-buildinfo"
    assert out["category"] == "crypto"
    assert out["confidence_weight"] == 0.5


def test_signature_to_dict_without_constants():
    out = signature_to_dict(make_sig(constants=()))
    assert out["constants"] == []


# ------------------------------------------------------------------ signatures_to_json


def test_signatures_to_json_is_deterministic_canonical_json():
    sig = make_sig()
    text = signatures_to_json([sig])
    assert text == signatures_to_json(iter([sig]))
    assert text.endswith("\n")
    assert text.isascii()
    parsed = json.loads(text)
    assert parsed == {"format": FORMAT, "format_version": FORMAT_VERSION, "signatures": [signature_to_dict(sig)]}
    # Keys are sorted at every level.
    assert list(parsed) == sorted(parsed)
    assert list(parsed["signatures"][0]) == sorted(parsed["signatures"][0])


def test_signatures_to_json_empty():
    text = signatures_to_json([])
    assert json.loads(text) == {"format": FORMAT, "format_version": 2, "signatures": []}
    assert signatures_from_json(text) == ()


@pytest.mark.parametrize("bad", [{"name": "examplelib"}, "examplelib", None, 1])
def test_signatures_to_json_rejects_non_signatures(bad):
    with pytest.raises(SignatureError, match="LibSignature objects"):
        signatures_to_json([make_sig(), bad])


# ------------------------------------------------------------------ round trips


def test_builtin_signatures_round_trip():
    text = signatures_to_json(SIGNATURES)
    loaded = signatures_from_json(text)
    assert loaded == tuple(SIGNATURES)
    # Exporting the reloaded set reproduces the same bytes.
    assert signatures_to_json(loaded) == text


def test_round_trip_preserves_every_field():
    sig = make_sig(
        version_patterns=(
            VersionPattern(r"zz (\d+)\.(\d+)", template="{1}.{2}", anchor="zz ", weak=True),
            VersionPattern(r"examplelib v(\d+)", group=0),
        ),
        constants=(bytes(range(16)), SBOX_HEAD),
        constant_labels=("", "AES S-box"),
        extractor="go-buildinfo",
        category="crypto",
        confidence_weight=0.25,
    )
    (loaded,) = signatures_from_json(signatures_to_json([sig]))
    assert loaded == sig
    assert loaded.constant_label(0) == "16-byte constant 0001020304050607"
    assert loaded.constant_label(1) == "AES S-box"


def test_round_trip_without_labels_keeps_labels_empty():
    (loaded,) = signatures_from_json(signatures_to_json([make_sig(constants=(bytes(range(16)), SBOX_HEAD))]))
    assert loaded.constant_labels == ()
    assert loaded.constants == (bytes(range(16)), SBOX_HEAD)


# ------------------------------------------------------------------ signature_from_dict


def test_signature_from_dict_full_document():
    sig = signature_from_dict(sig_dict())
    assert sig.name == "examplelib"
    assert sig.category == "compression"
    assert sig.confidence_weight == 0.8
    assert sig.version_patterns == (VersionPattern(r"examplelib v(\d+\.\d+)"),)
    assert sig.error_strings == ("examplelib: out of memory", "examplelib: bad header")
    assert sig.constants == (bytes.fromhex("0011223344556677"),)
    assert sig.constant_labels == ("example table",)
    assert sig.extractor == ""


def test_signature_from_dict_defaults():
    sig = signature_from_dict({"name": "minimal", "version_patterns": [{"regex": r"minimal v(\d+)"}]})
    assert sig.category == "other"
    assert sig.confidence_weight == 1.0 and isinstance(sig.confidence_weight, float)
    assert sig.version_patterns == (VersionPattern(r"minimal v(\d+)", group=1),)
    assert sig.error_strings == () and sig.constants == () and sig.constant_labels == ()
    assert sig.extractor == ""


def test_signature_from_dict_pattern_options_and_extractor():
    sig = signature_from_dict(
        {
            "name": "gomod",
            "category": "go-module",
            "extractor": "go-buildinfo",
            "confidence_weight": 1,
            "version_patterns": [
                {"regex": r"zz (\d+)\.(\d+)", "template": "{1}.{2}", "anchor": "zz ", "weak": True, "group": 1}
            ],
        }
    )
    assert sig.extractor == "go-buildinfo"
    assert sig.confidence_weight == 1.0
    (pattern,) = sig.version_patterns
    assert (pattern.template, pattern.anchor, pattern.weak) == ("{1}.{2}", "zz ", True)


def test_signature_from_dict_uppercase_hex_and_empty_labels():
    sig = signature_from_dict(sig_dict(constants=[{"hex": "AABBCCDDEEFF0011"}, {"hex": "0011223344556677", "label": ""}]))
    assert sig.constants == (bytes.fromhex("aabbccddeeff0011"), bytes.fromhex("0011223344556677"))
    # Only empty labels collapse to "no labels".
    assert sig.constant_labels == ()


def test_signature_from_dict_partial_labels_kept_positionally():
    sig = signature_from_dict(sig_dict(constants=[{"hex": "AABBCCDDEEFF0011"}, {"hex": "0011223344556677", "label": "b"}]))
    assert sig.constant_labels == ("", "b")


def test_constant_hex_length_boundary():
    longest = bytes(range(256)) * (MAX_CONSTANT_LENGTH // 256)
    assert len(longest) == MAX_CONSTANT_LENGTH
    sig = signature_from_dict(sig_dict(constants=[{"hex": longest.hex()}]))
    assert sig.constants == (longest,)
    with pytest.raises(ParseError, match=r"^signature\.constants\[0\]\.hex: longer than 4096 bytes"):
        signature_from_dict(sig_dict(constants=[{"hex": longest.hex() + "00"}]))


@pytest.mark.parametrize("bad", [None, [], "examplelib", 3])
def test_signature_from_dict_requires_object(bad):
    with pytest.raises(ParseError, match=r"^entry: expected an object$"):
        signature_from_dict(bad, "entry")


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"nmae": "typo"}, r"^signature: unknown key\(s\) 'nmae'$"),
        ({"zeta": 1, "alpha": 2}, r"^signature: unknown key\(s\) 'alpha', 'zeta'$"),
        ({"name": 5}, r"^signature\.name: unexpected type int$"),
        ({"name": True}, r"^signature\.name: unexpected boolean$"),
        ({"category": None}, r"^signature\.category: unexpected type NoneType$"),
        ({"confidence_weight": "1"}, r"^signature\.confidence_weight: unexpected type str$"),
        ({"confidence_weight": True}, r"^signature\.confidence_weight: unexpected boolean$"),
        ({"extractor": 0}, r"^signature\.extractor: unexpected type int$"),
        ({"version_patterns": {}}, r"^signature\.version_patterns: unexpected type dict$"),
        ({"error_strings": "examplelib: out of memory"}, r"^signature\.error_strings: unexpected type str$"),
        ({"constants": None}, r"^signature\.constants: unexpected type NoneType$"),
        ({"error_strings": ["examplelib: out of memory", 7]}, r"^signature\.error_strings\[1\]: expected a string or an object$"),
        ({"version_patterns": ["regex"]}, r"^signature\.version_patterns\[0\]: expected an object$"),
        (
            {"version_patterns": [{"regex": r"examplelib v(\d+)", "grp": 1}]},
            r"^signature\.version_patterns\[0\]: unknown key\(s\) 'grp'$",
        ),
        ({"version_patterns": [{"group": 1}]}, r"^signature\.version_patterns\[0\]: missing key 'regex'$"),
        (
            {"version_patterns": [{"regex": r"examplelib v(\d+)", "group": True}]},
            r"^signature\.version_patterns\[0\]\.group: unexpected boolean$",
        ),
        (
            {"version_patterns": [{"regex": r"examplelib v(\d+)", "group": "1"}]},
            r"^signature\.version_patterns\[0\]\.group: unexpected type str$",
        ),
        (
            {"version_patterns": [{"regex": r"examplelib v(\d+)", "weak": 1}]},
            r"^signature\.version_patterns\[0\]\.weak: unexpected type int$",
        ),
        (
            {"version_patterns": [{"regex": r"examplelib v(\d+)", "anchor": 3}]},
            r"^signature\.version_patterns\[0\]\.anchor: unexpected type int$",
        ),
        (
            {"version_patterns": [{"regex": r"examplelib v(\d+)", "template": None}]},
            r"^signature\.version_patterns\[0\]\.template: unexpected type NoneType$",
        ),
        ({"constants": ["0011223344556677"]}, r"^signature\.constants\[0\]: expected an object$"),
        ({"constants": [{"hex": "0011223344556677", "name": "x"}]}, r"^signature\.constants\[0\]: unknown key\(s\) 'name'$"),
        ({"constants": [{"label": "x"}]}, r"^signature\.constants\[0\]: missing key 'hex'$"),
        ({"constants": [{"hex": 1234}]}, r"^signature\.constants\[0\]\.hex: unexpected type int$"),
        ({"constants": [{"hex": "001122334455667"}]}, r"^signature\.constants\[0\]\.hex: expected an even number"),
        ({"constants": [{"hex": "00112233445566zz"}]}, r"^signature\.constants\[0\]\.hex: expected an even number"),
        ({"constants": [{"hex": "0011 2233445566"}]}, r"^signature\.constants\[0\]\.hex: expected an even number"),
        ({"constants": [{"hex": "0x11223344556677"}]}, r"^signature\.constants\[0\]\.hex: expected an even number"),
        (
            {"constants": [{"hex": "0011223344556677", "label": 9}]},
            r"^signature\.constants\[0\]\.label: unexpected type int$",
        ),
    ],
)
def test_signature_from_dict_shape_errors(changes, message):
    with pytest.raises(ParseError, match=message):
        signature_from_dict(sig_dict(**changes))


def test_unknown_key_report_is_truncated():
    keys = {f"k{index}": index for index in range(8)}
    keys["x" * 100] = 0
    with pytest.raises(ParseError) as info:
        signature_from_dict(sig_dict(**keys))
    message = str(info.value)
    # At most five keys are listed, each cut to 40 characters.
    assert message == "signature: unknown key(s) 'k0', 'k1', 'k2', 'k3', 'k4'"
    keys = {"x" * 100: 0}
    with pytest.raises(ParseError) as info:
        signature_from_dict(sig_dict(**keys))
    assert str(info.value) == f"signature: unknown key(s) {'x' * 40!r}"


def test_missing_name():
    values = sig_dict()
    del values["name"]
    with pytest.raises(ParseError, match=r"^signature: missing key 'name'$"):
        signature_from_dict(values)


def test_shape_errors_are_parse_errors_not_signature_errors():
    with pytest.raises(ParseError) as info:
        signature_from_dict(sig_dict(name=5))
    assert type(info.value) is ParseError


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"category": "nonsense"}, r"unknown category 'nonsense'"),
        ({"confidence_weight": 0}, r"confidence_weight must be a number in \(0, 1\]"),
        ({"confidence_weight": 1.5}, r"confidence_weight must be a number in \(0, 1\]"),
        ({"extractor": "elf-notes"}, r"unknown extractor 'elf-notes'"),
        ({"error_strings": ["short", "examplelib: bad header"]}, r"must be 6-512 characters"),
        ({"error_strings": ["examplelib: bad header", "examplelib: bad header"]}, r"duplicate error string"),
        ({"constants": [{"hex": "0000000000000000"}]}, r"fewer than 4 distinct byte values"),
        ({"constants": [{"hex": "00112233"}]}, r"constants must be 8-4096 bytes long"),
        ({"version_patterns": [{"regex": r"(\d+)"}], "error_strings": []}, r"needs an anchor"),
        ({"version_patterns": [{"regex": r"examplelib v(\d+)", "group": 2}]}, r"group 2 does not exist"),
        ({"version_patterns": [{"regex": r"examplelib v(\d+"}]}, r"unbalanced"),
        ({"name": " spaced "}, r"non-empty string without surrounding spaces"),
        ({"version_patterns": [], "error_strings": ["examplelib: out of memory"]}, r"a signature needs"),
    ],
)
def test_model_errors_get_path_prefix(changes, message):
    with pytest.raises(SignatureError, match=message) as info:
        signature_from_dict(sig_dict(**changes), "signatures[3]")
    assert str(info.value).startswith("signatures[3]: ")
    # The original model error is not chained into the report.
    assert info.value.__cause__ is None and info.value.__suppress_context__


def test_shape_errors_keep_their_own_path():
    with pytest.raises(ParseError) as info:
        signature_from_dict(sig_dict(constants=[{"hex": "abc"}]), "signatures[3]")
    assert str(info.value) == "signatures[3].constants[0].hex: expected an even number of hex digits"


def _patterns(count):
    return [{"regex": f"lib{index:03d} v(\\d+)"} for index in range(count)]


def _constants(count):
    return [{"hex": (bytes(range(8)) + index.to_bytes(2, "big")).hex()} for index in range(count)]


def test_pattern_count_limits():
    # The model caps patterns at 32; the parser refuses to even build more than 64.
    with pytest.raises(SignatureError, match=r"^signature: examplelib: at most 32 version patterns"):
        signature_from_dict(sig_dict(version_patterns=_patterns(33)))
    with pytest.raises(SignatureError, match=r"^signature: examplelib: at most 32 version patterns"):
        signature_from_dict(sig_dict(version_patterns=_patterns(64)))
    with pytest.raises(SignatureError, match=r"^signature: too many version patterns$"):
        signature_from_dict(sig_dict(version_patterns=_patterns(65)))
    assert len(signature_from_dict(sig_dict(version_patterns=_patterns(32))).version_patterns) == 32


def test_pattern_limit_stops_before_parsing_the_tail():
    # Entries beyond the first 64 are never inspected, so a bogus 65th still reports "too many".
    with pytest.raises(SignatureError, match=r"^signature: too many version patterns$"):
        signature_from_dict(sig_dict(version_patterns=_patterns(64) + ["not an object"]))


def test_constant_count_limits():
    with pytest.raises(SignatureError, match=r"^signature: examplelib: at most 64 constants"):
        signature_from_dict(sig_dict(constants=_constants(65)))
    with pytest.raises(SignatureError, match=r"^signature: examplelib: at most 64 constants"):
        signature_from_dict(sig_dict(constants=_constants(128)))
    with pytest.raises(SignatureError, match=r"^signature: too many constants$"):
        signature_from_dict(sig_dict(constants=_constants(129)))
    with pytest.raises(SignatureError, match=r"^signature: too many constants$"):
        signature_from_dict(sig_dict(constants=_constants(128) + [42]))
    assert len(signature_from_dict(sig_dict(constants=_constants(64))).constants) == 64


# ------------------------------------------------------------------ signatures_from_json


def test_signatures_from_json_str_and_bytes():
    text = document(sig_dict(), sig_dict(name="otherlib", version_patterns=[{"regex": r"otherlib (\d+)"}], error_strings=[], constants=[]))
    from_str = signatures_from_json(text)
    from_bytes = signatures_from_json(text.encode("utf-8"))
    from_bom = signatures_from_json(b"\xef\xbb\xbf" + text.encode("utf-8"))
    assert from_str == from_bytes == from_bom
    assert [sig.name for sig in from_str] == ["examplelib", "otherlib"]
    assert isinstance(from_str, tuple)


def test_signatures_from_json_empty_list():
    assert signatures_from_json(document()) == ()


@pytest.mark.parametrize("text", ["[]", '"text"', "1", "null"])
def test_document_must_be_object(text):
    with pytest.raises(ParseError, match=r"^signature file: expected a JSON object$"):
        signatures_from_json(text)


def test_document_unknown_key():
    with pytest.raises(ParseError, match=r"^signature file: unknown key\(s\) 'comment'$"):
        signatures_from_json(document(comment="hi"))


@pytest.mark.parametrize("value", ["lib-fingerprint", "", None, 1])
def test_document_wrong_format(value):
    with pytest.raises(ParseError, match=r"^signature file: not a lib-fingerprint-signatures document$"):
        signatures_from_json(document(format=value))


def test_document_missing_format():
    with pytest.raises(ParseError, match="not a lib-fingerprint-signatures document"):
        signatures_from_json(json.dumps({"format_version": 1, "signatures": []}))


@pytest.mark.parametrize(
    "value,message",
    [
        (0, r"^signature file: unsupported format_version 0$"),
        (3, r"^signature file: unsupported format_version 3$"),
        (-1, r"^signature file: unsupported format_version -1$"),
        (True, r"^signature file\.format_version: unexpected boolean$"),
        (1.0, r"^signature file\.format_version: unexpected type float$"),
        ("1", r"^signature file\.format_version: unexpected type str$"),
    ],
)
def test_document_format_version(value, message):
    with pytest.raises(ParseError, match=message):
        signatures_from_json(document(format_version=value))


def test_document_missing_format_version_and_signatures():
    with pytest.raises(ParseError, match=r"^signature file: missing key 'format_version'$"):
        signatures_from_json(json.dumps({"format": FORMAT, "signatures": []}))
    with pytest.raises(ParseError, match=r"^signature file: missing key 'signatures'$"):
        signatures_from_json(json.dumps({"format": FORMAT, "format_version": 1}))
    with pytest.raises(ParseError, match=r"^signature file\.signatures: unexpected type dict$"):
        signatures_from_json(document(signatures={}))


def test_document_signature_count_limit():
    # The count is checked before any entry is parsed, so placeholders suffice.
    with pytest.raises(ParseError, match=r"^signature file: more than 1024 signatures$"):
        signatures_from_json(document(signatures=[0] * (MAX_SIGNATURES + 1)))
    with pytest.raises(ParseError, match=r"^signatures\[0\]: expected an object$"):
        signatures_from_json(document(signatures=[0] * MAX_SIGNATURES))


def test_document_entry_errors_carry_index():
    with pytest.raises(ParseError, match=r"^signatures\[1\]\.name: unexpected type int$"):
        signatures_from_json(document(sig_dict(), sig_dict(name=1)))
    with pytest.raises(SignatureError, match=r"^signatures\[1\]: examplelib: unknown category"):
        signatures_from_json(document(sig_dict(name="good"), sig_dict(category="bogus")))


@pytest.mark.parametrize("second", ["examplelib", "ExampleLib", "EXAMPLELIB"])
def test_document_duplicate_names_casefolded(second):
    with pytest.raises(SignatureError, match=r"^signature file: duplicate signature name ") as info:
        signatures_from_json(document(sig_dict(), sig_dict(name=second)))
    assert repr(second) in str(info.value)


def test_document_size_limit():
    text = document(sig_dict())
    assert len(signatures_from_json(text, max_bytes=len(text))) == 1
    with pytest.raises(ParseError, match="larger than"):
        signatures_from_json(text, max_bytes=len(text) - 1)
    with pytest.raises(ParseError, match="larger than"):
        signatures_from_json(text.encode(), max_bytes=len(text) - 1)
    with pytest.raises(ParseError, match="larger than 4194304"):
        signatures_from_json(" " * (MAX_SIGNATURE_FILE_BYTES + 1))


@pytest.mark.parametrize(
    "text,message",
    [
        ("", "invalid JSON"),
        ('{"format": ', "invalid JSON"),
        (b"\xff\xfe{}", "not valid UTF-8"),
        ('{"format": "a", "format": "b"}', "duplicate JSON key"),
        ('{"format_version": NaN}', "NaN is not allowed"),
        ('{"format_version": 1' + "0" * 30 + "}", "more than 20 digits"),
        ("[" * 40 + "]" * 40, "nesting deeper"),
    ],
)
def test_malformed_json_is_rejected(text, message):
    with pytest.raises(ParseError, match=message):
        signatures_from_json(text)


def test_non_text_input_is_rejected():
    with pytest.raises(ParseError, match="must be str or bytes"):
        signatures_from_json(123)  # type: ignore[arg-type]


def test_docstring_example_loads():
    text = r"""
    {
      "format": "lib-fingerprint-signatures",
      "format_version": 1,
      "signatures": [
        {
          "name": "examplelib",
          "category": "other",
          "confidence_weight": 1.0,
          "version_patterns": [{"regex": "examplelib v(\\d+\\.\\d+)", "group": 1}],
          "error_strings": ["examplelib: out of memory", "examplelib: bad header"],
          "constants": [{"hex": "0011223344556677", "label": "example table"}]
        }
      ]
    }
    """
    (sig,) = signatures_from_json(text)
    assert sig.version_patterns[0].regex == r"examplelib v(\d+\.\d+)"
    assert sig.constant_labels == ("example table",)
    match = sig.version_patterns[0].compile().search(b"xx examplelib v2.7 yy")
    assert sig.version_patterns[0].version_from(match) == "2.7"
