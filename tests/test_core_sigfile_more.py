"""Signature file keys added in format version 2, disabled entries and the signature digest."""

from __future__ import annotations

import json

import pytest

from lib_fingerprint.core.errors import ParseError, SignatureError
from lib_fingerprint.core.models import LibSignature, VersionPattern
from lib_fingerprint.core.sigfile import (
    parse_signature_file,
    signature_digest,
    signature_from_dict,
    signature_to_dict,
    signatures_from_json,
    signatures_to_json,
)
from lib_fingerprint.core.signatures import SIGNATURES


def document(*signatures, version=2):
    return json.dumps({"format": "lib-fingerprint-signatures", "format_version": version, "signatures": list(signatures)})


FULL = {
    "name": "examplelib",
    "category": "network",
    "version_patterns": [
        {"regex": r"examplelib v(\d+\.\d+)"},
        {"regex": r"exid=([0-9a-f]{8})", "identifier": True},
    ],
    "error_strings": ["examplelib: out of memory", {"text": "examplelib: bad header", "terminated": True, "weight": 2}],
    "constants": [{"hex": "0011223344556677", "label": "table", "weight": 0.5}],
    "symbols": ["examplelib_init"],
    "symbol_prefixes": ["exlib_"],
    "path_names": ["examplelib"],
    "supersedes": ["oldlib"],
    "encodings": ["ascii", "utf16le"],
    "min_string_hits": 3,
    "purl": "pkg:generic/examplelib@{version}",
    "cpe": "cpe:2.3:a:example:examplelib:{version}:*:*:*:*:*:*:*",
}


def test_every_new_key_is_read():
    sig = signature_from_dict(FULL)
    assert sig.version_patterns[1] == VersionPattern(r"exid=([0-9a-f]{8})", identifier=True)
    assert sig.error_strings == ("examplelib: out of memory", "examplelib: bad header")
    assert sig.terminated_strings == ("examplelib: bad header",)
    assert sig.string_weights == (1.0, 2.0) and sig.constant_weights == (0.5,)
    assert sig.symbols == ("examplelib_init",) and sig.symbol_prefixes == ("exlib_",)
    assert sig.path_names == ("examplelib",) and sig.supersedes == ("oldlib",)
    assert sig.encodings == ("ascii", "utf16le") and sig.min_string_hits == 3
    assert sig.purl == FULL["purl"] and sig.cpe == FULL["cpe"]


def test_round_trip_of_every_new_key():
    sig = signature_from_dict(FULL)
    out = signature_to_dict(sig)
    assert out["error_strings"] == [
        "examplelib: out of memory",
        {"text": "examplelib: bad header", "terminated": True, "weight": 2.0},
    ]
    assert out["constants"] == [{"hex": "0011223344556677", "label": "table", "weight": 0.5}]
    assert out["version_patterns"][1] == {"regex": r"exid=([0-9a-f]{8})", "group": 1, "identifier": True}
    for key in ("symbols", "symbol_prefixes", "path_names", "supersedes", "encodings", "min_string_hits", "purl", "cpe"):
        assert key in out
    assert signature_from_dict(out) == sig
    # Only a weight (no terminated flag) still uses the object form.
    weighted = LibSignature(name="w", error_strings=("first string", "second string"), string_weights=(1.0, 3.0))
    assert signature_to_dict(weighted)["error_strings"] == ["first string", {"text": "second string", "weight": 3.0}]


def test_unweighted_defaults_are_not_written():
    sig = signature_from_dict({"name": "m", "error_strings": [{"text": "plain object", "weight": 1}, "plain string"]})
    assert sig.string_weights == () and sig.terminated_strings == ()
    assert signature_to_dict(sig)["error_strings"] == ["plain object", "plain string"]


def test_builtins_round_trip_through_a_file():
    assert signatures_from_json(signatures_to_json(SIGNATURES)) == SIGNATURES


def test_disabled_entries():
    text = document({"name": "OpenSSL", "disabled": True}, FULL)
    signatures, disabled = parse_signature_file(text)
    assert [sig.name for sig in signatures] == ["examplelib"] and disabled == ("OpenSSL",)
    assert signatures_from_json(text) == signatures


@pytest.mark.parametrize(
    "entry,message",
    [
        ({"name": "OpenSSL", "disabled": False}, r"signatures\[0\]\.disabled: must be true"),
        ({"name": "OpenSSL", "disabled": True, "category": "crypto"}, r"signatures\[0\]: unknown key\(s\) 'category'"),
        ({"name": "  ", "disabled": True}, r"signatures\[0\]\.name: expected a signature name"),
        ({"name": "x" * 81, "disabled": True}, r"signatures\[0\]\.name: expected a signature name"),
        ({"disabled": True}, r"signatures\[0\]: missing key 'name'"),
        ({"name": "x", "disabled": "yes"}, r"signatures\[0\]\.disabled: unexpected type str"),
    ],
)
def test_bad_disabled_entries(entry, message):
    with pytest.raises(ParseError, match=message):
        parse_signature_file(document(entry))


def test_duplicate_names_across_signatures_and_disabled_entries():
    with pytest.raises(SignatureError, match="duplicate signature name 'ExampleLib'"):
        parse_signature_file(document(FULL, {"name": "ExampleLib", "disabled": True}))


def test_format_version_1_files_are_still_read():
    (sig,) = signatures_from_json(document({"name": "v1lib", "error_strings": ["v1 first", "v1 second"]}, version=1))
    assert sig.name == "v1lib"


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"symbols": "examplelib_init"}, r"signature\.symbols: unexpected type str"),
        ({"symbols": [1]}, r"signature\.symbols\[0\]: expected a string"),
        ({"path_names": ["x"] * 513}, r"signature\.path_names: more than 512 entries"),
        ({"error_strings": [3]}, r"signature\.error_strings\[0\]: expected a string or an object"),
        ({"error_strings": [{"txt": "x"}]}, r"signature\.error_strings\[0\]: unknown key\(s\) 'txt'"),
        ({"error_strings": [{"text": "first long string", "terminated": 1}]}, r"terminated: unexpected type int"),
        ({"error_strings": [{"text": "first long string", "weight": "2"}]}, r"weight: unexpected type str"),
        ({"constants": [{"hex": "0011223344556677", "weight": True}]}, r"weight: unexpected boolean"),
        ({"min_string_hits": 2.5}, r"signature\.min_string_hits: unexpected type float"),
        ({"purl": 1}, r"signature\.purl: unexpected type int"),
        ({"version_patterns": [{"regex": r"x(\d)y", "identifier": "yes"}]}, r"identifier: unexpected type str"),
    ],
)
def test_shape_errors_of_new_keys(changes, message):
    obj = {"name": "examplelib", "error_strings": ["examplelib: out of memory", "examplelib: bad header"]}
    obj.update(changes)
    with pytest.raises(ParseError, match=message):
        signature_from_dict(obj)


@pytest.mark.parametrize(
    "changes,message",
    [
        ({"error_strings": [{"text": "first long string", "weight": 9}, "second long string"]}, "string_weights must be numbers"),
        ({"encodings": ["latin1"]}, "unknown encoding"),
        ({"purl": "nope"}, "purl 'nope' must look like"),
        ({"min_string_hits": 99}, "min_string_hits must be an int"),
    ],
)
def test_model_errors_of_new_keys_get_the_path(changes, message):
    obj = {"name": "examplelib", "error_strings": ["first long string", "second long string"]}
    obj.update(changes)
    with pytest.raises(SignatureError, match=r"^signature: examplelib: " + message):
        signature_from_dict(obj)


def test_error_string_count_limit():
    obj = {"name": "many", "error_strings": [f"string number {i}" for i in range(257)]}
    with pytest.raises(SignatureError, match="too many error strings"):
        signature_from_dict(obj)


def test_signature_digest_identifies_a_signature_set():
    digest = signature_digest(SIGNATURES)
    assert len(digest) == 64 and digest == signature_digest(list(SIGNATURES))
    assert digest != signature_digest(SIGNATURES[1:])
