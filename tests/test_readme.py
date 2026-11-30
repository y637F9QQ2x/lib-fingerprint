"""The README describes the plugin as it is (signature count, commands, settings, example file)."""

from __future__ import annotations

import os
import re

from lib_fingerprint import plugin
from lib_fingerprint.core import config
from lib_fingerprint.core.sigfile import parse_signature_file
from lib_fingerprint.core.signatures import SIGNATURES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def readme() -> str:
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        return handle.read()


def test_signature_count_is_current():
    assert f"- {len(SIGNATURES)} built-in signatures" in readme()


def test_every_command_is_documented():
    text = readme()
    for _kind, name, _description, _action, _valid in plugin.COMMANDS:
        label = name.split("\\", 1)[1].split("\\")[-1]
        assert f"`{label}" in text or label in text, label


def test_every_setting_is_documented():
    text = readme()
    for spec in config.SETTINGS:
        assert f"| {spec.title} |" in text, spec.title


def test_custom_signature_example_is_a_valid_file():
    block = re.search(r"```json\n(.*?)```", readme(), re.S).group(1)
    signatures, disabled = parse_signature_file(block)
    assert [sig.name for sig in signatures] == ["examplelib"] and disabled == ("OpenSSL",)
    sig = signatures[0]
    assert sig.version_patterns[1].identifier and sig.terminated_strings == ("bad header",)
    assert sig.string_weights == (1.0, 1.0, 2.0)


def test_custom_signature_example_uses_the_new_keys():
    block = re.search(r"```json\n(.*?)```", readme(), re.S).group(1)
    (sig,), _disabled = parse_signature_file(block)
    near = sig.version_patterns[2]
    assert (near.near, near.distance, near.weak, near.encodings) == ("examplelib", 512, True, ("ascii",))
    assert sig.version_patterns[1].label == "build id"
    assert sig.version_symbols == ("examplelib_version",)
    assert sig.ported_by == ("github.com/example/goexamplelib",)


def test_scripting_example_matches_the_adapter_docstring():
    # Binary Ninja loads the plugin under its folder name: both show the sys.modules lookup.
    from lib_fingerprint import bn_adapter

    lookup = 'bn_adapter = next(m for n, m in list(sys.modules.items()) if n.endswith("lib_fingerprint.bn_adapter"))'
    assert lookup in readme() and lookup in bn_adapter.__doc__
    assert "from lib_fingerprint import bn_adapter" not in bn_adapter.__doc__
    assert "from lib_fingerprint import bn_adapter" not in readme()
