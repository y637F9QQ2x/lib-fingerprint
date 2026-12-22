from __future__ import annotations

import json
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
SERVER_VERSION_RE = re.compile(r"^v?(\d+)([.-](\d+))?([.-](\d+))?$")
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}


@pytest.fixture(scope="module")
def manifest():
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _license_text():
    with open(os.path.join(ROOT, "LICENSE"), encoding="utf-8") as handle:
        return handle.read()


def test_required_keys_and_types(manifest):
    for key, expected in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], expected), key
        assert not isinstance(manifest[key], bool), key
    assert manifest["pluginmetadataversion"] == 2


def test_name(manifest):
    name = manifest["name"]
    assert name == "Library Fingerprint"
    assert 0 < len(name) <= 64
    assert not any(word in name.lower() for word in FORBIDDEN_NAME_WORDS)


def test_type_api_and_platforms(manifest):
    assert manifest["type"] and set(manifest["type"]) <= ALLOWED_TYPES
    assert manifest["type"] == ["helper"]
    assert manifest["api"] == ["python3"]
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == {"Darwin", "Linux", "Windows"}
    assert all(isinstance(text, str) and text for text in manifest["installinstructions"].values())


def test_descriptions(manifest):
    assert manifest["description"] == "Detect statically linked libraries and their versions, with SBOM export"
    assert 0 < len(manifest["description"]) <= 80


def test_longdescription_is_shown_instead_of_the_readme(manifest):
    # 100+ characters make the Extension Manager show this text instead of README.md, whose relative
    # links (such as [LICENSE](LICENSE)) would not resolve there.
    from lib_fingerprint import plugin
    from lib_fingerprint.core.signatures import SIGNATURES

    long = manifest["longdescription"]
    assert 100 <= len(long) < 4000
    assert "## Features" in long and "## Usage" in long
    assert f"- {len(SIGNATURES)} built-in signatures" in long
    assert "`Plugins > Library Fingerprint > Scan binary`" in long and "`Settings > Library Fingerprint`" in long
    for _kind, name, _description, _action, _valid in plugin.COMMANDS:
        label = name.split("\\")[1]
        assert f"`{label}" in long or f"> {label}`" in long, label
    # No relative link, image or personal detail that would break or leak outside the repository.
    assert not re.search(r"\]\((?!https://)", long)
    assert "Kazuma Matsumoto" not in long and "LICENSE" not in long
    assert "\r" not in long


def test_version(manifest):
    from lib_fingerprint import __version__

    version = manifest["version"]
    assert version == "1.2.4" == __version__
    assert VERSION_RE.match(version) and SERVER_VERSION_RE.match(version)
    assert len(version) <= 16


def test_author_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    assert len(manifest["author"]) <= 128
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["dependencies"] == {}


def test_license_matches_file(manifest):
    text = _license_text()
    assert manifest["license"] == {"name": "MIT", "text": text}
    assert text.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n\nPermission is hereby granted")
    assert "THE SOFTWARE IS PROVIDED \"AS IS\"" in text
    assert text.rstrip().endswith("SOFTWARE.")


def test_root_files_exist():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", "pyproject.toml", ".gitignore"):
        assert os.path.isfile(os.path.join(ROOT, name)), name


def test_gitignore_entries():
    with open(os.path.join(ROOT, ".gitignore"), encoding="utf-8") as handle:
        entries = set(handle.read().split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/"} <= entries


def test_pytest_configuration():
    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as handle:
        text = handle.read()
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text


def _read_bytes(name):
    with open(os.path.join(ROOT, name), "rb") as handle:
        return handle.read()


def test_pyproject_header_and_coverage_settings():
    text = _read_bytes("pyproject.toml").decode("utf-8")
    lines = text.split("\n")
    assert lines[0] == "# Library Fingerprint is a Binary Ninja plugin, not an installable Python distribution."
    assert lines[1] == "# This file only configures the development tools."
    assert 'source = ["lib_fingerprint/core"]' in text and "branch = true" in text
    assert 'include = ["lib_fingerprint/core/*"]' in text
    assert "fail_under = 90" in text and "show_missing = true" in text
    assert "pytest-cov" not in text


def test_gitattributes_forces_lf():
    assert _read_bytes(".gitattributes") == b"* text=auto eol=lf\n"


def test_text_files_use_lf_line_endings():
    for name in ("plugin.json", "LICENSE", "README.md", "pyproject.toml", ".gitignore", ".gitattributes", "__init__.py"):
        assert b"\r" not in _read_bytes(name), name
    assert _read_bytes("plugin.json").endswith(b"}\n")


def test_workflows():
    ci = _read_bytes(".github/workflows/ci.yml").decode("utf-8")
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert "macos" not in ci.lower()
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci
    assert "fail-fast: false" in ci
    for step in ('python -m pip install pytest "coverage[toml]"', "python -m coverage run -m pytest tests/ -v",
                 "python -m coverage report"):
        assert step in ci, step
    release = _read_bytes(".github/workflows/release.yml").decode("utf-8")
    assert "uses: Vector35/plugin_actions@v1" in release and "workflow_dispatch:" in release
