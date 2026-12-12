"""Load the repository's entry point the way Binary Ninja does: as a package with an arbitrary name.

The Extension Manager chooses the install folder name, so the entry point is
imported under a random package name here. An absolute import of the inner
package would either fail or load a second copy under its plain name, which
these tests detect.
"""

from __future__ import annotations

import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "lib_fingerprint"
MENU = "Library Fingerprint"
EXPECTED_COMMANDS = {
    f"{MENU}\\Scan binary": "default",
    f"{MENU}\\Scan selection": "range",
    f"{MENU}\\Show last report": "default",
    f"{MENU}\\Tag evidence from last report": "default",
    f"{MENU}\\Remove evidence tags": "default",
    f"{MENU}\\Export last report\\JSON...": "default",
    f"{MENU}\\Export last report\\Markdown...": "default",
    f"{MENU}\\Export last report\\CycloneDX SBOM...": "default",
    f"{MENU}\\Export last report\\SPDX SBOM...": "default",
    f"{MENU}\\Export built-in signatures...": "default",
}
ZLIB_TEXT = (
    b"\x00" * 16 + b"deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler\x00"
    b"incorrect header check\x00invalid distance too far back\x00"
)


def load_entry_point(name: str | None = None) -> str:
    name = name or f"installed_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


def plain_package_modules() -> set[str]:
    return {name for name in sys.modules if name == PACKAGE or name.startswith(PACKAGE + ".")}


@pytest.fixture
def unload():
    names: list[str] = []
    yield names
    for name in names:
        for key in [key for key in sys.modules if key == name or key.startswith(name + ".")]:
            del sys.modules[key]


def test_commands_registered_under_a_random_package_name(unload):
    before = plain_package_modules()
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.{PACKAGE}.plugin"]
    assert plugin._REGISTERED is True
    # Relative imports resolved inside the package, and no second copy under the plain name.
    assert f"{name}.{PACKAGE}.bn_adapter" in sys.modules and f"{name}.{PACKAGE}.core.scanner" in sys.modules
    assert plain_package_modules() == before
    registered = {entry["name"]: entry["kind"] for entry in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert [entry["name"] for entry in bn.PluginCommand.registered] == [command[1] for command in plugin.COMMANDS]
    assert all(callable(entry["action"]) and entry["description"] for entry in bn.PluginCommand.registered)
    assert set(bn.Settings.schema) == {spec.key for spec in plugin.config.SETTINGS}
    assert not any("rejected" in text for _level, text in bn.LOG)


def test_second_register_call_is_a_no_op(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.{PACKAGE}.plugin"]
    before = list(bn.PluginCommand.registered)
    assert plugin.register() is False
    assert bn.PluginCommand.registered == before and len(before) == len(EXPECTED_COMMANDS)


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = load_entry_point()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.{PACKAGE}.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    # Inside Binary Ninja a broken plugin module must reach the log instead of silently dropping the commands.
    name = f"installed_{uuid.uuid4().hex}"
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.{PACKAGE}.core.reporter", None)
    with pytest.raises(ImportError, match="core.reporter"):
        load_entry_point(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    # pytest or a linter may import the repository's __init__.py on its own, without a parent package,
    # so the relative import cannot work there.
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_registered_actions_work_through_the_wrappers(unload):
    name = load_entry_point()
    unload.append(name)
    commands = {entry["name"]: entry for entry in bn.PluginCommand.registered}
    bv = bn.BinaryView(ZLIB_TEXT, start=0x400000, filename="/samples/app.exe")
    show = commands[f"{MENU}\\Show last report"]
    assert show["is_valid"](bv) is False
    task = commands[f"{MENU}\\Scan binary"]["action"](bv)
    assert task.finished and task.error is None
    assert show["is_valid"](bv) is True
    assert show["action"](bv).source == "app.exe"
    assert bn.REPORTS and "zlib 1.3.1" in bn.REPORTS[-1][2]
