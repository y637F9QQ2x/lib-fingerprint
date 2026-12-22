"""Keep the fake Binary Ninja API honest: compare it, and the plugin's calls, with the real Python API sources.

The real sources are only parsed (``ast``), never imported, so no Binary Ninja
core or license is needed. The module is skipped when no installation is
found (always the case on CI); set ``BN_PYTHON_DIR`` to Binary Ninja's
``python`` directory (the one that contains ``binaryninja/``) to check a
specific installation.
"""

from __future__ import annotations

import ast
import functools
import inspect
import os
from pathlib import Path

import binaryninja as fake
import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "lib_fingerprint"
SOURCES = (PACKAGE / "bn_adapter.py", PACKAGE / "plugin.py")


def _candidates():
    env = os.environ.get("BN_PYTHON_DIR")
    if env:  # an explicit setting is the only candidate
        yield Path(env)
        return
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield Path(local) / "Programs" / "Vector35" / "BinaryNinja" / "python"
    program_files = os.environ.get("ProgramFiles")
    if program_files:
        yield Path(program_files) / "Vector35" / "BinaryNinja" / "python"
    yield Path("/Applications/Binary Ninja.app/Contents/Resources/python")
    yield Path.home() / "binaryninja" / "python"
    yield Path("/opt/binaryninja/python")


API = next((path / "binaryninja" for path in _candidates() if (path / "binaryninja" / "binaryview.py").is_file()), None)
pytestmark = pytest.mark.skipif(API is None, reason="no Binary Ninja Python API sources found (set BN_PYTHON_DIR)")

MODULE_FUNCTIONS = {
    "log.py": ["log_debug", "log_info", "log_warn", "log_error", "log_alert"],
    "interaction.py": ["show_message_box", "get_choice_input", "get_save_filename_input", "show_markdown_report"],
}
# Methods the plugin calls on these classes; the fake's parameters must be a prefix of the real ones.
CLASS_METHODS = {
    ("plugin.py", "PluginCommand"): ["register", "register_for_range"],
    ("plugin.py", "BackgroundTaskThread"): ["__init__", "run", "start", "join"],
    ("settings.py", "Settings"): ["__init__", "register_group", "register_setting", "contains", "get_bool",
                                  "get_double", "get_string", "get_string_list", "get_bool_with_scope",
                                  "get_double_with_scope", "get_string_with_scope", "get_string_list_with_scope",
                                  "set_bool", "set_double", "set_string", "set_string_list"],
    ("binaryview.py", "BinaryView"): ["read", "get_symbols", "get_function_at", "get_code_refs_from",
                                      "get_code_refs", "store_metadata", "query_metadata",
                                      "get_address_for_data_offset", "is_valid_offset", "undoable_transaction",
                                      "get_tag_type", "create_tag_type", "add_tag", "get_tags", "get_tags_at",
                                      "tags_for_data_by_type", "remove_user_data_tag", "show_markdown_report"],
    ("function.py", "Function"): ["get_constants_referenced_by"],
}
# Properties and attributes the plugin reads (also through getattr), and methods only the real API has.
CLASS_ATTRIBUTES = {
    ("binaryview.py", "BinaryView"): ["start", "end", "arch", "file", "segments", "parent_view", "address_size",
                                      "endianness", "view_type", "get_next_valid_offset"],
    ("binaryview.py", "Segment"): ["start", "end", "data_offset", "data_length"],
    ("filemetadata.py", "FileMetadata"): ["filename", "session_id", "raw"],
    ("function.py", "Function"): ["start", "total_bytes", "instructions"],
    ("plugin.py", "BackgroundTask"): ["progress", "cancelled", "can_cancel", "finish", "cancel"],
}
ENUMS = ["Endianness", "MessageBoxButtonResult", "MessageBoxButtonSet", "MessageBoxIcon", "MetadataStoreFlag",
         "SettingsScope", "SymbolType"]
# Variables that hold a BinaryView in the adapter and the plugin.
VIEW_NAMES = {"bv", "view", "raw"}


@functools.lru_cache(maxsize=None)
def _tree(name: str) -> ast.Module:
    return ast.parse((API / name).read_text(encoding="utf-8"))


def _real_params(node: ast.FunctionDef) -> list[str]:
    args = node.args
    names = [arg.arg for arg in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return [name for name in names + [arg.arg for arg in args.kwonlyargs] if name != "handle"]


def _fake_params(func) -> list[str]:
    params = [p.name for p in inspect.signature(func).parameters.values() if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
    return params[1:] if params and params[0] in ("self", "cls") else params


def _class(tree: ast.Module, name: str) -> ast.ClassDef:
    return next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == name)


def _members(cls: ast.ClassDef) -> set[str]:
    names = {node.name for node in cls.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    names |= {node.target.id for node in cls.body if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)}
    return names


def _fake_class(name: str):
    return getattr(fake, name, None) or getattr(fake, "Fake" + name)


@pytest.mark.parametrize("module, name", [(m, n) for m, names in MODULE_FUNCTIONS.items() for n in names])
def test_module_functions(module, name):
    real = next(n for n in _tree(module).body if isinstance(n, ast.FunctionDef) and n.name == name)
    assert _fake_params(getattr(fake, name)) == _real_params(real)


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_METHODS.items() for n in names])
def test_class_methods(module, cls, name):
    real = next(n for n in _class(_tree(module), cls).body if isinstance(n, ast.FunctionDef) and n.name == name)
    method = inspect.getattr_static(_fake_class(cls), name)
    if isinstance(method, (classmethod, staticmethod)):
        method = method.__func__
    fake_params = _fake_params(method)
    assert fake_params == _real_params(real)[: len(fake_params)], (cls, name)


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_ATTRIBUTES.items() for n in names])
def test_attributes_used_by_the_plugin_exist(module, cls, name):
    assert name in _members(_class(_tree(module), cls)), f"{cls}.{name} is not defined by the real API"


@pytest.mark.parametrize("name", ENUMS)
def test_enum_values(name):
    real = _class(_tree("enums.py"), name)
    values = {node.targets[0].id: ast.literal_eval(node.value) for node in real.body
              if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    assert {member.name: int(member.value) for member in getattr(fake, name)}.items() <= values.items()


def _star_exports(module: str) -> set[str]:
    tree = _tree(f"{module}.py")
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(target, "id", "") == "__all__" for target in node.targets):
            return set(ast.literal_eval(node.value))
    return {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and not n.name.startswith("_")}


def _exported_names() -> set[str]:
    names = set()
    for node in _tree("__init__.py").body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 1 and (API / f"{node.module}.py").is_file():
            if any(alias.name == "*" for alias in node.names):
                names |= _star_exports(node.module)
            else:
                names.update(alias.asname or alias.name for alias in node.names)
    return names


def _sources():
    return [ast.parse(source.read_text(encoding="utf-8")) for source in SOURCES]


def test_every_binaryninja_name_the_plugin_uses_is_exported():
    used = set()
    for tree in _sources():
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "bn":
                used.add(node.attr)
    used |= {f"log_{level}" for level in ("info", "warn", "error")}  # plugin._log: getattr(bn, "log_" + level)
    assert {"PluginCommand", "Settings", "BackgroundTaskThread", "MessageBoxIcon", "log_warn"} <= used
    assert used <= _exported_names(), used - _exported_names()
    assert used <= set(dir(fake))


def test_view_members_the_plugin_uses_exist_in_the_real_api():
    """Every ``bv.<member>`` (also ``view``/``raw``, and through ``getattr``) is a real BinaryView member."""
    defined = _members(_class(_tree("binaryview.py"), "BinaryView"))
    used = set()
    for tree in _sources():
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in VIEW_NAMES:
                used.add(node.attr)
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "getattr"
                and len(node.args) >= 2
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id in VIEW_NAMES
                and isinstance(node.args[1], ast.Constant)
            ):
                used.add(node.args[1].value)
    assert {"read", "store_metadata", "get_next_valid_offset", "get_tags_at"} <= used
    assert used <= defined, used - defined


def test_plugin_call_sites_fit_the_real_signatures():
    """Positional and keyword arguments of the plugin's Binary Ninja calls fit the real parameter lists."""
    targets = {
        ("bn", "log_warn"): ("log.py", None, "log_warn"),
        ("bn", "Settings"): ("settings.py", "Settings", "__init__"),
        ("PluginCommand", "register"): ("plugin.py", "PluginCommand", "register"),
        ("PluginCommand", "register_for_range"): ("plugin.py", "PluginCommand", "register_for_range"),
        ("interaction", "show_message_box"): ("interaction.py", None, "show_message_box"),
        ("interaction", "get_choice_input"): ("interaction.py", None, "get_choice_input"),
        ("interaction", "get_save_filename_input"): ("interaction.py", None, "get_save_filename_input"),
        ("interaction", "show_markdown_report"): ("interaction.py", None, "show_markdown_report"),
    }
    seen = set()
    for tree in _sources():
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            owner = node.func.value
            owner_name = owner.id if isinstance(owner, ast.Name) else getattr(owner, "attr", "")
            key = (owner_name, node.func.attr)
            if key not in targets:
                continue
            seen.add(key)
            module, cls, function = targets[key]
            body = _class(_tree(module), cls).body if cls else _tree(module).body
            real = next(n for n in body if isinstance(n, ast.FunctionDef) and n.name == function)
            params = _real_params(real)
            assert len(node.args) <= len(params), (key, params)
            assert all(keyword.arg in params for keyword in node.keywords), (key, params)
    assert set(targets) <= seen, set(targets) - seen
