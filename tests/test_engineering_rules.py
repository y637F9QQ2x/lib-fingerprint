"""Static checks of the repository's engineering rules (no plugin code is executed)."""

from __future__ import annotations

import ast
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "lib_fingerprint")


def _python_files(base: str) -> list[str]:
    found = []
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".pytest_cache")]
        found.extend(os.path.join(directory, name) for name in files if name.endswith(".py"))
    return sorted(found)


PACKAGE_FILES = [os.path.join(ROOT, "__init__.py")] + _python_files(PACKAGE)
CORE_FILES = _python_files(os.path.join(PACKAGE, "core"))
TEST_FILES = [path for path in _python_files(os.path.join(ROOT, "tests")) if "fake_binaryninja" not in path]
ADAPTER_FILES = {os.path.join(PACKAGE, "bn_adapter.py"), os.path.join(PACKAGE, "plugin.py")}
CLI_FILE = os.path.join(PACKAGE, "core", "__main__.py")


def _rel(path: str) -> str:
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def _tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _imports(tree: ast.AST) -> list[tuple[int, str]]:
    result = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.extend((0, alias.name) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            result.append((node.level, node.module or ""))
    return result


def test_file_lists_are_complete():
    names = {_rel(path) for path in PACKAGE_FILES}
    assert {
        "__init__.py",
        "lib_fingerprint/__init__.py",
        "lib_fingerprint/bn_adapter.py",
        "lib_fingerprint/plugin.py",
        "lib_fingerprint/core/__main__.py",
        "lib_fingerprint/core/scanner.py",
        "lib_fingerprint/core/sbom.py",
        "lib_fingerprint/core/symbols.py",
        "lib_fingerprint/core/textindex.py",
    } <= names


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_imports_only_the_standard_library(path):
    for level, module in _imports(_tree(path)):
        if level:
            assert level == 1, f"{_rel(path)} imports from outside the core package"
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", f"{_rel(path)} imports binaryninja"
        assert top in sys.stdlib_module_names, f"{_rel(path)} imports non-stdlib {module}"


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_package_imports_are_relative(path):
    for level, module in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "lib_fingerprint", f"{_rel(path)} uses an absolute import of the package"
        if top == "binaryninja":
            assert path in ADAPTER_FILES, f"{_rel(path)} must not import binaryninja"
        else:
            assert top in sys.stdlib_module_names, f"{_rel(path)} imports {module}"


DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
DANGEROUS_MODULES = {
    "subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "requests", "pickle",
    "marshal", "shelve", "ctypes", "multiprocessing", "webbrowser", "importlib",
}
DANGEROUS_OS = {"system", "popen", "spawnl", "spawnv", "execv", "execl", "startfile", "fork", "remove", "unlink", "rmdir"}


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_no_dynamic_code_processes_or_network(path):
    tree = _tree(path)
    for level, module in _imports(tree):
        assert level or module.split(".")[0] not in DANGEROUS_MODULES, f"{_rel(path)} imports {module}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in DANGEROUS_CALLS, f"{_rel(path)}:{node.lineno} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "os":
                assert func.attr not in DANGEROUS_OS, f"{_rel(path)}:{node.lineno} calls os.{func.attr}"


@pytest.mark.parametrize("path", [path for path in CORE_FILES if path != CLI_FILE], ids=_rel)
def test_core_library_does_no_file_io(path):
    # Only the command-line entry point reads files; the library itself works on bytes.
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "open", f"{_rel(path)}:{node.lineno} opens a file"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_sources_parse_with_python_310_grammar(path):
    with open(path, encoding="utf-8") as handle:
        ast.parse(handle.read(), filename=path, feature_version=(3, 10))


def test_entry_point_shape():
    tree = _tree(os.path.join(ROOT, "__init__.py"))
    (handler,) = [node for node in tree.body if isinstance(node, ast.Try)]
    first = handler.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1 and first.module == "lib_fingerprint.plugin"
    assert [type(handler.handlers[0].type).__name__, handler.handlers[0].type.id] == ["Name", "ImportError"]


def test_package_init_does_not_import_binaryninja():
    for _level, module in _imports(_tree(os.path.join(PACKAGE, "__init__.py"))):
        assert module.split(".")[0] != "binaryninja"
