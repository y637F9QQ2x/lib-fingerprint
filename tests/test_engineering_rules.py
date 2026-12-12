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
        "lib_fingerprint/__main__.py",
        "lib_fingerprint/cli.py",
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
    "marshal", "shelve", "ctypes", "multiprocessing", "webbrowser", "importlib", "asyncio",
}
DANGEROUS_OS = {"system", "popen", "startfile", "fork", "remove", "unlink", "rmdir"}
DANGEROUS_OS_PREFIXES = ("spawn", "exec", "posix_spawn")


def _dangerous_os_name(name: str) -> bool:
    return name in DANGEROUS_OS or name.startswith(DANGEROUS_OS_PREFIXES)


def _violations(tree: ast.AST) -> list[str]:
    """Forbidden imports and calls in ``tree``: dynamic code, processes, network, file deletion."""
    found = []
    os_aliases = {"os"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in DANGEROUS_MODULES:
                    found.append(f"{node.lineno}: imports {alias.name}")
                if alias.name == "os" and alias.asname:
                    os_aliases.add(alias.asname)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if not node.level and module.split(".")[0] in DANGEROUS_MODULES:
                found.append(f"{node.lineno}: imports {module}")
            if not node.level and module == "os":
                for alias in node.names:
                    if alias.name == "*" or _dangerous_os_name(alias.name):
                        found.append(f"{node.lineno}: imports os.{alias.name}")
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in DANGEROUS_CALLS:
                found.append(f"{node.lineno}: calls {func.id}")
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in os_aliases
                and _dangerous_os_name(func.attr)
            ):
                found.append(f"{node.lineno}: calls os.{func.attr}")
    return found


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_no_dynamic_code_processes_or_network(path):
    assert _violations(_tree(path)) == [], _rel(path)


@pytest.mark.parametrize(
    "source",
    [
        "import asyncio",
        "import asyncio.tasks",
        "from asyncio import run",
        "import subprocess as sp",
        "from os import system",
        "from os import execvp",
        "from os import *",
        "import os\nos.execvp('x', [])",
        "import os\nos.spawnlp(0, 'x')",
        "import os\nos.posix_spawn('x', [], {})",
        "import os\nos.unlink('x')",
        "import os as o\no.system('x')",
        "eval('1')",
        "__import__('os')",
    ],
)
def test_the_rule_check_catches_forbidden_code(source):
    # The checks above must fail on a copy of the plugin that contains any of these.
    assert _violations(ast.parse(source)), source


def test_the_rule_check_allows_ordinary_os_use():
    assert _violations(ast.parse("import os, stat\nos.stat('x')\nos.path.join('a', 'b')\nfrom os import path")) == []


#: Standard modules that reach the file system; the core works on bytes only (the CLI in cli.py does the I/O).
FILE_SYSTEM_MODULES = {"os", "io", "pathlib", "shutil", "tempfile", "glob", "fileinput", "stat", "mmap"}


def test_the_command_line_scanner_is_outside_the_core():
    assert not os.path.exists(os.path.join(PACKAGE, "core", "__main__.py"))
    assert os.path.isfile(os.path.join(PACKAGE, "cli.py")) and os.path.isfile(os.path.join(PACKAGE, "__main__.py"))


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_library_does_no_file_io(path):
    # The library works on bytes; only the command-line scanner (outside the core) reads and writes files.
    tree = _tree(path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "open", f"{_rel(path)}:{node.lineno} opens a file"
    for level, module in _imports(tree):
        assert level or module.split(".")[0] not in FILE_SYSTEM_MODULES, f"{_rel(path)} imports {module}"


_MUTABLE_CALLS = {"dict", "list", "set", "bytearray", "defaultdict", "OrderedDict", "Counter", "deque"}


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_keeps_no_module_level_mutable_state(path):
    # Lookup tables are tuples, frozensets or read-only mappings (types.MappingProxyType); no globals are rebound.
    tree = _tree(path)
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if [getattr(target, "id", None) for target in targets] == ["__all__"]:
                continue
            value = node.value
            mutable = isinstance(value, (ast.Dict, ast.List, ast.Set, ast.DictComp, ast.ListComp, ast.SetComp)) or (
                isinstance(value, ast.Call) and getattr(value.func, "id", None) in _MUTABLE_CALLS
            )
            assert not mutable, f"{_rel(path)}:{node.lineno} keeps a mutable module-level container"
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Global), f"{_rel(path)}:{node.lineno} rebinds a module global"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_sources_parse_with_python_310_grammar(path):
    with open(path, encoding="utf-8") as handle:
        ast.parse(handle.read(), filename=path, feature_version=(3, 10))


def test_entry_point_shape():
    tree = _tree(os.path.join(ROOT, "__init__.py"))
    (handler,) = [node for node in tree.body if isinstance(node, ast.Try)]
    first = handler.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1 and first.module == "lib_fingerprint.plugin"
    assert [(alias.name, alias.asname) for alias in first.names] == [("register", "_r")]
    call = handler.body[1]
    assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call) and call.value.func.id == "_r"
    (except_handler,) = handler.handlers
    assert [type(except_handler.type).__name__, except_handler.type.id] == ["Name", "ImportError"]
    # Only a missing Binary Ninja (or an import outside a package) is silent; any other ImportError is re-raised.
    assert except_handler.name == "_exc"
    (check,) = except_handler.body
    assert isinstance(check, ast.If) and len(check.body) == 1
    (reraise,) = check.body
    assert isinstance(reraise, ast.Raise) and reraise.exc is None
    names = {node.id for node in ast.walk(check.test) if isinstance(node, ast.Name)}
    constants = {node.value for node in ast.walk(check.test) if isinstance(node, ast.Constant)}
    assert {"__package__", "_exc"} <= names and "binaryninja" in constants


def test_package_init_does_not_import_binaryninja():
    for _level, module in _imports(_tree(os.path.join(PACKAGE, "__init__.py"))):
        assert module.split(".")[0] != "binaryninja"
