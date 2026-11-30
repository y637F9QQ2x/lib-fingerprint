"""Evidence from symbol names (symbol tables, exports, PDB/DWARF, signature-library matches).

For a binary that is not stripped, names such as ``sqlite3_prepare_v2`` or
``inflateInit2_`` are the strongest evidence available. :class:`SymbolMatcher`
maps names to the signatures whose ``symbols`` (exact names) or
``symbol_prefixes`` they match. :func:`go_package` derives the package path
from a Go function name (``github.com/spf13/cobra.(*Command).Execute``) and
:func:`go_module_path` guesses the module that package belongs to;
:func:`rust_crate` reads the crate of a legacy (``_ZN...17h<hash>E``) or v0
(``_R...``) mangled Rust symbol.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from .models import LibSignature

__all__ = [
    "MAX_SYMBOL_NAME",
    "RUST_STD_CRATES",
    "SymbolMatcher",
    "go_module_path",
    "go_package",
    "name_variants",
    "rust_crate",
]

#: Longer names are ignored.
MAX_SYMBOL_NAME = 1024
#: Crates of the Rust standard library itself (not reported as dependencies).
RUST_STD_CRATES = frozenset(
    {
        "std",
        "core",
        "alloc",
        "proc_macro",
        "test",
        "panic_unwind",
        "panic_abort",
        "compiler_builtins",
        "std_detect",
        "unwind",
        "rustc_std_workspace_core",
        "rustc_std_workspace_alloc",
        "rustc_std_workspace_std",
    }
)

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_LEGACY_HEAD_RE = re.compile(r"_{1,2}ZN(\d{1,3})")
_LEGACY_TAIL_RE = re.compile(r"17h[0-9a-f]{16}E(?:\.[\w.$]*)?$")
_V0_HEAD_RE = re.compile(r"_{1,2}R\d*(?:N[A-Za-z])*C(?:s[0-9A-Za-z]*_)?(u?)(\d{1,3})")
_ESCAPE_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_GO_PREFIXES = ("type:", "type.", "go:itab.", "go.itab.", "go:", "go.")
_GO_HOSTS_3 = frozenset({"github.com", "gitlab.com", "bitbucket.org", "gitee.com", "golang.org", "codeberg.org"})
_GO_HOSTS_2 = frozenset(
    {"google.golang.org", "go.uber.org", "k8s.io", "go.opentelemetry.io", "go.etcd.io", "gopkg.in", "honnef.co"}
)


def _candidates(name: str) -> tuple[str, ...]:
    """``name`` plus its forms without one leading underscore and without an ``@`` suffix."""
    out = [name]
    if name.startswith("_") and len(name) > 1:
        out.append(name[1:])
    if "@" in name and not name.startswith("?"):
        base = name.split("@", 1)[0]
        if base:
            out.append(base)
            if base.startswith("_") and len(base) > 1:
                out.append(base[1:])
    return tuple(out)


def name_variants(name: str) -> tuple[str, ...]:
    """The forms of a symbol name that are compared with signature names (see :class:`SymbolMatcher`)."""
    if not isinstance(name, str) or not name or len(name) > MAX_SYMBOL_NAME:
        return ()
    return _candidates(name)


class SymbolMatcher:
    """Matches symbol names against the ``symbols`` and ``symbol_prefixes`` of signatures."""

    __slots__ = ("_exact", "_prefixes", "_lengths")

    def __init__(self, signatures: Sequence[LibSignature]) -> None:
        exact: dict[str, list[int]] = {}
        prefixes: dict[str, list[int]] = {}
        for index, sig in enumerate(signatures):
            for name in sig.symbols:
                exact.setdefault(name, []).append(index)
            for prefix in sig.symbol_prefixes:
                prefixes.setdefault(prefix, []).append(index)
        self._exact = exact
        self._prefixes = prefixes
        self._lengths = tuple(sorted({len(prefix) for prefix in prefixes}))

    def __bool__(self) -> bool:
        return bool(self._exact or self._prefixes)

    def match(self, name: str) -> set[int]:
        """Indexes of the signatures that ``name`` belongs to."""
        found: set[int] = set()
        if not isinstance(name, str) or not name or len(name) > MAX_SYMBOL_NAME:
            return found
        for candidate in _candidates(name):
            hit = self._exact.get(candidate)
            if hit:
                found.update(hit)
            for length in self._lengths:
                if length > len(candidate):
                    break
                hit = self._prefixes.get(candidate[:length])
                if hit:
                    found.update(hit)
        return found


def go_package(name: str) -> str | None:
    """Import path of the package a Go symbol belongs to, for non-standard-library packages.

    ``github.com/spf13/cobra.(*Command).Execute`` gives
    ``github.com/spf13/cobra`` and ``gopkg.in/yaml%2ev3.Unmarshal`` (the
    linker's escaped form) ``gopkg.in/yaml.v3``. Standard-library and ``main`` symbols (whose
    first path element has no dot) give ``None``.
    """
    if not isinstance(name, str) or len(name) > MAX_SYMBOL_NAME or "/" not in name:
        return None
    for prefix in _GO_PREFIXES:
        if name.startswith(prefix):
            name = name[len(prefix) :]
            break
    name = name.lstrip("*(")
    if name.startswith("vendor/"):
        name = name[len("vendor/") :]
    cut = name.find("[")
    if cut >= 0:
        name = name[:cut]
    slash = name.rfind("/")
    if slash <= 0:
        return None
    dot = name.find(".", slash)
    if dot < 0:
        return None
    # The linker escapes "." (and "%", quotes, spaces) in the last path element as %XX, so the first
    # "." after the last "/" ends the package; the escapes are undone afterwards.
    package = _ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), name[:dot])
    parts = package.split("/")
    if "." not in parts[0] or not all(parts) or len(package) > 256:
        return None
    if not all(0x21 <= ord(ch) < 0x7F for ch in package):
        return None
    return package


def go_module_path(package: str) -> str:
    """Best guess of the module path that ``package`` belongs to.

    Hosting sites with ``<host>/<owner>/<repo>`` layouts keep three
    elements, well-known vanity hosts two (``gopkg.in/yaml.v3``,
    ``go.uber.org/zap``), and other paths at most three.
    """
    parts = package.split("/")
    host = parts[0]
    if host in _GO_HOSTS_2:
        keep = 2
        if host == "gopkg.in" and len(parts) >= 3 and ".v" not in parts[1]:
            keep = 3
    elif host in _GO_HOSTS_3:
        keep = 3
    else:
        keep = 3
    return "/".join(parts[:keep])


def _read_ident(name: str, start: int, length: int) -> str | None:
    ident = name[start : start + length]
    if len(ident) != length or not _IDENT_RE.fullmatch(ident):
        return None
    return ident


def rust_crate(name: str) -> str | None:
    """Crate named by a mangled Rust symbol, or ``None`` (also for C++ symbols)."""
    if not isinstance(name, str) or len(name) > MAX_SYMBOL_NAME:
        return None
    match = _LEGACY_HEAD_RE.match(name)
    if match is not None:
        # C++ uses _ZN too; Rust's legacy mangling always ends in a 17h<hash>E path element.
        if not _LEGACY_TAIL_RE.search(name):
            return None
        return _read_ident(name, match.end(), int(match.group(1)))
    match = _V0_HEAD_RE.match(name)
    if match is None or match.group(1):  # punycode identifiers are not crate names
        return None
    start = match.end()
    if name[start : start + 1] == "_":
        start += 1  # separator before an identifier that starts with a digit or underscore
    return _read_ident(name, start, int(match.group(2)))
