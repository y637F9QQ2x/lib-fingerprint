from __future__ import annotations

import pytest

from lib_fingerprint.core.models import LibSignature
from lib_fingerprint.core.symbols import (
    MAX_SYMBOL_NAME,
    RUST_STD_CRATES,
    SymbolMatcher,
    go_module_path,
    go_package,
    rust_crate,
)


def sig(name, symbols=(), prefixes=()):
    return LibSignature(name=name, symbols=tuple(symbols), symbol_prefixes=tuple(prefixes))


SIGS = [
    sig("zlib", symbols=("inflateInit_", "deflateEnd")),
    sig("SQLite", prefixes=("sqlite3_",)),
    sig("Lua", prefixes=("lua_", "luaL_")),
    sig("LuaJIT", prefixes=("luaJIT_", "lua_")),
]


def test_matcher_exact_and_prefix():
    matcher = SymbolMatcher(SIGS)
    assert bool(matcher)
    assert matcher.match("inflateInit_") == {0}
    assert matcher.match("inflateInit") == set()  # exact names must match exactly
    assert matcher.match("sqlite3_open_v2") == {1}
    assert matcher.match("lua_pcall") == {2, 3}  # a prefix shared by two signatures
    assert matcher.match("luaL_newstate") == {2}
    assert matcher.match("luaJIT_setmode") == {3}
    assert matcher.match("sqlite") == set()


@pytest.mark.parametrize(
    "name,expected",
    [
        ("_sqlite3_open", {1}),  # Mach-O / 32-bit Windows leading underscore
        ("inflateInit_@12", {0}),  # stdcall decoration
        ("_deflateEnd@4", {0}),
        ("sqlite3_open@@SQLITE_3", {1}),
        ("?foo@@YAXXZ", set()),  # MSVC mangled names are not split at '@'
        ("@", set()),
        ("_", set()),
    ],
)
def test_matcher_name_variants(name, expected):
    assert SymbolMatcher(SIGS).match(name) == expected


def test_matcher_rejects_bad_names():
    matcher = SymbolMatcher(SIGS)
    assert matcher.match("") == set()
    assert matcher.match(None) == set()  # type: ignore[arg-type]
    assert matcher.match("sqlite3_" + "x" * MAX_SYMBOL_NAME) == set()


def test_empty_matcher_is_false():
    matcher = SymbolMatcher([LibSignature(name="x", error_strings=("first error", "second error"))])
    assert not matcher and matcher.match("anything") == set()


@pytest.mark.parametrize(
    "name,expected",
    [
        ("github.com/spf13/cobra.(*Command).Execute", "github.com/spf13/cobra"),
        ("golang.org/x/net/http2.(*Framer).ReadFrame", "golang.org/x/net/http2"),
        ("gopkg.in/yaml%2ev3.Unmarshal", "gopkg.in/yaml.v3"),  # the linker's escape is undone
        ("example.com/a%25b.F", "example.com/a%b"),
        ("example.com/a%20b.F", None),  # an escaped space is not a valid package path
        ("vendor/golang.org/x/crypto/chacha20.New", "golang.org/x/crypto/chacha20"),
        ("type:*github.com/a/b.T", "github.com/a/b"),
        ("go:itab.*github.com/a/b.T,io.Reader", "github.com/a/b"),
        ("github.com/a/b.Map[go.shape.string,github.com/c/d.T]", "github.com/a/b"),
        ("internal/abi.FuncPCABI0", None),  # standard library
        ("runtime.main", None),
        ("main.main", None),
        ("github.com/a", None),  # no function name
        ("github.com//b.F", None),  # empty path element
        ("/abs.F", None),
        ("plain_c_function", None),
        ("github.com/a/b\x01c.F", None),
    ],
)
def test_go_package(name, expected):
    assert go_package(name) == expected


def test_go_package_rejects_non_strings_and_huge_names():
    assert go_package(None) is None  # type: ignore[arg-type]
    assert go_package("github.com/a/b." + "F" * MAX_SYMBOL_NAME) is None
    assert go_package("github.com/" + "a" * 300 + ".F") is None


@pytest.mark.parametrize(
    "package,module",
    [
        ("github.com/spf13/cobra", "github.com/spf13/cobra"),
        ("github.com/spf13/cobra/doc", "github.com/spf13/cobra"),
        ("golang.org/x/net/http2/hpack", "golang.org/x/net"),
        ("google.golang.org/grpc/internal", "google.golang.org/grpc"),
        ("go.uber.org/zap/zapcore", "go.uber.org/zap"),
        ("gopkg.in/yaml.v3", "gopkg.in/yaml.v3"),
        ("gopkg.in/user/pkg.v1/sub", "gopkg.in/user/pkg.v1"),
        ("example.com/a/b/c/d", "example.com/a/b"),
        ("example.com/a", "example.com/a"),
    ],
)
def test_go_module_path(package, module):
    assert go_module_path(package) == module


@pytest.mark.parametrize(
    "name,crate",
    [
        ("_ZN5serde2de7Visitor10visit_bool17h0123456789abcdefE", "serde"),
        ("__ZN10serde_json5value5Value4take17hfedcba9876543210E", "serde_json"),
        ("_ZN5tokio7runtime3run17h0123456789abcdefE.llvm.123", "tokio"),
        ("_ZN3std2io5stdio6_print17h0123456789abcdefE", "std"),
        ("_ZN5serde2de7VisitorE", None),  # C++ (no Rust hash)
        ("_ZN99tooshort17h0123456789abcdefE", None),  # length beyond the name
        ("_ZN3a$b17h0123456789abcdefE", None),
        ("_RNvNtCs1234_5regex4exec5match", "regex"),
        ("_RNvCs1a2b_7mycrate4main", "mycrate"),
        ("_RNvC5tokio3run", "tokio"),
        ("__RNvC5tokio3run", "tokio"),
        ("_R0NvC5tokio3run", "tokio"),
        ("_RNvCsabc_5__priv1f", "_priv"),  # "_" separates a name that starts with "_"
        ("_RNvCu5tokio3run", None),  # punycode identifier
        ("_RMs_NtCs1_4core3fmt", None),  # impl path: no plain crate root
        ("_RNvC9short", None),
        ("plain", None),
    ],
)
def test_rust_crate(name, crate):
    assert rust_crate(name) == crate


def test_rust_crate_rejects_non_strings_and_huge_names():
    assert rust_crate(None) is None  # type: ignore[arg-type]
    assert rust_crate("_RNvC5tokio" + "x" * MAX_SYMBOL_NAME) is None


def test_rust_std_crates():
    assert {"std", "core", "alloc", "compiler_builtins"} <= RUST_STD_CRATES
    assert "serde" not in RUST_STD_CRATES
