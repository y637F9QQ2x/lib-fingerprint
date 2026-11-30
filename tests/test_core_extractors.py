from __future__ import annotations

import dataclasses

import pytest

from lib_fingerprint.core import extractors
from lib_fingerprint.core.byteio import encode_uvarint
from lib_fingerprint.core.errors import ParseError
from lib_fingerprint.core.extractors import (
    GO_BUILDINFO_MAGIC,
    GO_HEADER_SIZE,
    MAX_GO_LINE,
    MAX_GO_LINES,
    MAX_GO_MODULES,
    MAX_GO_SETTINGS,
    MAX_GO_STRING,
    GoBuildInfo,
    GoModule,
    RustCrate,
    build_go_buildinfo,
    find_go_buildinfo,
    find_rust_crates,
    format_modinfo,
    parse_go_buildinfo,
    parse_modinfo,
)

# Module information in the shape ``go version -m`` prints for a real module build.
REAL_MODINFO = (
    "path\tgithub.com/example/tool\n"
    "mod\tgithub.com/example/tool\tv1.4.2\th1:abc=\n"
    "dep\tgolang.org/x/sys\tv0.15.0\th1:def=\n"
    "dep\tgithub.com/old/thing\tv1.0.0\n"
    "=>\tgithub.com/fork/thing\tv1.0.1\th1:ghi=\n"
    "dep\tgopkg.in/yaml.v3\tv3.0.1\th1:jkl=\n"
    "build\t-compiler=gc\n"
    "build\tCGO_ENABLED=1\n"
    "build\tGOARCH=amd64\n"
    "build\t-ldflags=-s -w -X main.v=1\n"
)


def header(pointer_size=8, flags=extractors.GO_FLAG_INLINE):
    raw = GO_BUILDINFO_MAGIC + bytes([pointer_size, flags])
    return raw + bytes(GO_HEADER_SIZE - len(raw))


def wrapped(text: str) -> bytes:
    return extractors._MODINFO_START + text.encode("utf-8") + extractors._MODINFO_END


# ------------------------------------------------------------------ parse_modinfo


def test_parse_modinfo_real_module_build():
    main, deps, settings = parse_modinfo(wrapped(REAL_MODINFO))
    assert main == GoModule("github.com/example/tool", "v1.4.2", "v1.4.2", "main", "", "h1:abc=")
    assert deps == (
        GoModule("golang.org/x/sys", "v0.15.0", "v0.15.0", "dep", "", "h1:def="),
        # The checksum of a replaced module is the replacement's.
        GoModule("github.com/old/thing", "v1.0.1", "v1.0.1", "dep", "github.com/fork/thing v1.0.1", "h1:ghi="),
        GoModule("gopkg.in/yaml.v3", "v3.0.1", "v3.0.1", "dep", "", "h1:jkl="),
    )
    assert settings == (
        ("-compiler", "gc"),
        ("CGO_ENABLED", "1"),
        ("GOARCH", "amd64"),
        ("-ldflags", "-s -w -X main.v=1"),
    )


def test_parse_modinfo_accepts_unwrapped_text():
    assert parse_modinfo(REAL_MODINFO.encode()) == parse_modinfo(wrapped(REAL_MODINFO))


def test_parse_modinfo_devel_main_has_no_version():
    main, deps, settings = parse_modinfo(b"path\tcmd/app\nmod\tcmd/app\t(devel)\t\n")
    assert main == GoModule("cmd/app", None, "(devel)", "main")
    assert deps == () and settings == ()


def test_parse_modinfo_path_only_gives_unversioned_main():
    # Programs built outside a module (go build file.go) only have a path line.
    main, deps, settings = parse_modinfo(b"path\tcommand-line-arguments\nbuild\tGOOS=linux\n")
    assert main == GoModule("command-line-arguments", None, "", "main")
    assert deps == ()
    assert settings == (("GOOS", "linux"),)


def test_parse_modinfo_empty_and_unknown_lines():
    assert parse_modinfo(b"") == (None, (), ())
    assert parse_modinfo(b"\n\n\nfoo\tbar\nunknown\n") == (None, (), ())


def test_parse_modinfo_ignores_short_or_empty_fields():
    text = (
        "path\n"  # no value
        "mod\t\tv1.0.0\n"  # empty main path
        "mod\tonly/two\n"  # no version field
        "dep\t\tv1.0.0\n"  # empty dep path
        "dep\tonly/two\n"  # no version field
        "build\n"  # no setting
    )
    assert parse_modinfo(text.encode()) == (None, (), ())


def test_parse_modinfo_replacement_of_main_module():
    main, deps, _ = parse_modinfo(b"mod\texample.com/m\tv0.1.0\n=>\t../local\t\n")
    assert main == GoModule("example.com/m", None, "", "main", "../local")
    assert deps == ()


def test_parse_modinfo_replacement_with_only_a_path():
    _, deps, _ = parse_modinfo(b"dep\tx.org/a\tv1.2.3\n=>\t./vendor/a\n")
    assert deps == (GoModule("x.org/a", None, "", "dep", "./vendor/a"),)


def test_parse_modinfo_replacement_without_target_is_ignored():
    dep = GoModule("x.org/a", "v1.2.3", "v1.2.3", "dep")
    # No preceding mod/dep line.
    assert parse_modinfo(b"=>\tother\tv9.9.9\n") == (None, (), ())
    # Empty replacement path does not apply and does not reset the target ...
    _, deps, _ = parse_modinfo(b"dep\tx.org/a\tv1.2.3\n=>\t\tv9.9.9\n")
    assert deps == (dep,)
    # ... but a second replacement after an applied one is ignored.
    _, deps, _ = parse_modinfo(b"dep\tx.org/a\tv1.2.3\n=>\tfirst\tv2.0.0\n=>\tsecond\tv3.0.0\n")
    assert deps == (GoModule("x.org/a", "v2.0.0", "v2.0.0", "dep", "first v2.0.0"),)


def test_parse_modinfo_replacement_after_build_line_still_targets_last_module():
    # ``last_kind`` is only changed by mod/dep/=> lines, so a build line between
    # a dep and its replacement does not detach them.
    _, deps, _ = parse_modinfo(b"dep\tx.org/a\tv1.2.3\nbuild\tk=v\n=>\tlate\tv2.0.0\n")
    assert deps == (GoModule("x.org/a", "v2.0.0", "v2.0.0", "dep", "late v2.0.0"),)


def test_parse_modinfo_settings_without_equals_and_cap():
    _, _, settings = parse_modinfo(b"build\tflagonly\nbuild\tk=a=b\n")
    assert settings == (("flagonly", ""), ("k", "a=b"))
    text = "".join(f"build\tk{i}=v{i}\n" for i in range(MAX_GO_SETTINGS + 10))
    _, _, settings = parse_modinfo(text.encode())
    assert len(settings) == MAX_GO_SETTINGS
    assert settings[0] == ("k0", "v0") and settings[-1] == (f"k{MAX_GO_SETTINGS - 1}", f"v{MAX_GO_SETTINGS - 1}")


def test_parse_modinfo_skips_overlong_lines():
    prefix, suffix = "dep\t", "\tv1.0.0"
    fits = prefix + "a" * (MAX_GO_LINE - len(prefix) - len(suffix)) + suffix
    too_long = prefix + "b" * (MAX_GO_LINE + 1 - len(prefix) - len(suffix)) + suffix
    assert len(fits) == MAX_GO_LINE and len(too_long) == MAX_GO_LINE + 1
    _, deps, _ = parse_modinfo((fits + "\n" + too_long + "\n").encode())
    assert [dep.path[0] for dep in deps] == ["a"]


def test_parse_modinfo_line_count_limit():
    assert parse_modinfo(b"\n" * (MAX_GO_LINES - 1)) == (None, (), ())
    with pytest.raises(ParseError, match="lines"):
        parse_modinfo(b"\n" * MAX_GO_LINES)


def test_parse_modinfo_module_count_limit():
    ok = "".join(f"dep\tm/{i}\tv1.0.{i}\n" for i in range(MAX_GO_MODULES))
    _, deps, _ = parse_modinfo(ok.encode())
    assert len(deps) == MAX_GO_MODULES
    assert deps[-1] == GoModule(f"m/{MAX_GO_MODULES - 1}", f"v1.0.{MAX_GO_MODULES - 1}", f"v1.0.{MAX_GO_MODULES - 1}", "dep")
    with pytest.raises(ParseError, match="Go modules"):
        parse_modinfo((ok + "dep\tone/more\tv1.0.0\n").encode())


def test_parse_modinfo_size_limit():
    # A single line longer than MAX_GO_LINE is skipped, so the limit itself parses.
    assert parse_modinfo(b"x" * MAX_GO_STRING) == (None, (), ())
    with pytest.raises(ParseError, match="too large"):
        parse_modinfo(b"x" * (MAX_GO_STRING + 1))


def test_parse_modinfo_known_sentinels_are_stripped():
    assert parse_modinfo(wrapped("\n")) == (None, (), ())
    # Just the two sentinels: empty module information.
    assert parse_modinfo(extractors._MODINFO_START + extractors._MODINFO_END) == (None, (), ())
    # Known sentinels are recognised even without a trailing newline.
    assert parse_modinfo(wrapped("path\tx/y"))[0] == GoModule("x/y", None, "", "main")


def test_parse_modinfo_plain_text_with_15_char_last_line_is_kept():
    # Regression: a newline 17 bytes from the end used to be taken as a
    # sentinel frame, cutting 16 bytes off both ends of plain text.
    text = b"path\ta/b\nmod\ta/b\tv1.0.0\t\nbuild\t-tags=dev\n"
    assert text[-17] == 0x0A
    main, _, settings = parse_modinfo(text)
    assert main == GoModule("a/b", "v1.0.0", "v1.0.0", "main")
    assert settings == (("-tags", "dev"),)


def test_parse_modinfo_unknown_binary_frames_use_go_heuristic():
    frame = b"\xfe" * 16
    assert parse_modinfo(frame + b"path\tq/r\n" + frame)[0] == GoModule("q/r", None, "", "main")
    # Without the newline in front of the end frame the bytes are not stripped.
    with pytest.raises(ParseError, match="module information is not valid UTF-8"):
        parse_modinfo(frame + b"path\tq/r" + frame)
    # Too short to hold two frames and a newline.
    with pytest.raises(ParseError, match="not valid UTF-8"):
        parse_modinfo(b"\xfe" * 15 + b"\n" + b"\xfe" * 16)


def test_parse_modinfo_rejects_invalid_utf8():
    with pytest.raises(ParseError, match="UTF-8"):
        parse_modinfo(b"path\t\xc3\x28\n")


# ------------------------------------------------------------------ format_modinfo / build_go_buildinfo


def test_format_modinfo_layout():
    text = format_modinfo("example.com/app", "v1.2.3", [("golang.org/x/net", "v0.20.0")], [("GOOS", "linux")])
    assert text == (
        "path\texample.com/app\n"
        "mod\texample.com/app\tv1.2.3\t\n"
        "dep\tgolang.org/x/net\tv0.20.0\th1:\n"
        "build\tGOOS=linux\n"
    )
    assert format_modinfo("m") == "path\tm\nmod\tm\t(devel)\t\n"


def test_build_go_buildinfo_header_layout():
    blob = build_go_buildinfo("go1.21.5", "", pointer_size=4, big_endian=True)
    assert blob[: len(GO_BUILDINFO_MAGIC)] == GO_BUILDINFO_MAGIC
    assert blob[14] == 4
    assert blob[15] == extractors.GO_FLAG_INLINE | extractors.GO_FLAG_BIG_ENDIAN
    assert blob[16:GO_HEADER_SIZE] == bytes(GO_HEADER_SIZE - 16)
    # Empty module information is never wrapped in sentinels.
    assert blob[GO_HEADER_SIZE:] == b"\x08go1.21.5\x00"
    little = build_go_buildinfo("go1.21.5", "")
    assert little[14] == 8 and little[15] == extractors.GO_FLAG_INLINE


def test_build_go_buildinfo_wrap_option():
    mod = format_modinfo("a/b")
    wrapped_blob = build_go_buildinfo("go1.22.0", mod)
    plain_blob = build_go_buildinfo("go1.22.0", mod, wrap=False)
    assert wrapped_blob.endswith(wrapped(mod))
    assert plain_blob.endswith(encode_uvarint(len(mod)) + mod.encode())
    assert len(wrapped_blob) == len(plain_blob) + 32
    assert parse_go_buildinfo(wrapped_blob).main == parse_go_buildinfo(plain_blob).main


def test_build_go_buildinfo_unwrapped_round_trip_keeps_short_last_line():
    mod = format_modinfo("a/b", "v1.0.0", [("c/d", "v0.1.0")], [("GOOS", "linux"), ("-tags", "dev")])
    assert mod.encode()[-17] == 0x0A  # the shape the old newline-only check mistook for a frame
    info = parse_go_buildinfo(build_go_buildinfo("go1.22.0", mod, wrap=False))
    assert info.main == GoModule("a/b", "v1.0.0", "v1.0.0", "main")
    assert info.deps == (GoModule("c/d", "v0.1.0", "v0.1.0", "dep", "", "h1:"),)
    assert info.settings == (("GOOS", "linux"), ("-tags", "dev"))


@pytest.mark.parametrize("pointer_size", [0, 2, 16, -8])
def test_build_go_buildinfo_rejects_pointer_size(pointer_size):
    with pytest.raises(ParseError, match="pointer size"):
        build_go_buildinfo("go1.21.0", "", pointer_size=pointer_size)


# ------------------------------------------------------------------ parse_go_buildinfo


@pytest.mark.parametrize("pointer_size", [4, 8])
@pytest.mark.parametrize("big_endian", [False, True])
def test_parse_go_buildinfo_round_trip(pointer_size, big_endian):
    blob = build_go_buildinfo("go1.21.5", REAL_MODINFO, pointer_size=pointer_size, big_endian=big_endian)
    info = parse_go_buildinfo(blob)
    assert info == GoBuildInfo(
        offset=0,
        length=len(blob),
        go_version="1.21.5",
        raw_go_version="go1.21.5",
        main=GoModule("github.com/example/tool", "v1.4.2", "v1.4.2", "main", "", "h1:abc="),
        deps=parse_modinfo(REAL_MODINFO.encode())[1],
        settings=parse_modinfo(REAL_MODINFO.encode())[2],
        modinfo_offset=GO_HEADER_SIZE + 1 + len("go1.21.5") + len(encode_uvarint(len(REAL_MODINFO) + 32)),
        source="inline",
    )
    assert len(info.deps) == 3 and len(info.settings) == 4


def test_parse_go_buildinfo_at_offset_ignores_trailing_bytes():
    blob = build_go_buildinfo("go1.20.14", format_modinfo("x.io/y", "v0.0.1"))
    data = b"\x00" * 100 + blob + b"trailing junk \xff"
    info = parse_go_buildinfo(data, 100)
    assert info.offset == 100 and info.length == len(blob)
    assert info.main == GoModule("x.io/y", "v0.0.1", "v0.0.1", "main")


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("go1.21.5", "1.21.5"),
        ("go1.22rc1", "1.22rc1"),
        ("go1.20.1 X:boringcrypto", "1.20.1"),
        ("devel go1.23-abcdef Tue", "1.23-devel+abcdef"),
        ("devel go1.24", "1.24-devel"),
        ("devel +b7a85e0003 Thu May 4 2023", "devel+b7a85e0003"),
        ("devel", None),
        ("devel something", None),
        ("   ", None),
        ("go", None),
        ("", None),
        ("gox.y", None),
    ],
)
def test_parse_go_buildinfo_go_version(raw, expected):
    info = parse_go_buildinfo(build_go_buildinfo(raw, ""))
    assert info.raw_go_version == raw
    assert info.go_version == expected
    assert info.main is None and info.deps == () and info.settings == ()


def test_parse_go_buildinfo_missing_magic():
    blob = build_go_buildinfo("go1.21.0", "")
    with pytest.raises(ParseError, match="no Go build info magic at offset 1"):
        parse_go_buildinfo(b"\x00" + blob[1:], 1)
    with pytest.raises(ParseError, match="magic"):
        parse_go_buildinfo(b"\x00" + blob, 0)


@pytest.mark.parametrize("offset", [-1, 10_000, 1.5])
def test_parse_go_buildinfo_bad_offset(offset):
    with pytest.raises(ParseError):
        parse_go_buildinfo(build_go_buildinfo("go1.21.0", ""), offset)


def test_parse_go_buildinfo_invalid_pointer_size():
    with pytest.raises(ParseError, match="invalid pointer size 2"):
        parse_go_buildinfo(header(pointer_size=2) + b"\x00\x00")


def test_parse_go_buildinfo_old_pointer_format():
    with pytest.raises(ParseError, match="pre-1.18"):
        parse_go_buildinfo(header(flags=extractors.GO_FLAG_BIG_ENDIAN) + b"\x00" * 16)


@pytest.mark.parametrize("cut", [len(GO_BUILDINFO_MAGIC), len(GO_BUILDINFO_MAGIC) + 1, GO_HEADER_SIZE - 1, GO_HEADER_SIZE])
def test_parse_go_buildinfo_truncated_header(cut):
    blob = build_go_buildinfo("go1.21.0", format_modinfo("a/b"))
    with pytest.raises(ParseError):
        parse_go_buildinfo(blob[:cut])


def test_parse_go_buildinfo_truncated_strings():
    blob = build_go_buildinfo("go1.21.0", format_modinfo("a/b"))
    # Every cut that removes part of the version or module strings fails cleanly.
    for cut in range(GO_HEADER_SIZE + 1, len(blob)):
        with pytest.raises(ParseError):
            parse_go_buildinfo(blob[:cut])
    assert parse_go_buildinfo(blob).length == len(blob)


def test_parse_go_buildinfo_string_length_limits():
    with pytest.raises(ParseError, match="Go version length"):
        parse_go_buildinfo(header() + encode_uvarint(MAX_GO_STRING + 1))
    with pytest.raises(ParseError, match="module information length"):
        parse_go_buildinfo(header() + b"\x02go" + encode_uvarint(MAX_GO_STRING + 1))
    # A varint that overflows 64 bits is a parse error too.
    with pytest.raises(ParseError, match="overflows"):
        parse_go_buildinfo(header() + bytes.fromhex("ffffffffffffffffff02"))


def test_parse_go_buildinfo_non_utf8_version_and_modinfo():
    with pytest.raises(ParseError, match="Go version is not valid UTF-8"):
        parse_go_buildinfo(header() + b"\x02\xff\xfe\x00")
    with pytest.raises(ParseError, match="module information is not valid UTF-8"):
        parse_go_buildinfo(header() + b"\x02go\x03\xff\xfe\xfd")


# ------------------------------------------------------------------ find_go_buildinfo


def test_find_go_buildinfo_multiple_blobs_and_rejects():
    first = build_go_buildinfo("go1.21.5", format_modinfo("a.io/one", "v1.0.0"))
    second = build_go_buildinfo("go1.22.1", format_modinfo("b.io/two", "v2.0.0", [("c.io/dep", "v0.3.0")]))
    broken = GO_BUILDINFO_MAGIC + b"\x08\x00" + bytes(16)  # pre-1.18 pointer format
    data = b"\x90" * 64 + first + b"\xcc" * 7 + broken + b"\x00" * 3 + second + GO_BUILDINFO_MAGIC
    base = 0x140000000
    blobs, rejected = find_go_buildinfo(data, base=base)
    assert rejected == 2  # the old-format header and the truncated trailing magic
    assert [blob.offset for blob in blobs] == [base + 64, base + data.index(second)]
    local = parse_go_buildinfo(data, 64)
    assert blobs[0] == dataclasses.replace(local, offset=base + 64, modinfo_offset=base + local.modinfo_offset)
    assert blobs[1].go_version == "1.22.1"
    assert blobs[1].deps == (GoModule("c.io/dep", "v0.3.0", "v0.3.0", "dep", "", "h1:"),)
    assert blobs[1].length == len(second)


def test_find_go_buildinfo_nothing_found():
    assert find_go_buildinfo(b"") == ([], 0)
    assert find_go_buildinfo(b"\xff Go buildinf" + b"\x00" * 64) == ([], 0)


def test_find_go_buildinfo_limit_counts_found_and_rejected():
    blob = build_go_buildinfo("go1.21.0", "")
    data = GO_BUILDINFO_MAGIC + b"\x09\x02" + blob + blob + blob
    blobs, rejected = find_go_buildinfo(data, limit=2)
    assert (len(blobs), rejected) == (1, 1)
    blobs, rejected = find_go_buildinfo(data, limit=3)
    assert (len(blobs), rejected) == (2, 1)
    assert find_go_buildinfo(data, limit=0) == ([], 0)
    blobs, rejected = find_go_buildinfo(data)
    assert (len(blobs), rejected) == (3, 1)


# ------------------------------------------------------------------ find_rust_crates

UNIX_PATH = b"/home/u/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.197/src/de.rs"
WIN_PATH = b"C:\\Users\\u\\.cargo\\registry\\src\\index.crates.io-6f17d22bba15001f\\proc-macro2-1.0.78\\src\\lib.rs"


def test_find_rust_crates_unix_path():
    data = b"\x00panicked at " + UNIX_PATH + b":12:5\x00"
    crates, truncated = find_rust_crates(data, base=0x1000)
    start = data.index(b"registry")
    matched = b"registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.197/"
    assert truncated is False
    assert crates == [
        RustCrate(
            name="serde",
            version="1.0.197",
            offset=0x1000 + start,
            length=len(matched),
            path_text=matched.decode(),
            count=1,
        )
    ]


def test_find_rust_crates_windows_path_and_hyphenated_name():
    crates, _ = find_rust_crates(WIN_PATH)
    assert [(c.name, c.version) for c in crates] == [("proc-macro2", "1.0.78")]
    # The path is shown as stored: Windows backslashes are not doubled.
    assert crates[0].path_text == "registry\\src\\index.crates.io-6f17d22bba15001f\\proc-macro2-1.0.78\\"
    assert crates[0].offset == WIN_PATH.index(b"registry")


def test_find_rust_crates_prerelease_and_old_index_name():
    data = (
        b"registry/src/github.com-1ecc6299db9ec823/tokio-1.36.0-rc.1/src/lib.rs\x00"
        b"registry/src/index.crates.io-abc/serde_json-1.0.114/src/de.rs"
    )
    crates, _ = find_rust_crates(data)
    assert [(c.name, c.version) for c in crates] == [("tokio", "1.36.0-rc.1"), ("serde_json", "1.0.114")]


def test_find_rust_crates_dedupes_and_counts_in_offset_order():
    a = b"registry/src/idx/aaa-1.0.0/src/a.rs\x00"
    b = b"registry/src/idx/bbb-2.0.0/src/b.rs\x00"
    a2 = b"registry/src/idx/aaa-1.1.0/src/a.rs\x00"
    data = b + a + b + a2 + b
    crates, truncated = find_rust_crates(data)
    assert truncated is False
    assert [(c.name, c.version, c.count, c.offset) for c in crates] == [
        ("bbb", "2.0.0", 3, 0),
        ("aaa", "1.0.0", 1, len(b)),
        ("aaa", "1.1.0", 1, len(b) + len(a) + len(b)),
    ]


def test_find_rust_crates_skips_non_version_prerelease():
    # The prerelease group may end in '.', which normalize_version rejects.
    data = b"registry/src/idx/odd-1.0.0-rc./x\x00registry/src/idx/good-0.1.0/x"
    crates, _ = find_rust_crates(data)
    assert [(c.name, c.version) for c in crates] == [("good", "0.1.0")]


@pytest.mark.parametrize(
    "path",
    [
        b"registry/src/idx/serde/src/de.rs",  # no version
        b"registry/src/idx/serde-1.0/src/de.rs",  # two components
        b"registry/src/idx/serde-123456.0.0/src/de.rs",  # component too long
        b"registry/src/serde-1.0.0/src/de.rs",  # no index directory
        b"registry/src/" + b"i" * 97 + b"/serde-1.0.0/x",  # index name too long
        b"registry/src/idx/" + b"n" * 65 + b"-1.0.0/x",  # crate name too long
        b"registry/src/idx/-bad-1.0.0/x",  # name cannot start with '-'
        b"registry/src/idx/serde-1.0.0",  # no trailing separator
        b"registry/src/id\xc3\xa9x/serde-1.0.0/x",  # non-ASCII index name
    ],
)
def test_find_rust_crates_rejects_non_registry_paths(path):
    assert find_rust_crates(path) == ([], False)


def test_find_rust_crates_accepts_longest_components():
    path = b"registry/src/" + b"i" * 96 + b"/" + b"n" * 64 + b"-99999.99999.99999-" + b"r" * 32 + b"/x"
    crates, _ = find_rust_crates(path)
    assert len(crates) == 1
    crate = crates[0]
    assert crate.name == "n" * 64 and crate.version == "99999.99999.99999-" + "r" * 32
    # The evidence text is capped at 200 input bytes.
    assert crate.length > 200
    assert crate.path_text == path[:200].decode() + "..."


def test_find_rust_crates_limit_truncates():
    one = b"registry/src/idx/one-1.0.0/\x00"
    two = b"registry/src/idx/two-1.0.0/\x00"
    three = b"registry/src/idx/three-1.0.0/\x00"
    crates, truncated = find_rust_crates(one + two + three, limit=2)
    assert truncated is True
    assert [c.name for c in crates] == ["one", "two"]
    crates, truncated = find_rust_crates(one + two + three, limit=3)
    assert truncated is False and len(crates) == 3
    assert find_rust_crates(one, limit=0) == ([], True)
    assert find_rust_crates(b"") == ([], False)
