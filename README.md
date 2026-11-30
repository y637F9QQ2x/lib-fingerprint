# Library Fingerprint

Detects statically linked libraries and their versions in the binary open in
Binary Ninja, from text, tables and names that those libraries compile into
the binary, and exports the result as a report or an SBOM.

## Features

- 122 built-in signatures (compression, crypto, network, text and parsing,
  databases, image, media, UI, system, embedded and language runtimes), for
  example zlib, zlib-ng, OpenSSL, Mbed TLS, libcurl, SQLite, libpng, FFmpeg,
  Qt, glibc, the Microsoft C runtime, FreeRTOS, Zephyr, U-Boot, Lua and CPython.
- Evidence of several kinds, combined into one confidence per library:
  - version banners (`OpenSSL 3.0.13 30 Jan 2024`, zlib's copyright line) and
    build identifiers. SQLite's source id (`2025-07-30 19:33:53 4d8adfb3...`)
    gives the release through a table of SQLite release check-ins (date and
    hash, 3.6.18 to 3.54.1), so a trunk or branch build compiled on a release
    day is not taken for that release and releases of the same day are told
    apart; a bare `3.x.y` string is only used when it agrees with the source
    id of the same build, so an application's own version (or its Windows
    version resource) is never taken for SQLite's. zlib-ng in zlib-compatible
    mode is reported with its own release (`2.2.4`), not with the zlib API
    version it implements (`1.3.1.zlib-ng`, shown as a detail);
  - the strings that version functions such as `ZSTD_versionString`,
    `LZ4_versionString`, `ares_version`, `nghttp2_version`,
    `hb_version_string`, `sqlite3_libversion` or libxml2's
    `xmlParserVersion` return, and the numbers that `BrotliDecoderVersion`,
    `WebPGetDecoderVersion` or `ZSTD_versionNumber` return, when the binary
    defines (exports or names) them: Binary Ninja follows the code references
    and constants of the function;
  - characteristic error-message strings, in ASCII and UTF-16LE (wide) text.
    Short, generic messages only count when they are a whole C string;
  - symbol names Binary Ninja knows (symbol tables, exports, PDB/DWARF,
    signature-library matches), such as `sqlite3_prepare_v2` or
    `inflateInit2_`. Imported symbols are ignored: they mean dynamic linking;
  - versions named by build paths: `/build/zlib-1.2.13/inflate.c`,
    `sqlite-autoconf-3420000`, vcpkg `buildtrees`, Conan and Nix store paths
    (directories of Cargo, Go, npm and Python packages are not mistaken for
    C libraries);
  - well-known lookup tables (CRC-32/CRC-64, DEFLATE code tables, AES S-box
    and T-table, SHA-2 round constants). Tables shared by many
    implementations only add confidence; they report a library on their own
    only with "Report constant-only matches", and then a table that several
    libraries share is reported once as an *unattributed implementation*.
- Forks and supersets are told apart: LuaJIT is not also reported as Lua,
  libjpeg-turbo not also as libjpeg, zlib-ng not as zlib, LibreSSL, BoringSSL
  and AWS-LC not also as OpenSSL (unless the other library shows a version of
  its own).
- Ports are told apart from C libraries: the Go module `gopkg.in/yaml.v3`
  (and `go.yaml.in/yaml/v3`, `sigs.k8s.io/yaml`, the Rust crate
  `unsafe-libyaml`...) reuses LibYAML's messages, so LibYAML is not reported
  when such a module or crate is in the binary; in any other Go or Rust binary
  a C library known only from such strings gets half the confidence and a note.
  Its own symbols or version keep it.
- Go: toolchain version, build settings (GOOS, `-ldflags`, `vcs.revision`...)
  and module dependencies with versions, replacements and checksums, for Go
  1.18+ (inline build information) and older releases (pointer format,
  resolved through the mapped view; the module list is also found without
  it). Modules are attributed to the build information (not to the second
  copy of the module text Go keeps), and every build setting is listed once.
  Development toolchains are reported as `1.23-devel+<commit>`. Without build
  information, module paths are derived from function names.
- Rust: crates and versions from Cargo registry paths (including SemVer build
  metadata such as `wasi-0.11.0+wasi-snapshot-preview1`), git checkouts
  (reported as `crate@<revision>`) and vendored crates, crates named by
  mangled symbols, and the toolchain commit from `/rustc/<commit>/` paths.
- ESP-IDF version from the application descriptor of ESP32 firmware.
- Reports list Go modules and Rust crates with their evidence, link every
  evidence address (click to navigate), record the file's SHA-256, format,
  architecture, the plugin version, the signature set and the settings used.
- Export as JSON, Markdown, CycloneDX 1.5 or SPDX 2.3 (with package URLs and,
  where known, CPEs for vulnerability scanners).
- Evidence tags (one undo step, no duplicates when tagging again), optionally
  also on the functions that reference the evidence, and a command that
  removes them all.
- Custom signatures from a JSON file: add, replace or disable built-in ones.
- A command-line scanner for files outside Binary Ninja.

## Usage

Commands are under the `Library Fingerprint` plugin menu:

| Command | What it does |
| --- | --- |
| `Scan binary` | Scan the binary (by default the loaded segments plus file data no segment maps) and show the report |
| `Scan selection` | Scan only the selected address range; the result is kept for this session only and never replaces the whole-binary report |
| `Show last report` | Show the stored report again; when there is both a whole-binary and a selection report, choose which one (the newer is offered first) |
| `Tag evidence from last report` | Tag every evidence location of the chosen report, and the functions that reference it, in one undo step |
| `Remove evidence tags` | Delete every `Library Fingerprint` tag in one undo step |
| `Export last report > JSON...` / `Markdown...` | Save the chosen report |
| `Export last report > CycloneDX SBOM...` / `SPDX SBOM...` | Save the detected components of the chosen report as an SBOM |
| `Export built-in signatures...` | Save the built-in signatures as a starting point for custom signatures |

Commands that need a report are disabled until a scan has stored one (the
check reads a small entry stored next to the report, never the report
itself). Only one scan runs per file at a time; cancel a running scan in the
status bar.

### Settings

Settings are in the `Library Fingerprint` group (`libfingerprint.*`):

| Setting | Default | Meaning |
| --- | --- | --- |
| Minimum confidence | 0.3 | Matches below it are hidden; the report says how many and which |
| Strings needed without a version | 2 | Distinct strings needed when no version string was found |
| Symbols needed without a version | 3 | Distinct matching symbols needed to report a library by its symbols alone |
| Report constant-only matches | off | Also report libraries seen only through lookup tables |
| Data to scan | `mapped+unmapped` | `mapped+unmapped`: segments by address, then unmapped file data (ELF `.comment`, PE overlays...) by file offset; `mapped`: segments only; `raw`: the file as stored on disk (file offsets) |
| Maximum data to scan (MiB) | 512 | Scanning stops there; the report says so. Zero-filled `.bss` does not count |
| Search UTF-16 text | on | Also search wide (UTF-16LE) strings and banners |
| Use symbol names | on | Use symbols as evidence; derive Go packages and Rust crates from names |
| Read versions from source paths | on | Versions from build paths |
| Custom signature file | none | JSON signature file (see below) |
| Disabled signatures | none | Names (`OpenSSL`) or categories (`category:crypto`) to skip |
| Decode Go build information | on | Go toolchain, settings and modules |
| Report Rust crates | on | Crates and the toolchain commit |
| Tag referencing functions | on | `Tag evidence` also tags referencing functions |
| Save results in the database | on | Keep the whole-binary report in the `.bndb` (selection scans are never saved) |

## Reading the report

- **Confidence** (0-1) combines the evidence like independent probabilities:
  a version banner, a build identifier or a source-path version counts 0.6,
  each distinct string 0.2, each matching symbol 0.2 and each lookup table
  0.1. Go modules from build information get a fixed 0.95, crates from Cargo
  source paths 0.90, and Go packages or Rust crates derived only from symbol
  names 0.70; these fixed values express how direct the source is, they are
  not measured.
- A **weak version** is version-like text (such as `8.45 2021-06-15` for
  PCRE) that only gives the version of a library detected by other evidence.
  For SQLite and zlib-ng it must also agree with the build identifier found;
  for Tcl it is the bare patch level (`8.6.15`) stored next to the
  `tcl_patchLevel` variable name.
- **Unknown version**: some libraries compile no version text or number at
  all (giflib, FreeType, Snappy, libdeflate, RE2, Crypto++, {fmt}, JSON
  libraries...), and others only a bare string or number that a version
  function returns (Zstandard, LZ4, Brotli, libwebp, c-ares, nghttp2,
  HarfBuzz, libxml2...); without that function's symbol (a stripped static
  build) such a value cannot be told apart from any other, so the version is
  left unknown rather than guessed.
- Text from the binary (build settings, paths, banners) is shown as stored;
  only control characters are replaced by `?`.
- **Offsets**: the header says whether offsets are virtual addresses or file
  offsets. Evidence from file data that no segment maps says
  `at file offset 0x...`; symbol evidence in a raw-file report says
  `at address 0x...`. In Binary Ninja every evidence address is a link; a file
  offset links to the address it is mapped to, if any.
- **Notes** in the header tell you what was not reported and why: candidates
  below the minimum confidence, signatures with too little evidence, libraries
  explained by a superset, scan limits, setting problems and whether a custom
  signature file was used.
- **Tags**: `Tag evidence` tags every library and Rust crate evidence location
  (at most 1000 tags per run). Go module entries are not tagged one by one:
  they all point at the build information, which the Go runtime entry tags.

## Custom signatures

`Export built-in signatures...` writes every built-in signature in this
format. Keep only the entries you change; set the file in the `Custom
signature file` setting. An entry with the name of a built-in signature
(case-insensitive) replaces it, `{"name": ..., "disabled": true}` switches one
off, every other entry is added.

```json
{
  "format": "lib-fingerprint-signatures",
  "format_version": 2,
  "signatures": [
    {
      "name": "examplelib",
      "category": "other",
      "confidence_weight": 1.0,
      "version_patterns": [
        {"regex": "examplelib v(\\d+\\.\\d+\\.\\d+)"},
        {"regex": "build id ([0-9a-f]{16})", "identifier": true, "label": "build id"},
        {"regex": "(?<![\\w.])(\\d+\\.\\d+\\.\\d+)\\x00", "near": "examplelib", "distance": 512,
         "weak": true, "encodings": ["ascii"]}
      ],
      "error_strings": [
        "examplelib: out of memory",
        {"text": "bad header", "terminated": true},
        {"text": "examplelib (c) Example Corp", "weight": 2}
      ],
      "constants": [{"hex": "00112233445566778899aabbccddeeff", "label": "example table"}],
      "symbols": ["examplelib_init"],
      "symbol_prefixes": ["exlib_"],
      "path_names": ["examplelib"],
      "supersedes": ["oldlib"],
      "encodings": ["ascii", "utf16le"],
      "min_string_hits": 2,
      "version_symbols": ["examplelib_version"],
      "ported_by": ["github.com/example/goexamplelib"],
      "purl": "pkg:generic/examplelib@{version}",
      "cpe": "cpe:2.3:a:example:examplelib:{version}:*:*:*:*:*:*:*"
    },
    {"name": "OpenSSL", "disabled": true}
  ]
}
```

Rules (a file that breaks one is not loaded, and the report and a message
box say why):

- `name`: 1-80 printable ASCII characters. `category`: one of `compression`,
  `crypto`, `network`, `text`, `database`, `image`, `media`, `ui`, `runtime`,
  `system`, `other`. `confidence_weight`: in (0, 1], scales the confidence.
- Every signature needs a non-weak version pattern, two error strings,
  symbols, symbol prefixes, path names, version symbols or an extractor.
- `version_patterns`: `regex` (a checked subset: no backreferences, inline
  flags or nested unbounded repeats; at most 512 characters), `group`
  (default 1) or `template` (`"{1}.{2}.{3}"`), `anchor` (literal text of the
  regex, 2-64 characters; by default the regex's literal prefix), `weak`
  (only supplies a version), `identifier` (strong evidence reported as a
  detail, not as the version) with an optional `label` (its name in the
  report), `near` with `distance` (1-4096: evaluate the regex only within
  that many bytes of the literal text `near`, which the match need not
  contain) and `encodings` (restrict the pattern to some of the signature's
  encodings).
- `error_strings`: 6-512 printable ASCII characters (tab and newlines allowed)
  with at least 4 visible ones, none contained in another; an object form adds
  `terminated` (must be followed by a NUL) and `weight` (0-4, counts like that
  many strings).
- `constants`: `hex` of 8-4096 bytes with at least 4 distinct byte values,
  optional `label` and `weight`.
- `symbols` (exact names) and `symbol_prefixes`: 3-128 characters without
  spaces. `path_names`: lower-case directory names (`openssl` matches
  `openssl-3.0.8/`). `supersedes`: names of signatures this library contains.
  `encodings`: `ascii`, `utf16le`, `utf16be`. `min_string_hits`: 0 (use the
  setting) to 64. `purl`/`cpe`: SBOM templates with `{version}`.
- `version_symbols`: functions that return the version string (or data
  symbols that hold it, or point to it); `packed_version_symbols` the same
  for a packed number such as `"21304"` (2.13.4); `numeric_version_symbols`
  functions that return a number, with `numeric_version_format` `decimal`
  (MAJOR*10000+MINOR*100+PATCH), `bytes` (MAJOR<<16 | MINOR<<8 | PATCH) or
  `brotli` (MAJOR<<24 | MINOR<<12 | PATCH). Used inside Binary Ninja when the
  binary defines the symbol.
- `ported_by`: Go module paths and Rust crate names of ports that reuse the
  library's strings; up to 32.
- Unknown keys are rejected, so a typo cannot silently disable evidence.

## Scripting and command line

From the Binary Ninja Python console:

```python
import sys
# The plugin is loaded under its folder name; find its adapter module.
bn_adapter = next(m for n, m in list(sys.modules.items()) if n.endswith("lib_fingerprint.bn_adapter"))
config, problems = bn_adapter.read_config(bv)
sigs = bn_adapter.load_signatures(config.custom_signatures, config.disabled)
outcome = bn_adapter.scan_view(bv, sigs.signatures, config)
for match in outcome.report.matches:
    print(match.lib, match.version, match.confidence)
```

`scan_range(bv, start, length, ...)` scans an address range the same way.
The core needs no Binary Ninja and scans files on disk (file offsets; symbols
and pre-1.18 Go pointers need Binary Ninja):

```
python -m lib_fingerprint.core FILE... [-f text|markdown|json|cyclonedx|spdx] [-o OUT | --output-dir DIR]
       [-s SIGNATURES.json] [-d NAME|category:NAME] [--min-confidence 0.3] [--no-wide]
```

With several files, `json`, `cyclonedx` and `spdx` output is one JSON array
with a document per file; `--output-dir` writes one file per input instead
(`<name>.libs.json`, `.cdx.json`, `.spdx.json`, `.libs.md`, `.libs.txt`).
Run it from the directory that contains the `lib_fingerprint` package.

## Development

The core (`lib_fingerprint/core/`) uses only the Python standard library.
Tests run against a fake `binaryninja` module, so Binary Ninja is not needed:

```
python -m pytest tests/
```

## License

MIT License, Copyright (c) 2026 Kazuma Matsumoto. See `LICENSE`.
