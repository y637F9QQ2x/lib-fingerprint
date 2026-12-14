"""Command-line scan of files outside Binary Ninja: ``python -m lib_fingerprint FILE...``.

The file is scanned as stored on disk (offsets are file offsets) with the
built-in signatures, optionally extended by a signature file. Symbols and
pre-1.18 Go build information (which needs virtual addresses) are only
available inside Binary Ninja.

With several files, the JSON formats (``json``, ``cyclonedx``, ``spdx``)
are written to standard output as one JSON array of documents (one per
file), so the output stays valid JSON; ``--output-dir`` writes one file per
input instead.

This module reads and writes files, so it lives outside the core (which
works on bytes only); it needs no Binary Ninja.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import stat
import sys
from collections.abc import Sequence
from datetime import datetime, timezone

from .core import __version__
from .core.errors import ParseError
from .core.models import MAX_TEXT_LENGTH, Report, clip_text, name_list
from .core.reporter import to_json, to_markdown, to_text
from .core.sbom import to_cyclonedx, to_spdx
from .core.scanner import ScanOptions, Scanner
from .core.sigfile import MAX_SIGNATURE_FILE_BYTES, parse_signature_file, signature_digest
from .core.signatures import SIGNATURES, merge_signatures, select_signatures

__all__ = ["main", "scan_file"]

CHUNK_SIZE = 64 << 20
CHUNK_OVERLAP = 1 << 20
#: Characters of a signature file path shown in a note.
MAX_SHOWN_PATH = 240
FORMATS = ("text", "markdown", "json", "cyclonedx", "spdx")
#: Formats whose documents are JSON (combined into an array for several files).
JSON_FORMATS = ("json", "cyclonedx", "spdx")
#: File name suffix per format for ``--output-dir``.
SUFFIXES = {
    "text": ".libs.txt",
    "markdown": ".libs.md",
    "json": ".libs.json",
    "cyclonedx": ".cdx.json",
    "spdx": ".spdx.json",
}
_RENDER = {
    "text": to_text,
    "markdown": to_markdown,
    "json": to_json,
    "cyclonedx": to_cyclonedx,
    "spdx": to_spdx,
}


def _file_format(head: bytes) -> str:
    if head.startswith(b"\x7fELF"):
        return "ELF"
    if head.startswith(b"MZ"):
        return "PE"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "Mach-O"
    if head[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        return "Mach-O universal"
    return ""


def scan_file(
    path: str,
    signatures: Sequence,
    options: ScanOptions,
    *,
    max_bytes: int = 512 << 20,
    notes: Sequence[str] = (),
) -> Report:
    """Scan the file at ``path`` (file offsets) and return the report."""
    scanner = Scanner(signatures, options, address_space="file")
    digest = hashlib.sha256()
    report_notes = list(notes)
    position = 0
    head = b""
    truncated = False
    # A FIFO or device (/dev/zero) would block the read or never reach the end of the file.
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise ParseError("not a regular file")
    with open(path, "rb") as handle:
        previous = b""  # the tail of the last chunk, scanned again so boundary strings are found
        while True:
            fresh = handle.read(CHUNK_SIZE)
            if not fresh:
                break
            digest.update(fresh)  # the whole file is hashed, even beyond the scan limit
            if not head:
                head = fresh[:16]
            if position < max_bytes:
                part = fresh[: max_bytes - position]
                truncated = truncated or len(part) < len(fresh)
                chunk = previous + part
                scanner.feed(chunk, position - len(previous), new_bytes=len(part))
                previous = chunk[-CHUNK_OVERLAP:]
            else:
                truncated = True
            position += len(fresh)
    if truncated:
        report_notes.append(f"Only the first {max_bytes >> 20} MiB were scanned.")
    if scanner.go_pointer_headers():
        report_notes.append(
            "Go build information in the pre-1.18 pointer format needs virtual addresses; open the file in "
            "Binary Ninja to read the toolchain version."
        )
    return Report(
        matches=tuple(scanner.results()),
        source=os.path.basename(path),
        address_space="file",
        notes=tuple(report_notes),
        stats=scanner.stats,
        sha256=digest.hexdigest(),
        file_format=_file_format(head),
        tool_version=__version__,
        signature_digest=signature_digest(signatures),
        created=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        settings=(
            ("min confidence", f"{options.min_confidence:.2f}"),
            ("strings needed", str(options.min_string_hits)),
            ("constants alone", "on" if options.constants_alone else "off"),
            ("data", "raw"),
            ("limit", f"{max_bytes >> 20} MiB"),
        ),
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m lib_fingerprint",
        description="Detect statically linked libraries and their versions in files.",
    )
    parser.add_argument("files", nargs="+", help="files to scan")
    parser.add_argument("-f", "--format", choices=FORMATS, default="text", help="output format (default: text)")
    parser.add_argument("-o", "--output", help="write to this file instead of standard output (one input file only)")
    parser.add_argument("--output-dir", metavar="DIR",
                        help="write one report per input file into DIR (<name> plus a suffix such as .cdx.json)")
    parser.add_argument("-s", "--signatures", help="custom signature file (lib-fingerprint-signatures JSON)")
    parser.add_argument("-d", "--disable", action="append", default=[], metavar="NAME",
                        help="skip a built-in signature or 'category:<name>' (repeatable)")
    parser.add_argument("--min-confidence", type=float, default=0.3, help="minimum confidence (default: 0.3)")
    parser.add_argument("--min-strings", type=int, default=2, help="strings needed without a version (default: 2)")
    parser.add_argument("--constants-alone", action="store_true", help="also report constant-only matches")
    parser.add_argument("--no-wide", action="store_true", help="do not search UTF-16LE text")
    parser.add_argument("--max-mib", type=int, default=512, help="scan at most this many MiB per file (default: 512)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point; returns the process exit status (0 ok, 1 scan error, 2 usage error)."""
    parser = _parser()
    args = parser.parse_args(argv)
    if args.output and len(args.files) != 1:
        parser.error("--output needs exactly one input file")
    if args.output and args.output_dir:
        parser.error("--output and --output-dir cannot be combined")
    if args.output_dir and not os.path.isdir(args.output_dir):
        parser.error(f"--output-dir {args.output_dir!r} is not a directory")
    if not 1 <= args.max_mib <= 16384:
        parser.error("--max-mib must be between 1 and 16384")
    try:
        options = ScanOptions(
            min_confidence=args.min_confidence,
            min_string_hits=args.min_strings,
            constants_alone=args.constants_alone,
            encodings=("ascii",) if args.no_wide else ("ascii", "utf16le"),
            symbol_modules=False,
        )
    except ParseError as exc:
        parser.error(str(exc))
    signatures = SIGNATURES
    notes: list[str] = []
    disabled = list(args.disable)
    if args.signatures:
        try:
            info = os.stat(args.signatures)
            # A FIFO or device would block the read forever.
            if not stat.S_ISREG(info.st_mode):
                raise ParseError("not a regular file")
            if info.st_size > MAX_SIGNATURE_FILE_BYTES:
                raise ParseError(f"the file is larger than {MAX_SIGNATURE_FILE_BYTES} bytes")
            with open(args.signatures, "rb") as handle:
                custom, file_disabled = parse_signature_file(handle.read(MAX_SIGNATURE_FILE_BYTES + 1))
        except (OSError, ParseError) as exc:
            print(f"error: custom signatures from {args.signatures} were not loaded: {exc}", file=sys.stderr)
            return 1
        signatures = merge_signatures(signatures, custom)
        disabled.extend(file_disabled)
        notes.append(f"Loaded {len(custom)} custom signature(s) from {clip_text(args.signatures, MAX_SHOWN_PATH)}.")
    signatures, unknown = select_signatures(signatures, disabled)
    if unknown:
        notes.append("Unknown names in the disabled list: " + name_list(unknown) + ".")
    if disabled:
        notes.append(f"Disabled: {name_list(disabled)}.")
    # Every note must fit a report.
    notes = [clip_text(note, MAX_TEXT_LENGTH) for note in notes]
    status = 0
    combine = args.format in JSON_FORMATS and len(args.files) > 1 and not args.output_dir
    documents: list[str] = []
    written: set[str] = set()
    for path in args.files:
        try:
            report = scan_file(path, signatures, options, max_bytes=args.max_mib << 20, notes=notes)
        except OSError as exc:
            print(f"error: {path}: {exc.strerror or exc}", file=sys.stderr)
            status = 1
            continue
        except ParseError as exc:
            print(f"error: {path}: {exc}", file=sys.stderr)
            status = 1
            continue
        text = _RENDER[args.format](report)
        target = args.output
        if args.output_dir:
            target = _unique_path(args.output_dir, os.path.basename(path) + SUFFIXES[args.format], written)
        if target:
            try:
                with open(target, "w", encoding="utf-8", newline="") as handle:
                    handle.write(text)
            except OSError as exc:
                print(f"error: {target}: {exc.strerror or exc}", file=sys.stderr)
                status = 1
        elif combine:
            documents.append(text)
        else:
            sys.stdout.write(text)
    if combine:
        sys.stdout.write(_json_array(documents))
    return status


def _unique_path(directory: str, name: str, written: set[str]) -> str:
    """``directory/name``, numbered (``stem-2.suffix``...) when an earlier input of this run already used it.

    Names that differ only in case count as the same on every system, since
    the default macOS and Windows file systems do not tell them apart.
    """
    path = os.path.join(directory, name)
    stem, dot, suffix = name.partition(".")
    number = 2
    while os.path.normcase(path).casefold() in written:
        path = os.path.join(directory, f"{stem}-{number}{dot}{suffix}")
        number += 1
    written.add(os.path.normcase(path).casefold())
    return path


def _json_array(documents: Sequence[str]) -> str:
    """One JSON array holding the JSON ``documents`` (each a complete document), indented like them."""
    if not documents:
        return "[]\n"
    items = ["  " + document.rstrip("\n").replace("\n", "\n  ") for document in documents]
    return "[\n" + ",\n".join(items) + "\n]\n"

