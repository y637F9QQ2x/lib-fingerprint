"""Binary Ninja adapter: feeds view data and symbols to the core scanner and applies results back.

Everything that touches the Binary Ninja API lives here (and in
:mod:`.plugin`); the core never imports ``binaryninja``.

Scripting entry points (also usable from the Python console). Binary Ninja
loads the plugin under the name of its folder, so look the module up instead
of importing it by a fixed name::

    import sys
    bn_adapter = next(m for n, m in list(sys.modules.items()) if n.endswith("lib_fingerprint.bn_adapter"))
    config, problems = bn_adapter.read_config(bv)
    sigs = bn_adapter.load_signatures(config.custom_signatures, config.disabled)
    outcome = bn_adapter.scan_view(bv, sigs.signatures, config)
    print(outcome.report.matches)
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

import binaryninja as bn

from .core import __version__
from .core.config import SETTINGS, RunConfig, config_from_values, settings_summary
from .core.errors import NewerFormatError, ParseError
from .core.models import MAX_NOTES, MAX_TEXT_LENGTH, LibMatch, LibSignature, Report, clip_text, name_list
from .core.reporter import MAX_REPORT_BYTES, from_json, to_json
from .core.scanner import Scanner
from .core.sigfile import MAX_SIGNATURE_FILE_BYTES, parse_signature_file, signature_digest
from .core.signatures import SIGNATURES, merge_signatures, select_signatures

__all__ = [
    "CHUNK_OVERLAP",
    "CHUNK_SIZE",
    "MAX_TAGS",
    "METADATA_KEY",
    "SELECTION_METADATA_KEY",
    "TAG_TYPE_NAME",
    "ScanOutcome",
    "SignatureSet",
    "TagResult",
    "count_tags",
    "file_offset_to_address",
    "file_sha256",
    "has_report",
    "iter_chunks",
    "load_report",
    "load_signatures",
    "mapped_ranges",
    "raw_view",
    "read_config",
    "report_info",
    "version_numbers",
    "version_texts",
    "remove_tags",
    "scan_range",
    "scan_view",
    "store_report",
    "tag_report",
    "unmapped_file_ranges",
    "view_name",
]

#: Metadata key holding the last whole-binary report (JSON text).
METADATA_KEY = "lib_fingerprint.report"
#: Metadata key holding the last selection report (never saved in the database).
SELECTION_METADATA_KEY = "lib_fingerprint.selection_report"
#: Suffix of the small metadata entry stored next to a report: ``"<created>\t<scope>"``. Menu checks read it
#: instead of the (possibly large) report itself.
INFO_SUFFIX = ".info"
TAG_TYPE_NAME = "Library Fingerprint"
TAG_TYPE_ICON = "\U0001f4da"
#: Bytes read from the view per call (regions are split into chunks this big).
CHUNK_SIZE = 64 << 20
#: Consecutive chunks overlap by this much so strings on a boundary are found.
CHUNK_OVERLAP = 1 << 20
#: Most tags added by one "tag evidence" run.
MAX_TAGS = 1000
#: Evidence addresses whose code references are followed by one "tag evidence" run.
MAX_REFERENCED = 2000
#: Code references followed per evidence address.
MAX_REFS_PER_ADDRESS = 64
#: Largest file hashed for the report (bigger files get no SHA-256).
MAX_HASH_BYTES = 4 << 30
#: Version symbols whose text is read per scan.
MAX_VERSION_SYMBOLS = 256
#: Code references of one version function that are examined.
MAX_VERSION_REFS = 32
#: Bytes of a version function searched for references.
MAX_VERSION_FUNCTION_BYTES = 4096
#: Longest version text read.
MAX_VERSION_TEXT = 128
#: Pointers examined in a structure a version function returns (``nghttp2_info``, ``curl_version_info_data``).
MAX_STRUCT_POINTERS = 4
#: Instructions of a numeric version function whose constants are read.
MAX_VERSION_INSTRUCTIONS = 64
#: Characters of a custom signature path, and of the reason it failed, shown in a note.
MAX_SHOWN_PATH = 240
MAX_SHOWN_REASON = 400
#: Hits kept per match when a report is too large to store whole.
MAX_STORED_HITS = 64
_GETTERS = {"number": "get_double", "boolean": "get_bool", "string": "get_string", "array": "get_string_list"}
# Symbols defined by the binary itself; imports name dynamically linked code, not static libraries.
_DEFINED_SYMBOL_TYPES = frozenset({"FunctionSymbol", "DataSymbol", "LibraryFunctionSymbol"})


def read_config(view: object = None, settings: object = None) -> tuple[RunConfig, list[str]]:
    """Read the plugin settings; unreadable or invalid values fall back to defaults."""
    store = bn.Settings() if settings is None else settings
    values: dict[str, object] = {}
    problems: list[str] = []
    for spec in SETTINGS:
        try:
            values[spec.key] = getattr(store, _GETTERS[spec.kind])(spec.key, view)
        except Exception as exc:  # any host API failure means "use the default"
            problems.append(f"{spec.key}: could not be read ({exc!r}); using the default")
    config, invalid = config_from_values(values)
    return config, problems + invalid


@dataclass(frozen=True)
class SignatureSet:
    """Signatures for a run, with what happened to the custom file and the disabled list.

    ``notes`` belong in the report; ``failed`` is true when a configured
    custom signature file could not be used.
    """

    signatures: tuple[LibSignature, ...]
    notes: tuple[str, ...] = ()
    failed: bool = False


def read_signature_file(path: str) -> bytes:
    """The bytes of the signature file at ``path`` (``OSError`` or :class:`ParseError` when unusable).

    Only a regular file is read: a FIFO or device would block the reading
    thread forever.
    """
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode):
        raise ParseError("not a regular file")
    if info.st_size > MAX_SIGNATURE_FILE_BYTES:
        raise ParseError(f"the file is larger than {MAX_SIGNATURE_FILE_BYTES} bytes")
    with open(path, "rb") as handle:
        return handle.read(MAX_SIGNATURE_FILE_BYTES + 1)


def load_signatures(path: str, disabled: tuple[str, ...] | list[str] = ()) -> SignatureSet:
    """Built-in signatures, plus the custom signature file at ``path``, minus ``disabled`` ones.

    Every note fits a report (long paths and lists are shortened).
    """
    signatures: tuple[LibSignature, ...] = SIGNATURES
    notes: list[str] = []
    failed = False
    names = list(disabled)
    shown_path = clip_text(path, MAX_SHOWN_PATH)
    if path:
        try:
            custom, file_disabled = parse_signature_file(read_signature_file(path))
            signatures = merge_signatures(SIGNATURES, custom)
        except (OSError, ParseError) as exc:
            failed = True
            reason = clip_text(str(exc), MAX_SHOWN_REASON)
            notes.append(
                f"Custom signatures from {shown_path} were NOT loaded ({reason}); "
                "only the built-in signatures were used."
            )
        else:
            names.extend(file_disabled)
            notes.append(f"Loaded {len(custom)} custom signature(s) from {shown_path}.")
    if names:
        signatures, unknown = select_signatures(signatures, names)
        used = [name for name in names if name not in unknown]
        if used:
            notes.append("Disabled signatures: " + name_list(used) + ".")
        if unknown:
            notes.append("These disabled entries match no signature: " + name_list(unknown) + ".")
    return SignatureSet(signatures, tuple(clip_text(note, MAX_TEXT_LENGTH) for note in notes), failed)


def _merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _segments(bv: object) -> list:
    try:
        return list(getattr(bv, "segments", None) or [])
    except Exception:  # host API failure: treat the view as unsegmented
        return []


def mapped_ranges(bv: object) -> list[tuple[int, int]]:
    """File-backed address ranges of the view's segments (or the whole view if it has none), merged.

    Zero-filled segment tails (such as ``.bss``) have no file data and are
    skipped, so they do not use up the scan limit.
    """
    segments = _segments(bv)
    ranges = []
    full = []
    for segment in segments:
        start, end = int(segment.start), int(segment.end)
        if end > start:
            full.append((start, end))
        backed = getattr(segment, "data_length", None)
        if backed is not None:
            end = min(end, start + max(int(backed), 0))
        if end > start:
            ranges.append((start, end))
    if not ranges:
        # No segment claims file data (a view built from memory, for example): read what is mapped.
        ranges = full
    if not ranges and not segments:
        start, end = int(bv.start), int(bv.end)  # type: ignore[attr-defined]
        if end > start:
            ranges.append((start, end))
    return _merge_ranges(ranges)


def unmapped_file_ranges(bv: object, raw: object) -> list[tuple[int, int]]:
    """File offset ranges of ``raw`` that no segment of ``bv`` maps (overlays, non-allocated sections)."""
    start, end = int(raw.start), int(raw.end)  # type: ignore[attr-defined]
    covered = []
    for segment in _segments(bv):
        offset = int(getattr(segment, "data_offset", 0))
        length = int(getattr(segment, "data_length", 0))
        if length > 0:
            covered.append((offset, offset + length))
    gaps = []
    position = start
    for low, high in _merge_ranges(covered):
        if high <= position:
            continue
        if low > position:
            gaps.append((position, min(low, end)))
        position = max(position, high)
        if position >= end:
            break
    if position < end:
        gaps.append((position, end))
    return [(low, high) for low, high in gaps if high > low]


def raw_view(bv: object) -> object | None:
    """The view of the unmodified file, if Binary Ninja provides one."""
    try:
        raw = bv.file.raw  # type: ignore[attr-defined]
    except AttributeError:
        raw = None
    if raw is None:
        raw = getattr(bv, "parent_view", None)
    return raw


@dataclass
class _Budget:
    remaining: int
    truncated: bool = False


def iter_chunks(
    view: object,
    ranges: list[tuple[int, int]],
    budget: _Budget,
    chunk_size: int = CHUNK_SIZE,
    overlap: int = CHUNK_OVERLAP,
) -> Iterator[tuple[int, bytes, int]]:
    """Yield ``(address, data, new_bytes)`` chunks of ``ranges``, consuming ``budget`` bytes.

    Consecutive chunks of one range overlap by ``overlap`` bytes; the bytes
    of a requested chunk not requested before are charged to the budget, and
    ``new_bytes`` counts the bytes of ``data`` not yielded before (never more
    than ``len(data)``). Holes the view cannot read are skipped: a read that
    stops early (Binary Ninja stops at the first unreadable address) yields
    what it got and continues at the next readable address
    (``get_next_valid_offset`` when the view has it), so the data behind a
    hole in the same chunk is still scanned.
    """
    if chunk_size <= overlap:
        raise ValueError("chunk_size must be larger than overlap")
    for start, end in ranges:
        position = start
        seen_until = start  # requested (and charged) up to here
        read_until = start  # yielded up to here
        while position < end:
            if budget.remaining <= 0:
                budget.truncated = True
                return
            already = max(0, seen_until - position)
            size = min(chunk_size, end - position, budget.remaining + already)
            data = view.read(position, size)  # type: ignore[attr-defined]
            got = len(data) if data else 0
            budget.remaining -= max(0, position + size - seen_until)
            seen_until = max(seen_until, position + size)
            if got:
                fresh = max(0, position + got - max(read_until, position))
                read_until = max(read_until, position + got)
                yield position, bytes(data), fresh
            if got < size:
                # A hole (also at the very start of the chunk, where Binary Ninja reads nothing):
                # continue at the next readable address, without an overlap across it.
                position = _next_readable(view, position + got, position + size)
                continue
            if seen_until >= end:
                break
            position = max(seen_until - overlap, position + 1)


def _next_readable(view: object, address: int, fallback: int) -> int:
    """The next readable address after the unreadable ``address`` (``fallback`` when the view cannot tell)."""
    getter = getattr(view, "get_next_valid_offset", None)
    if callable(getter):
        try:
            found = getter(address)
        except Exception:  # host API failure: skip the rest of the requested chunk
            found = None
        if type(found) is int and found > address:
            return found
    return fallback


def view_name(bv: object) -> str:
    """Base name of the file behind the view, or ``"binary"``."""
    try:
        filename = bv.file.filename  # type: ignore[attr-defined]
    except AttributeError:
        filename = ""
    return os.path.basename(str(filename or "")) or "binary"


def _text_attr(obj: object, *names: str) -> str:
    for name in names:
        try:
            obj = getattr(obj, name)
        except Exception:  # host API failure or missing attribute
            return ""
        if obj is None:
            return ""
    text = str(obj)
    return text if len(text) <= 64 else text[:64]


def file_sha256(bv: object, should_cancel: Callable[[], bool] | None = None) -> str:
    """SHA-256 of the raw file behind ``bv`` (``""`` when unavailable, too large or cancelled)."""
    raw = raw_view(bv)
    if raw is None:
        return ""
    try:
        start, end = int(raw.start), int(raw.end)  # type: ignore[attr-defined]
    except Exception:  # host API failure: no hash
        return ""
    if end - start > MAX_HASH_BYTES:
        return ""
    digest = hashlib.sha256()
    position = start
    while position < end:
        if should_cancel is not None and should_cancel():
            return ""
        size = min(CHUNK_SIZE, end - position)
        data = raw.read(position, size)  # type: ignore[attr-defined]
        if not data or len(data) != size:
            return ""
        digest.update(bytes(data))
        position += size
    return digest.hexdigest()


def _defined_symbols(
    bv: object, should_cancel: Callable[[], bool] | None = None
) -> Iterator[tuple[int, tuple[str, ...]]]:
    """``(address, names)`` of the symbols the binary defines (imports are left out).

    Stops early when ``should_cancel()`` becomes true (checked every 4096 symbols).
    """
    for address, names, _kind in _defined_symbol_records(bv, should_cancel):
        yield address, names


def _defined_symbol_records(
    bv: object, should_cancel: Callable[[], bool] | None = None
) -> Iterator[tuple[int, tuple[str, ...], str]]:
    """``(address, names, kind)`` of the symbols the binary defines; ``kind`` is the symbol type name."""
    getter = getattr(bv, "get_symbols", None)
    if not callable(getter):
        return
    try:
        symbols = getter()
    except Exception:  # host API failure: no symbol evidence
        return
    for number, symbol in enumerate(symbols):
        if should_cancel is not None and number % 4096 == 0 and should_cancel():
            return
        try:
            kind = getattr(getattr(symbol, "type", None), "name", "")
            if kind not in _DEFINED_SYMBOL_TYPES:
                continue
            names = []
            for attr in ("raw_name", "full_name", "short_name"):
                name = getattr(symbol, attr, None)
                if isinstance(name, bytes):
                    name = name.decode("utf-8", "replace")
                if isinstance(name, str) and name and name not in names:
                    names.append(name)
            address = int(symbol.address)
        except Exception:  # one unreadable symbol does not stop the scan
            continue
        if names and address >= 0:
            yield address, tuple(names), kind


def _c_string(bv: object, address: int) -> str | None:
    """The NUL-terminated printable ASCII string at ``address`` (1-128 characters), if there is one."""
    if type(address) is not int or address <= 0:
        return None
    try:
        raw = bv.read(address, MAX_VERSION_TEXT + 1)  # type: ignore[attr-defined]
    except Exception:  # host API failure: no string
        return None
    if not isinstance(raw, (bytes, bytearray)):
        return None
    text, nul, _rest = bytes(raw).partition(b"\x00")
    if not nul or not text or not all(0x20 <= byte < 0x7F for byte in text):
        return None
    return text.decode("ascii")


def _pointer(bv: object, address: int) -> int | None:
    """The pointer stored at ``address`` (view byte order and address size)."""
    try:
        size = int(getattr(bv, "address_size", 0) or 0)
        if size not in (4, 8):
            return None
        raw = bv.read(address, size)  # type: ignore[attr-defined]
        endianness = getattr(bv, "endianness", None)
        # An IntEnum prints as its number on Python 3.11+, so compare the member name.
        order = "big" if str(getattr(endianness, "name", endianness)) == "BigEndian" else "little"
    except Exception:  # host API failure: no pointer
        return None
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != size:
        return None
    return int.from_bytes(bytes(raw), order)


def _texts_at(bv: object, address: int) -> list[str]:
    """The string at ``address``, or else the strings that the first pointers stored there point to."""
    text = _c_string(bv, address)
    if text is not None:
        return [text]
    size = int(getattr(bv, "address_size", 0) or 0)
    found = []
    for index in range(MAX_STRUCT_POINTERS if size in (4, 8) else 0):
        target = _pointer(bv, address + index * size)
        text = _c_string(bv, target) if target is not None else None
        if text is not None:
            found.append(text)
    return found


def _function_refs(bv: object, address: int) -> list[int]:
    """Addresses the code of the function at ``address`` references (strings, data, callees)."""
    getter = getattr(bv, "get_function_at", None)
    refs_from = getattr(bv, "get_code_refs_from", None)
    if not callable(getter) or not callable(refs_from):
        return []
    try:
        function = getter(address)
        if function is None:
            return []
        try:
            length = int(function.total_bytes)  # type: ignore[attr-defined]
        except Exception:  # older API or unanalysed function: a short prologue window
            length = 256
        length = min(max(length, 1), MAX_VERSION_FUNCTION_BYTES)
        refs = refs_from(address, function, length=length)
        out = []
        for ref in refs:
            if len(out) >= MAX_VERSION_REFS:
                break
            if type(ref) is int and ref not in out:
                out.append(ref)
        return out
    except Exception:  # host API failure: no version text from this function
        return []


def version_texts(bv: object, records: list[tuple[int, str, str]]) -> Iterator[tuple[int, str, str]]:
    """``(symbol address, symbol, text)`` for version symbols ``(address, symbol, kind)``.

    A function's text is a string its code references (or a string that a
    structure it references points to); a data symbol's text is the string
    stored there or the one it points to. Every candidate is passed on; the
    scanner keeps those that look like a version.
    """
    for address, symbol, kind in records[:MAX_VERSION_SYMBOLS]:
        if kind == "DataSymbol":
            targets = [address]
        else:
            targets = _function_refs(bv, address)
        for target in targets:
            for text in _texts_at(bv, target):
                yield address, symbol, text


def version_numbers(bv: object, records: list[tuple[int, str, str]]) -> Iterator[tuple[int, str, int]]:
    """``(symbol address, symbol, value)`` for the constants (not pointers) the code of version functions uses."""
    getter = getattr(bv, "get_function_at", None)
    if not callable(getter):
        return
    for address, symbol, kind in records[:MAX_VERSION_SYMBOLS]:
        if kind == "DataSymbol":
            continue
        try:
            function = getter(address)
            if function is None:
                continue
            values = []
            for number, (_tokens, instruction) in enumerate(function.instructions):  # type: ignore[attr-defined]
                if number >= MAX_VERSION_INSTRUCTIONS:
                    break
                for constant in function.get_constants_referenced_by(instruction):  # type: ignore[attr-defined]
                    value = getattr(constant, "value", None)
                    if not getattr(constant, "pointer", False) and type(value) is int and value not in values:
                        values.append(value)
        except Exception:  # host API failure: no number from this function
            continue
        for value in values:
            yield address, symbol, value


@dataclass(frozen=True)
class ScanOutcome:
    """Result of one scan run."""

    report: Report
    truncated: bool
    cancelled: bool


@dataclass
class _Part:
    view: object
    ranges: list[tuple[int, int]]
    space: str


@dataclass
class _Plan:
    parts: list[_Part]
    address_space: str
    notes: list[str] = field(default_factory=list)


def _run(
    bv: object,
    plan: _Plan,
    signatures: tuple[LibSignature, ...],
    config: RunConfig,
    *,
    source: str,
    scope: str,
    notes: tuple[str, ...],
    symbols: bool,
    should_cancel: Callable[[], bool] | None,
    progress: Callable[[int, int], None] | None,
) -> ScanOutcome:
    scanner = Scanner(signatures, config.scan, address_space=plan.address_space)
    budget = _Budget(config.max_scan_bytes)
    available = sum(end - start for part in plan.parts for start, end in part.ranges)
    total = min(available, config.max_scan_bytes)
    done = 0
    cancelled = False
    for part in plan.parts:
        if cancelled:
            break
        for base, data, fresh in iter_chunks(part.view, part.ranges, budget):
            if should_cancel is not None and should_cancel():
                cancelled = True
                break

            def step(fraction: float, before: int = done, size: int = fresh) -> None:
                if progress is not None:
                    progress(min(total, before + int(size * fraction)), total)

            if not scanner.feed(data, base, should_cancel, space=part.space, progress=step, new_bytes=fresh):
                cancelled = True
                break
            done += fresh
            if progress is not None:
                progress(min(done, total), total)
    report_notes = list(notes) + plan.notes
    if budget.truncated:
        report_notes.append(
            f"Only the first {config.max_scan_bytes >> 20} MiB were scanned (setting 'Maximum data to scan')."
        )
    if not cancelled and symbols and config.use_symbols:
        wanted: list[tuple[int, str, str]] = []

        def collect() -> Iterator[tuple[int, tuple[str, ...]]]:
            for address, names, kind in _defined_symbol_records(bv, should_cancel):
                name = scanner.match_version_symbol(names) if scanner.version_symbol_names else None
                if name is not None and len(wanted) < MAX_VERSION_SYMBOLS:
                    wanted.append((address, name, kind))
                yield address, names

        examined = scanner.add_symbols(collect(), space="virtual")
        cancelled = should_cancel is not None and should_cancel()
        if examined:
            report_notes.append(f"{examined} defined symbol(s) were matched against the signatures.")
        if wanted and not cancelled:
            found = scanner.add_version_texts(version_texts(bv, wanted), space="virtual")
            numeric = [record for record in wanted if scanner.returns_number(record[1])]
            if numeric:
                found += scanner.add_version_numbers(version_numbers(bv, numeric), space="virtual")
            if found:
                report_notes.append(f"{found} version(s) were read from what version functions return.")
    if not cancelled and scanner.go_pointer_headers():
        scanner.resolve_go_pointers(
            lambda address, size: bv.read(address, size),  # type: ignore[attr-defined]
            should_cancel,
        )
        # A cancel during the resolution stores nothing, as during the feeds.
        cancelled = should_cancel is not None and bool(should_cancel())
    if cancelled:
        scanner.mark_cancelled()
    sha256 = "" if cancelled else file_sha256(bv, should_cancel)
    stats = scanner.stats
    report = Report(
        matches=tuple(scanner.results()),
        source=source,
        address_space=plan.address_space,
        # Notes come from settings and files the user chose: shorten them so they always fit a report.
        notes=tuple(clip_text(note, MAX_TEXT_LENGTH) for note in report_notes[-MAX_NOTES:]),
        stats=stats,
        scope=scope,
        sha256=sha256,
        file_format=_text_attr(bv, "view_type"),
        arch=_text_attr(bv, "arch", "name"),
        tool_version=__version__,
        signature_digest=signature_digest(signatures),
        settings=settings_summary(config),
        created=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    return ScanOutcome(report=report, truncated=budget.truncated, cancelled=cancelled)


def _plan(bv: object, config: RunConfig) -> _Plan:
    if config.source == "raw":
        raw = raw_view(bv)
        if raw is not None:
            start, end = int(raw.start), int(raw.end)  # type: ignore[attr-defined]
            return _Plan([_Part(raw, [(start, end)] if end > start else [], "file")], "file")
        return _Plan(
            [_Part(bv, mapped_ranges(bv), "virtual")],
            "virtual",
            ["No raw view is available; the mapped segments were scanned instead."],
        )
    plan = _Plan([_Part(bv, mapped_ranges(bv), "virtual")], "virtual")
    if config.source == "mapped+unmapped":
        raw = raw_view(bv)
        if raw is None or raw is bv or not _segments(bv):
            return plan
        gaps = unmapped_file_ranges(bv, raw)
        if gaps:
            plan.parts.append(_Part(raw, gaps, "file"))
            size = sum(high - low for low, high in gaps)
            plan.notes.append(
                f"{size} byte(s) of file data that no segment maps were scanned too; their offsets are file offsets."
            )
    return plan


def scan_view(
    bv: object,
    signatures: tuple[LibSignature, ...],
    config: RunConfig,
    *,
    should_cancel: Callable[[], bool] | None = None,
    progress: Callable[[int, int], None] | None = None,
    notes: tuple[str, ...] | list[str] = (),
) -> ScanOutcome:
    """Scan the binary as ``config.source`` says (segments, segments plus unmapped data, or raw file)."""
    return _run(
        bv,
        _plan(bv, config),
        signatures,
        config,
        source=view_name(bv),
        scope="",
        notes=tuple(notes),
        symbols=True,
        should_cancel=should_cancel,
        progress=progress,
    )


def scan_range(
    bv: object,
    start: int,
    length: int,
    signatures: tuple[LibSignature, ...],
    config: RunConfig,
    *,
    should_cancel: Callable[[], bool] | None = None,
    progress: Callable[[int, int], None] | None = None,
    notes: tuple[str, ...] | list[str] = (),
) -> ScanOutcome:
    """Scan the address range ``[start, start + length)`` of the mapped view."""
    end = start + max(length, 0)
    ranges = [(start, end)] if length > 0 else []
    extra = []
    if config.source != "mapped":
        extra.append("A selection scan always reads the selected addresses; the 'Data to scan' setting does not apply.")
    symbols_note = "Symbols are not used for a selection scan."
    return _run(
        bv,
        _Plan([_Part(bv, ranges, "virtual")], "virtual", extra + [symbols_note]),
        signatures,
        config,
        source=view_name(bv),
        scope=f"selection {start:#x}-{end:#x}",
        notes=tuple(notes),
        symbols=False,
        should_cancel=should_cancel,
        progress=progress,
    )


def _cache_key(bv: object, key: str) -> tuple:
    try:
        session = bv.file.session_id  # type: ignore[attr-defined]
    except Exception:  # older API or no file metadata
        session = None
    if session is None:
        try:
            session = ("file", id(bv.file))  # type: ignore[attr-defined]
        except Exception:  # no file metadata at all
            session = ("view", id(bv))
    return (session, key)


# Reports found without an info entry (stored by an older version), so the large report is read only once per view.
_PRESENT: dict[tuple, bool] = {}
_MAX_PRESENT = 1024


def _remember(bv: object, key: str, present: bool) -> None:
    if len(_PRESENT) >= _MAX_PRESENT:
        _PRESENT.clear()
    _PRESENT[_cache_key(bv, key)] = present


def _storable_json(report: Report) -> str | None:
    """JSON of ``report`` that :func:`load_report` accepts again, or ``None`` when there is none.

    A report larger than the loader's limit is stored with at most
    :data:`MAX_STORED_HITS` hits per match (evidence lines and their
    locations are kept) and a note saying so.
    """
    text = to_json(report)
    if len(text) <= MAX_REPORT_BYTES:
        return text
    note = (
        f"The report was too large to store whole; at most {MAX_STORED_HITS} evidence locations per library "
        "were kept (the evidence lines are complete)."
    )
    smaller = replace(
        report,
        matches=tuple(replace(match, hits=match.hits[:MAX_STORED_HITS]) for match in report.matches),
        notes=(tuple(report.notes) + (note,))[-MAX_NOTES:],
    )
    text = to_json(smaller)
    return text if len(text) <= MAX_REPORT_BYTES else None


def store_report(bv: object, report: Report, persist: bool = True, key: str = METADATA_KEY) -> bool:
    """Save ``report`` as view metadata (kept for the session only when ``persist`` is false).

    A small info entry (``key`` + :data:`INFO_SUFFIX`: creation time and
    scope) is stored with it, so that menus can check for a report cheaply.
    Whatever is stored loads again: a report too large for
    :func:`load_report` is stored with fewer evidence locations, or not at
    all (with a warning in the log). Returns whether the report was stored.
    """
    text = _storable_json(report)
    if text is None:
        bn.log_warn(
            f"[Library Fingerprint] the report is larger than {MAX_REPORT_BYTES >> 20} MiB even with fewer evidence "
            "locations, so it was not stored (the commands that use the last report will not find it)"
        )
        return False
    # The third positional argument is ``isAuto`` in older APIs and a legacy
    # bool ``flags`` in newer ones; True means "do not save to the database".
    bv.store_metadata(key, text, not persist)  # type: ignore[attr-defined]
    bv.store_metadata(key + INFO_SUFFIX, f"{report.created}\t{report.scope}", not persist)  # type: ignore[attr-defined]
    return True


def report_info(bv: object, key: str = METADATA_KEY) -> tuple[str, str] | None:
    """``(created, scope)`` of the report stored under ``key`` without reading the report, if one is stored.

    For a report stored by an older version (no info entry) the values are
    empty; whether it exists is looked up once per view and remembered.
    """
    try:
        info = bv.query_metadata(key + INFO_SUFFIX)  # type: ignore[attr-defined]
    except Exception:  # KeyError (no info entry) or a host API failure
        info = None
    if isinstance(info, (bytes, bytearray)):
        info = bytes(info).decode("utf-8", "replace")
    if isinstance(info, str):
        created, _sep, scope = info.partition("\t")
        return created[:64], scope[:200]
    # Asking for a key that is not stored copies nothing, so only a found report is remembered.
    if _PRESENT.get(_cache_key(bv, key)):
        return "", ""
    try:
        bv.query_metadata(key)  # type: ignore[attr-defined]
    except Exception:  # KeyError (nothing stored) or a host API failure
        return None
    _remember(bv, key, True)
    return "", ""


def load_report(bv: object, key: str = METADATA_KEY) -> tuple[Report | None, str | None]:
    """The stored report and, if it could not be used, the reason."""
    try:
        raw = bv.query_metadata(key)  # type: ignore[attr-defined]
    except KeyError:
        return None, None
    except Exception as exc:  # host API failure
        return None, f"the stored report could not be read ({exc!r})"
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("utf-8", "replace")
    if not isinstance(raw, str):
        return None, f"the stored report has an unexpected type ({type(raw).__name__})"
    try:
        # The same limit store_report keeps to, so whatever it stored loads again.
        return from_json(raw, max_bytes=MAX_REPORT_BYTES), None
    except NewerFormatError as exc:
        return None, f"the stored report was written by a newer version of Library Fingerprint ({exc})"
    except ParseError as exc:
        return None, f"the stored report is damaged: {exc}"


def has_report(bv: object, key: str = METADATA_KEY) -> bool:
    """True when a report is stored under ``key`` (used to enable menu items; never reads the report itself)."""
    return report_info(bv, key) is not None


def file_offset_to_address(bv: object, offset: int) -> int | None:
    """Virtual address that file ``offset`` is mapped to, if it is mapped."""
    getter = getattr(bv, "get_address_for_data_offset", None)
    if callable(getter):
        try:
            address = getter(offset)
        except Exception:  # host API failure: treat as unmapped
            return None
        return None if address is None else int(address)
    for segment in _segments(bv):
        data_offset = int(segment.data_offset)
        if data_offset <= offset < data_offset + int(segment.data_length):
            return int(segment.start) + offset - data_offset
    return None


def _valid_address(bv: object, address: int) -> bool:
    checker = getattr(bv, "is_valid_offset", None)
    if callable(checker):
        try:
            return bool(checker(address))
        except Exception:  # host API failure: do not tag
            return False
    return int(bv.start) <= address < int(bv.end)  # type: ignore[attr-defined]


def _transaction(bv: object) -> AbstractContextManager:
    opener = getattr(bv, "undoable_transaction", None)
    if callable(opener):
        return opener()
    return nullcontext()


def _tag_text(match: LibMatch, kind: str, text: str) -> str:
    name = match.lib + (" " + match.version if match.version else "")
    line = f"{name}: {kind} {text}"
    return line if len(line) <= 240 else line[:237] + "..."


def _our_tags(bv: object) -> list[tuple[int, object]]:
    """``(address, tag)`` of every ``Library Fingerprint`` tag.

    Without the tag type there is none, so nothing is enumerated. Otherwise
    only the data tags of that type are listed where the API can
    (``tags_for_data_by_type``), else only user data tags (the plugin adds
    no other kind), never every tag of every other type.
    """
    getter = getattr(bv, "get_tags", None)
    by_type = getattr(bv, "tags_for_data_by_type", None)
    try:
        type_getter = getattr(bv, "get_tag_type", None)
        tag_type = type_getter(TAG_TYPE_NAME) if callable(type_getter) else None
        if callable(type_getter) and tag_type is None:
            return []
        if tag_type is not None and callable(by_type):
            tags = list(by_type(tag_type))
        elif callable(getter):
            tags = list(getter(auto=False))
        else:
            return []
    except Exception:  # host API failure: nothing to remove
        return []
    return [(int(address), tag) for address, tag in tags if _tag_type_name(tag) == TAG_TYPE_NAME]


def _tag_type_name(tag: object) -> str:
    try:
        return str(tag.type.name)  # type: ignore[attr-defined]
    except Exception:  # unexpected tag object
        return ""


def _existing_texts(bv: object, address: int) -> set[str]:
    getter = getattr(bv, "get_tags_at", None)
    if not callable(getter):
        return set()
    try:
        tags = getter(address)
    except Exception:  # host API failure: assume no tags
        return set()
    return {str(getattr(tag, "data", "")) for tag in tags if _tag_type_name(tag) == TAG_TYPE_NAME}


def count_tags(bv: object) -> int:
    """Number of ``Library Fingerprint`` tags in the view."""
    return len(_our_tags(bv))


def remove_tags(bv: object) -> int:
    """Delete every ``Library Fingerprint`` tag (one undo step); return how many were removed."""
    removed = 0
    with _transaction(bv):
        for address, tag in _our_tags(bv):
            bv.remove_user_data_tag(address, tag)  # type: ignore[attr-defined]
            removed += 1
    return removed


@dataclass(frozen=True)
class TagResult:
    """What one "tag evidence" run did."""

    added: int = 0
    skipped: int = 0
    duplicates: int = 0
    removed: int = 0
    functions: int = 0


def _referencing_functions(bv: object, address: int) -> list[object]:
    getter = getattr(bv, "get_code_refs", None)
    if not callable(getter):
        return []
    try:
        refs = getter(address, max_items=MAX_REFS_PER_ADDRESS)
        functions = []
        for index, ref in enumerate(refs):
            if index >= MAX_REFS_PER_ADDRESS:
                break
            function = getattr(ref, "function", None)
            if function is not None:
                functions.append(function)
        return functions
    except Exception:  # host API failure: no function tags for this address
        return []


def tag_report(
    bv: object,
    report: Report,
    limit: int = MAX_TAGS,
    *,
    replace_existing: bool = False,
    tag_functions: bool = True,
) -> TagResult:
    """Tag the evidence locations of ``report`` in one undo step.

    Locations that already carry an identical ``Library Fingerprint`` tag
    are skipped (``duplicates``), so tagging twice adds nothing. With
    ``replace_existing`` every earlier tag of the plugin is removed first.
    With ``tag_functions`` the functions that reference an evidence location
    get one tag per library. Go module entries are not tagged one by one
    (they all point at the build information, which the Go runtime entry
    already tags). Once ``limit`` tags were added, the remaining locations
    are counted as ``skipped`` without looking up their existing tags.
    """
    if bv.get_tag_type(TAG_TYPE_NAME) is None:  # type: ignore[attr-defined]
        bv.create_tag_type(TAG_TYPE_NAME, TAG_TYPE_ICON)  # type: ignore[attr-defined]
    added = skipped = duplicates = removed = functions = 0
    seen: set[tuple[int, str]] = set()
    referenced: list[tuple[int, LibMatch, str]] = []
    with _transaction(bv):
        if replace_existing:
            for address, tag in _our_tags(bv):
                bv.remove_user_data_tag(address, tag)  # type: ignore[attr-defined]
                removed += 1
        for match in report.matches:
            if match.category == "go-module":
                continue
            for hit in match.hits:
                space = hit.space or report.address_space
                address: int | None = hit.offset if space == "virtual" else file_offset_to_address(bv, hit.offset)
                if address is None or not _valid_address(bv, address):
                    skipped += 1
                    continue
                key = (address, match.lib)
                if key in seen:
                    continue
                seen.add(key)
                # Followed even when the location itself is already tagged, so turning on
                # function tagging later still tags the functions.
                if hit.kind != "symbol" and len(referenced) < MAX_REFERENCED:
                    referenced.append((address, match, hit.kind))
                if added >= limit:  # checked first: no host lookups once the limit is reached
                    skipped += 1
                    continue
                text = _tag_text(match, hit.kind, hit.text)
                if text in _existing_texts(bv, address):
                    duplicates += 1
                    continue
                bv.add_tag(address, TAG_TYPE_NAME, text, True)  # type: ignore[attr-defined]
                added += 1
        if tag_functions:
            tagged: set[tuple[int, str]] = set()
            for address, match, kind in referenced:
                for function in _referencing_functions(bv, address):
                    try:
                        start = int(function.start)  # type: ignore[attr-defined]
                    except Exception:  # unexpected function object
                        continue
                    if (start, match.lib) in tagged:
                        continue
                    tagged.add((start, match.lib))
                    if added >= limit:  # checked first: no host lookups once the limit is reached
                        skipped += 1
                        continue
                    name = match.lib + (" " + match.version if match.version else "")
                    text = f"{name}: function references {kind} evidence at {address:#x}"
                    if any(item.startswith(f"{name}: function references") for item in _existing_texts(bv, start)):
                        duplicates += 1
                        continue
                    bv.add_tag(start, TAG_TYPE_NAME, text, True)  # type: ignore[attr-defined]
                    added += 1
                    functions += 1
    return TagResult(added, skipped, duplicates, removed, functions)
