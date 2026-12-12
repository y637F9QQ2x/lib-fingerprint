"""Report rendering (Markdown, plain text, JSON) and JSON re-loading.

All text taken from the scanned binary is escaped before it is embedded in
Markdown, so a hostile string cannot inject links, HTML or table cells. The
only links are the evidence addresses the scanner recorded as
:class:`~.models.Location` objects (validated to be hexadecimal numbers),
written as ``binaryninja://?expr=0x...`` links when ``links`` is set.
:func:`from_json` is the strict inverse of :func:`to_json` and also reads
format version 1.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Callable, Iterable, Sequence
from typing import Any

from . import jsonsafe
from .errors import NewerFormatError, ParseError
from .models import CATEGORIES, MAX_MATCHES, Hit, LibMatch, Location, Report, ScanStats

__all__ = [
    "FORMAT",
    "FORMAT_VERSION",
    "LEGEND",
    "MAX_REPORT_BYTES",
    "from_json",
    "match_from_dict",
    "match_to_dict",
    "md_escape",
    "report_heading",
    "to_json",
    "to_markdown",
    "to_text",
]

FORMAT = "lib-fingerprint-report"
FORMAT_VERSION = 2
MAX_REPORT_BYTES = 32 << 20
#: Unicode categories replaced by ``?``: format characters (bidi controls, zero-width marks) and line/paragraph
#: separators, which could reorder or hide text in a rendered report.
_HIDDEN_CATEGORIES = frozenset({"Cf", "Zl", "Zp"})

_GROUPS = (
    ("Libraries", tuple(c for c in CATEGORIES if c not in ("go-module", "rust-crate"))),
    ("Go modules", ("go-module",)),
    ("Rust crates", ("rust-crate",)),
)
_MD_ESCAPE = frozenset("\\`*_[]|~")
#: Explanation printed under every report.
LEGEND = (
    "Confidence (0-1) combines the evidence found: a version banner or build identifier counts most, "
    "each characteristic string and symbol adds some, each lookup table a little. A weak version is "
    "version-like text that only gives the version of a library detected by other evidence. Go modules "
    "from build information (0.95), crates from Cargo source paths (0.90) and names derived from symbols "
    "(0.70) get fixed confidences."
)

Resolver = Callable[[int], "int | None"]


def md_escape(text: str) -> str:
    """Escape ``text`` for inline use in Markdown (and in the HTML it renders to)."""
    out = []
    for ch in text:
        if ch == "&":
            out.append("&amp;")
        elif ch == "<":
            out.append("&lt;")
        elif ch == ">":
            out.append("&gt;")
        elif ch in _MD_ESCAPE:
            out.append("\\" + ch)
        elif ch in "\r\n\t":
            out.append(" ")
        elif ord(ch) < 0x20 or 0x7F <= ord(ch) < 0xA0:
            out.append("?")
        elif ord(ch) > 0x7F and unicodedata.category(ch) in _HIDDEN_CATEGORIES:
            out.append("?")
        else:
            out.append(ch)
    return "".join(out)


def _as_report(
    data: Report | Iterable[LibMatch],
    source: str,
    address_space: str,
    notes: Iterable[str],
    stats: ScanStats | None,
) -> Report:
    if isinstance(data, Report):
        return data
    return Report(matches=tuple(data), source=source, address_space=address_space, notes=tuple(notes), stats=stats)


def _grouped(matches: Sequence[LibMatch]) -> list[tuple[str, list[LibMatch]]]:
    groups = []
    for title, categories in _GROUPS:
        members = [match for match in matches if match.category in categories]
        if members:
            groups.append((title, members))
    return groups


def report_heading(report: Report, title: str = "Library fingerprint") -> str:
    """Plain heading text: title, source and (for a partial scan) the scope."""
    heading = title
    if report.source:
        heading += ": " + report.source
    if report.scope:
        heading += f" ({report.scope})"
    return heading


def _summary(report: Report) -> list[str]:
    lines = []
    stats = report.stats
    if stats is not None:
        megabytes = stats.bytes_scanned / (1 << 20)
        lines.append(
            f"Scanned {megabytes:.2f} MiB in {stats.regions} region(s) with {stats.signatures} signature(s)."
        )
        if stats.cancelled:
            lines.append("The scan was cancelled; results are incomplete.")
        for item in stats.limited:
            lines.append(f"Limit reached: {item}")
    space = "virtual addresses" if report.address_space == "virtual" else "file offsets"
    lines.append(f"Offsets are {space}.")
    identity = []
    if report.file_format or report.arch:
        identity.append(" ".join(part for part in (report.file_format, report.arch) if part))
    if report.sha256:
        identity.append(f"SHA-256 {report.sha256}")
    if identity:
        lines.append("File: " + ", ".join(identity) + ".")
    if report.tool_version or report.signature_digest:
        parts = []
        if report.tool_version:
            parts.append(f"Library Fingerprint {report.tool_version}")
        if report.signature_digest:
            parts.append(f"signature set {report.signature_digest[:16]}")
        if report.created:
            parts.append(f"at {report.created}")
        lines.append("Scanned by " + ", ".join(parts) + ".")
    if report.settings:
        lines.append("Settings: " + ", ".join(f"{key} {value}" for key, value in report.settings) + ".")
    lines.extend(report.notes)
    if stats is not None:
        lines.extend(stats.notes)
    return lines


def _confidence(value: float) -> str:
    return f"{value:.2f}"


def _line_locations(match: LibMatch, index: int) -> list[Location]:
    return sorted((loc for loc in match.locations if loc.line == index), key=lambda loc: loc.start)


def _md_line(match: LibMatch, index: int, report: Report, links: bool, resolve: Resolver | None) -> str:
    """Evidence line ``index`` escaped, with its recorded addresses as Binary Ninja links."""
    text = match.evidence[index]
    if not links:
        return md_escape(text)
    out = []
    position = 0
    for loc in _line_locations(match, index):
        if loc.start < position:
            continue
        out.append(md_escape(text[position : loc.start]))
        space = loc.space or report.address_space
        target: int | None = loc.offset
        if space == "file":
            target = None
            if resolve is not None:
                try:
                    target = resolve(loc.offset)
                except Exception:  # a failing resolver only costs the link
                    target = None
        label = f"{loc.offset:#x}"
        if type(target) is int and target >= 0:
            out.append(f"[{label}](binaryninja://?expr={target:#x})")
        else:
            out.append(label)
        position = loc.end
    out.append(md_escape(text[position:]))
    return "".join(out)


def _first_line(match: LibMatch, report: Report, links: bool, resolve: Resolver | None) -> str:
    if not match.evidence:
        return "none"
    shown = _md_line(match, 0, report, links, resolve)
    if len(match.evidence) > 1:
        shown += f" (+{len(match.evidence) - 1} more)"
    return shown


def _details_md(match: LibMatch) -> list[str]:
    lines = [f"- {md_escape(key)}: {md_escape(value)}" for key, value in match.details]
    if match.purl:
        lines.append(f"- package URL: {md_escape(match.purl)}")
    if match.cpe:
        lines.append(f"- CPE: {md_escape(match.cpe)}")
    return ["", "Details:", ""] + lines if lines else []


def _version_cell(match: LibMatch, escape: Callable[[str], str]) -> str:
    version = escape(match.version) if match.version else "unknown"
    if len(match.versions) > 1:
        version += " (also " + ", ".join(escape(v) for v in match.versions if v != match.version) + ")"
    return version


def to_markdown(
    data: Report | Iterable[LibMatch],
    *,
    source: str = "",
    address_space: str = "virtual",
    notes: Iterable[str] = (),
    stats: ScanStats | None = None,
    title: str = "Library fingerprint",
    links: bool = False,
    resolve: Resolver | None = None,
) -> str:
    """Markdown report: summary tables per kind, then the evidence of each library.

    With ``links`` every recorded evidence address becomes a
    ``binaryninja://?expr=`` link; file offsets are linked to the address
    ``resolve(offset)`` returns (and left as text when it returns ``None``).
    """
    report = _as_report(data, source, address_space, notes, stats)
    lines = [f"# {md_escape(report_heading(report, title))}", ""]
    for line in _summary(report):
        lines.append(md_escape(line) + "  ")
    lines.append("")
    if not report.matches:
        lines.append("No known libraries were detected.")
        lines.extend(["", md_escape(LEGEND)])
        return "\n".join(lines) + "\n"
    for group_title, members in _grouped(report.matches):
        lines.append(f"## {group_title} ({len(members)})")
        lines.append("")
        if group_title == "Go modules":
            lines.append("| Module | Version | Role | Replaced by | Confidence | Evidence |")
            lines.append("|---|---|---|---|---|---|")
            for match in members:
                lines.append(
                    f"| {md_escape(match.lib)} | {_version_cell(match, md_escape)} | "
                    f"{md_escape(match.detail('role') or '')} | {md_escape(match.detail('replaced by') or '')} | "
                    f"{_confidence(match.confidence)} | {_first_line(match, report, links, resolve)} |"
                )
        elif group_title == "Rust crates":
            lines.append("| Crate | Version | Source | Occurrences | Confidence | Evidence |")
            lines.append("|---|---|---|---|---|---|")
            for match in members:
                lines.append(
                    f"| {md_escape(match.lib)} | {_version_cell(match, md_escape)} | "
                    f"{md_escape(match.detail('source') or '')} | "
                    f"{md_escape(match.detail('occurrences') or match.detail('symbols') or '')} | "
                    f"{_confidence(match.confidence)} | {_first_line(match, report, links, resolve)} |"
                )
        else:
            lines.append("| Name | Version | Confidence | Category | Evidence |")
            lines.append("|---|---|---|---|---|")
            for match in members:
                lines.append(
                    f"| {md_escape(match.lib)} | {_version_cell(match, md_escape)} | {_confidence(match.confidence)} | "
                    f"{md_escape(match.category)} | {len(match.evidence)} item(s) |"
                )
        lines.append("")
        if group_title != "Libraries":
            continue
        for match in members:
            name = md_escape(match.lib)
            if match.version:
                name += " " + md_escape(match.version)
            lines.append(f"### {name}")
            lines.append("")
            for index in range(len(match.evidence)):
                lines.append(f"- {_md_line(match, index, report, links, resolve)}")
            lines.extend(_details_md(match))
            lines.append("")
    lines.append(md_escape(LEGEND))
    return "\n".join(lines) + "\n"


def to_text(
    data: Report | Iterable[LibMatch],
    *,
    source: str = "",
    address_space: str = "virtual",
    notes: Iterable[str] = (),
    stats: ScanStats | None = None,
    title: str = "Library fingerprint",
) -> str:
    """Plain-text version of :func:`to_markdown`."""
    report = _as_report(data, source, address_space, notes, stats)
    heading = report_heading(report, title)
    lines = [heading, "=" * min(len(heading), 78), ""]
    lines.extend(_summary(report))
    lines.append("")
    if not report.matches:
        lines.append("No known libraries were detected.")
        lines.extend(["", LEGEND])
        return "\n".join(lines) + "\n"
    for group_title, members in _grouped(report.matches):
        lines.append(f"{group_title} ({len(members)})")
        lines.append("-" * len(lines[-1]))
        for match in members:
            version = match.version or "unknown version"
            lines.append(f"{match.lib} {version} [{match.category}] confidence {_confidence(match.confidence)}")
            others = [v for v in match.versions if v != match.version]
            if others:
                lines.append("    other versions: " + ", ".join(others))
            for item in match.evidence:
                lines.append("    " + item)
            for key, value in match.details:
                lines.append(f"    {key}: {value}")
            if match.purl:
                lines.append(f"    package URL: {match.purl}")
            if match.cpe:
                lines.append(f"    CPE: {match.cpe}")
        lines.append("")
    lines.append(LEGEND)
    return "\n".join(lines) + "\n"


def _hit_to_dict(hit: Hit) -> dict[str, Any]:
    out: dict[str, Any] = {"kind": hit.kind, "length": hit.length, "offset": hit.offset, "text": hit.text}
    if hit.space:
        out["space"] = hit.space
    if hit.encoding:
        out["encoding"] = hit.encoding
    return out


def _location_to_dict(loc: Location) -> dict[str, Any]:
    out: dict[str, Any] = {"line": loc.line, "start": loc.start, "end": loc.end, "offset": loc.offset}
    if loc.space:
        out["space"] = loc.space
    return out


def match_to_dict(match: LibMatch) -> dict[str, Any]:
    return {
        "lib": match.lib,
        "version": match.version,
        "versions": list(match.versions),
        "confidence": match.confidence,
        "category": match.category,
        "evidence": list(match.evidence),
        "hits": [_hit_to_dict(hit) for hit in match.hits],
        "details": [[key, value] for key, value in match.details],
        "locations": [_location_to_dict(loc) for loc in match.locations],
        "purl": match.purl,
        "cpe": match.cpe,
    }


def _stats_to_dict(stats: ScanStats) -> dict[str, Any]:
    return {
        "bytes_scanned": stats.bytes_scanned,
        "regions": stats.regions,
        "signatures": stats.signatures,
        "limited": list(stats.limited),
        "cancelled": stats.cancelled,
        "notes": list(stats.notes),
    }


def to_json(
    data: Report | Iterable[LibMatch],
    *,
    source: str = "",
    address_space: str = "virtual",
    notes: Iterable[str] = (),
    stats: ScanStats | None = None,
) -> str:
    """Deterministic JSON document for a report or a list of matches."""
    report = _as_report(data, source, address_space, notes, stats)
    document: dict[str, Any] = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "source": report.source,
        "address_space": report.address_space,
        "notes": list(report.notes),
        "matches": [match_to_dict(match) for match in report.matches],
        "scope": report.scope,
        "sha256": report.sha256,
        "file_format": report.file_format,
        "arch": report.arch,
        "tool_version": report.tool_version,
        "signature_digest": report.signature_digest,
        "settings": [[key, value] for key, value in report.settings],
        "created": report.created,
    }
    if report.stats is not None:
        document["stats"] = _stats_to_dict(report.stats)
    return jsonsafe.dumps(document)


# --------------------------------------------------------------------------- loading


def _field(obj: dict[str, Any], key: str, kinds: type | tuple[type, ...], path: str, default: Any = ...) -> Any:
    if key not in obj:
        if default is ...:
            raise ParseError(f"{path}: missing key {key!r}")
        return default
    value = obj[key]
    if isinstance(value, bool) and bool not in (kinds if isinstance(kinds, tuple) else (kinds,)):
        raise ParseError(f"{path}.{key}: unexpected boolean")
    if not isinstance(value, kinds):
        raise ParseError(f"{path}.{key}: unexpected type {type(value).__name__}")
    return value


def _string_list(obj: dict[str, Any], key: str, path: str) -> tuple[str, ...]:
    values = _field(obj, key, list, path, [])
    for index, value in enumerate(values):
        if not isinstance(value, str):
            raise ParseError(f"{path}.{key}[{index}]: expected a string")
    return tuple(values)


def _pairs(obj: dict[str, Any], key: str, path: str) -> tuple[tuple[str, str], ...]:
    values = _field(obj, key, list, path, [])
    out = []
    for index, value in enumerate(values):
        if not isinstance(value, list) or len(value) != 2 or not all(isinstance(part, str) for part in value):
            raise ParseError(f"{path}.{key}[{index}]: expected a [key, value] pair of strings")
        out.append((value[0], value[1]))
    return tuple(out)


def _hit_from_dict(obj: Any, path: str) -> Hit:
    if not isinstance(obj, dict):
        raise ParseError(f"{path}: expected an object")
    try:
        return Hit(
            kind=_field(obj, "kind", str, path),
            offset=_field(obj, "offset", int, path),
            length=_field(obj, "length", int, path),
            text=_field(obj, "text", str, path),
            space=_field(obj, "space", str, path, ""),
            encoding=_field(obj, "encoding", str, path, ""),
        )
    except ParseError as exc:
        raise ParseError(f"{path}: {exc}") from None


def _location_from_dict(obj: Any, path: str) -> Location:
    if not isinstance(obj, dict):
        raise ParseError(f"{path}: expected an object")
    try:
        return Location(
            line=_field(obj, "line", int, path),
            start=_field(obj, "start", int, path),
            end=_field(obj, "end", int, path),
            offset=_field(obj, "offset", int, path),
            space=_field(obj, "space", str, path, ""),
        )
    except ParseError as exc:
        raise ParseError(f"{path}: {exc}") from None


def match_from_dict(obj: Any, path: str = "match") -> LibMatch:
    """Inverse of :func:`match_to_dict`; raises :class:`ParseError` for bad input."""
    if not isinstance(obj, dict):
        raise ParseError(f"{path}: expected an object")
    hits_raw = _field(obj, "hits", list, path, [])
    hits = tuple(_hit_from_dict(item, f"{path}.hits[{index}]") for index, item in enumerate(hits_raw))
    locations_raw = _field(obj, "locations", list, path, [])
    locations = tuple(
        _location_from_dict(item, f"{path}.locations[{index}]") for index, item in enumerate(locations_raw)
    )
    confidence = _field(obj, "confidence", (int, float), path)
    try:
        return LibMatch(
            lib=_field(obj, "lib", str, path),
            version=_field(obj, "version", (str, type(None)), path),
            confidence=confidence,
            evidence=_string_list(obj, "evidence", path),
            versions=_string_list(obj, "versions", path),
            category=_field(obj, "category", str, path, "other"),
            hits=hits,
            details=_pairs(obj, "details", path),
            locations=locations,
            purl=_field(obj, "purl", str, path, ""),
            cpe=_field(obj, "cpe", str, path, ""),
        )
    except ParseError as exc:
        raise ParseError(f"{path}: {exc}") from None


def _stats_from_dict(obj: Any) -> ScanStats:
    if not isinstance(obj, dict):
        raise ParseError("stats: expected an object")
    try:
        return ScanStats(
            bytes_scanned=_field(obj, "bytes_scanned", int, "stats"),
            regions=_field(obj, "regions", int, "stats"),
            signatures=_field(obj, "signatures", int, "stats"),
            limited=_string_list(obj, "limited", "stats"),
            cancelled=_field(obj, "cancelled", bool, "stats", False),
            notes=_string_list(obj, "notes", "stats"),
        )
    except ParseError as exc:
        raise ParseError(f"stats: {exc}") from None


def from_json(text: str | bytes, *, max_bytes: int = MAX_REPORT_BYTES) -> Report:
    """Load a report written by :func:`to_json` (format version 1 or 2)."""
    document = jsonsafe.loads(text, max_bytes=max_bytes)
    if not isinstance(document, dict):
        raise ParseError("report: expected a JSON object")
    if document.get("format") != FORMAT:
        raise ParseError(f"report: not a {FORMAT} document")
    version = _field(document, "format_version", int, "report")
    if version > FORMAT_VERSION:
        # Written by a later release (for example before a downgrade): not damaged, just not readable here.
        raise NewerFormatError(f"report: unsupported format_version {version} (newer than {FORMAT_VERSION})")
    if version < 1:
        raise ParseError(f"report: unsupported format_version {version}")
    matches_raw = _field(document, "matches", list, "report")
    if len(matches_raw) > MAX_MATCHES:
        raise ParseError(f"report: more than {MAX_MATCHES} matches")
    matches = tuple(match_from_dict(item, f"matches[{index}]") for index, item in enumerate(matches_raw))
    stats_raw = document.get("stats")
    stats = None if stats_raw is None else _stats_from_dict(stats_raw)
    try:
        return Report(
            matches=matches,
            source=_field(document, "source", str, "report", ""),
            address_space=_field(document, "address_space", str, "report", "virtual"),
            notes=_string_list(document, "notes", "report"),
            stats=stats,
            scope=_field(document, "scope", str, "report", ""),
            sha256=_field(document, "sha256", str, "report", ""),
            file_format=_field(document, "file_format", str, "report", ""),
            arch=_field(document, "arch", str, "report", ""),
            tool_version=_field(document, "tool_version", str, "report", ""),
            signature_digest=_field(document, "signature_digest", str, "report", ""),
            settings=_pairs(document, "settings", "report"),
            created=_field(document, "created", str, "report", ""),
        )
    except ParseError as exc:
        raise ParseError(f"report: {exc}") from None
