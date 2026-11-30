"""Binary Ninja integration: settings registration and plugin commands."""

from __future__ import annotations

import os
import threading
import traceback
from collections.abc import Callable

import binaryninja as bn
from binaryninja import interaction

from .bn_adapter import (
    METADATA_KEY,
    SELECTION_METADATA_KEY,
    TAG_TYPE_NAME,
    ScanOutcome,
    count_tags,
    file_offset_to_address,
    has_report,
    load_report,
    load_signatures,
    read_config,
    remove_tags,
    report_info,
    scan_range,
    scan_view,
    store_report,
    tag_report,
    view_name,
)
from .core import config
from .core.models import Report
from .core.reporter import report_heading, to_json, to_markdown, to_text
from .core.sbom import to_cyclonedx, to_spdx
from .core.sigfile import signatures_to_json
from .core.signatures import SIGNATURES

__all__ = [
    "CMD_EXPORT_CYCLONEDX",
    "CMD_EXPORT_JSON",
    "CMD_EXPORT_MARKDOWN",
    "CMD_EXPORT_SIGNATURES",
    "CMD_EXPORT_SPDX",
    "CMD_REMOVE_TAGS",
    "CMD_SCAN",
    "CMD_SCAN_SELECTION",
    "CMD_SHOW",
    "CMD_TAG",
    "COMMANDS",
    "ScanTask",
    "register",
]

_REGISTERED = False

TITLE = "Library Fingerprint"
MENU = "Library Fingerprint"
CMD_SCAN = MENU + "\\Scan binary"
CMD_SCAN_SELECTION = MENU + "\\Scan selection"
CMD_SHOW = MENU + "\\Show last report"
CMD_TAG = MENU + "\\Tag evidence from last report"
CMD_REMOVE_TAGS = MENU + "\\Remove evidence tags"
CMD_EXPORT_JSON = MENU + "\\Export last report\\JSON..."
CMD_EXPORT_MARKDOWN = MENU + "\\Export last report\\Markdown..."
CMD_EXPORT_CYCLONEDX = MENU + "\\Export last report\\CycloneDX SBOM..."
CMD_EXPORT_SPDX = MENU + "\\Export last report\\SPDX SBOM..."
CMD_EXPORT_SIGNATURES = MENU + "\\Export built-in signatures..."
_NO_REPORT = "No report yet: run 'Library Fingerprint > Scan binary' first."

# Views with a scan in progress (one scan per view at a time).
_RUNNING: set[object] = set()
_RUNNING_LOCK = threading.Lock()


def _log(level: str, message: str) -> None:
    getattr(bn, "log_" + level)("[Library Fingerprint] " + message)


def _message(text: str, error: bool = False) -> None:
    icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
    interaction.show_message_box(TITLE, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def _view_key(bv: object) -> object:
    """Identity of the analysed file (Python wrappers of one view may differ)."""
    try:
        session = bv.file.session_id  # type: ignore[attr-defined]
    except Exception:  # older API or no file metadata
        session = None
    if session is not None:
        return ("session", session)
    try:
        return ("file", id(bv.file))  # type: ignore[attr-defined]
    except Exception:  # no file metadata at all
        return ("view", id(bv))


class ScanTask(bn.BackgroundTaskThread):
    """Cancellable background task that runs ``work(task)``.

    Binary Ninja's thread wrapper calls ``finish()`` after ``run()``; ``run``
    makes sure no exception escapes unreported and always calls ``done``.
    """

    def __init__(
        self, title: str, work: Callable[[ScanTask], ScanOutcome | None], done: Callable[[], None] | None = None
    ) -> None:
        super().__init__(f"{TITLE}: {title}", True)
        self.title = title
        self.outcome: ScanOutcome | None = None
        self.error: Exception | None = None
        self._work = work
        self._done = done

    def is_cancelled(self) -> bool:
        return bool(self.cancelled)

    def set_progress(self, done: int, total: int) -> None:
        percent = min(100, 100 * done // total) if total else 100
        self.progress = f"{TITLE}: {self.title} ({percent}%)"

    def run(self) -> None:
        try:
            self.outcome = self._work(self)
        except Exception as exc:  # report, never kill the worker thread silently
            self.error = exc
            _log("error", f"{self.title} failed: {exc}\n{traceback.format_exc()}")
            _message(f"{self.title.capitalize()} failed: {str(exc)[:300]}\n\nSee the log for details.", error=True)
        finally:
            if self._done is not None:
                self._done()


def _resolver(bv: object) -> Callable[[int], int | None]:
    return lambda offset: file_offset_to_address(bv, offset)


def _show_report(bv: object, report: Report) -> None:
    title = report_heading(report, TITLE).replace(f"{TITLE}: ", f"{TITLE} - ", 1)
    markdown = to_markdown(report, links=True, resolve=_resolver(bv))
    plaintext = to_text(report)
    viewer = getattr(bv, "show_markdown_report", None)
    if callable(viewer):
        viewer(title, markdown, plaintext)
    else:
        interaction.show_markdown_report(title, markdown, plaintext)


def _summary(report: Report) -> str:
    libraries = [m for m in report.matches if m.category not in ("go-module", "rust-crate")]
    names = ", ".join(m.lib + (" " + m.version if m.version else "") for m in libraries[:8])
    more = f" and {len(libraries) - 8} more" if len(libraries) > 8 else ""
    extra = len(report.matches) - len(libraries)
    modules = f"; {extra} Go module(s)/Rust crate(s)" if extra else ""
    return f"{len(libraries)} librar{'y' if len(libraries) == 1 else 'ies'} detected{': ' if names else ''}{names}{more}{modules}"


def _scan(bv: object, title: str, runner: Callable[..., ScanOutcome], key: str) -> ScanTask | None:
    view = _view_key(bv)
    with _RUNNING_LOCK:
        if view in _RUNNING:
            _message("A Library Fingerprint scan is already running for this file. Wait for it to finish "
                     "or cancel it in the status bar first.")
            return None
        _RUNNING.add(view)

    def release() -> None:
        with _RUNNING_LOCK:
            _RUNNING.discard(view)

    def work(task: ScanTask) -> ScanOutcome | None:
        run_config, problems = read_config(bv)
        notes = [f"Setting problem: {problem}" for problem in problems]
        for problem in problems:
            _log("warn", problem)
        signature_set = load_signatures(run_config.custom_signatures, run_config.disabled)
        for note in signature_set.notes:
            _log("warn" if signature_set.failed and "NOT loaded" in note else "info", note)
        notes.extend(signature_set.notes)
        outcome = runner(signature_set.signatures, run_config, task, notes)
        if outcome.cancelled:
            _log("warn", f"{title} cancelled; nothing was stored")
            return outcome
        persist = run_config.store_results and key == METADATA_KEY
        store_report(bv, outcome.report, persist, key)
        _show_report(bv, outcome.report)
        _log("info", _summary(outcome.report))
        if signature_set.failed:
            _message(signature_set.notes[0], error=True)
        return outcome

    task = ScanTask(title, work, release)
    try:
        task.start()
    except Exception:
        release()
        raise
    return task


def scan_binary(bv: object) -> ScanTask | None:
    """Command: scan the binary in the background and show the report."""

    def runner(signatures, run_config, task: ScanTask, notes) -> ScanOutcome:
        return scan_view(
            bv, signatures, run_config, should_cancel=task.is_cancelled, progress=task.set_progress, notes=notes
        )

    return _scan(bv, f"scanning {view_name(bv)}", runner, METADATA_KEY)


def _selection_is_valid(bv: object, address: int, length: int) -> bool:
    return length > 0


def scan_selection(bv: object, address: int, length: int) -> ScanTask | None:
    """Command: scan only the selected address range (the result is kept for this session only)."""

    def runner(signatures, run_config, task: ScanTask, notes) -> ScanOutcome:
        return scan_range(
            bv,
            address,
            length,
            signatures,
            run_config,
            should_cancel=task.is_cancelled,
            progress=task.set_progress,
            notes=notes,
        )

    return _scan(bv, f"scanning {address:#x}-{address + length:#x}", runner, SELECTION_METADATA_KEY)


def _has_any_report(bv: object) -> bool:
    return has_report(bv, METADATA_KEY) or has_report(bv, SELECTION_METADATA_KEY)


def _choose_report_key(bv: object, action: str) -> str | None:
    """The metadata key of the report to ``action``: the only stored one, or the one the user picks.

    When both a whole-binary and a selection report exist, the user chooses
    (the more recent one is offered first); ``None`` means nothing is stored
    or the choice was cancelled.
    """
    stored = []
    for key in (METADATA_KEY, SELECTION_METADATA_KEY):
        info = report_info(bv, key)
        if info is not None:
            stored.append((key, info))
    if not stored:
        _message(_NO_REPORT)
        return None
    if len(stored) == 1:
        return stored[0][0]
    # ISO 8601 times sort as text; a report without a time (older version) counts as older.
    stored.sort(key=lambda item: item[1][0], reverse=True)
    labels = []
    for key, (created, scope) in stored:
        what = "Whole-binary report" if key == METADATA_KEY else f"Selection report ({scope or 'selection'})"
        labels.append(what + (f", scanned {created}" if created else ""))
    index = interaction.get_choice_input(f"Report to {action}:", TITLE, labels)
    if index is None or not 0 <= int(index) < len(stored):
        return None
    return stored[int(index)][0]


def _last_report(bv: object, action: str = "use") -> Report | None:
    """The stored report to ``action`` (see :func:`_choose_report_key`), or ``None`` after telling the user why."""
    key = _choose_report_key(bv, action)
    if key is None:
        return None
    report, problem = load_report(bv, key)
    if problem:
        _log("warn", problem)
        _message(problem.capitalize() + ". Scan the binary again to replace it.", error=True)
        return None
    if report is None:
        _message(_NO_REPORT)
    return report


def show_last_report(bv: object) -> Report | None:
    """Command: show a stored report again (asks which one when both kinds exist)."""
    report = _last_report(bv, "show")
    if report is not None:
        _show_report(bv, report)
    return report


def tag_last_report(bv: object):
    """Command: tag every evidence location of a stored report (one undo step)."""
    report = _last_report(bv, "tag")
    if report is None:
        return None
    run_config, _problems = read_config(bv)
    replace_existing = False
    existing = count_tags(bv)
    if existing:
        answer = interaction.show_message_box(
            TITLE,
            f"This view already has {existing} Library Fingerprint tag(s).\n\n"
            "Yes: remove them first, then tag this report.\nNo: keep them and add only the missing tags.",
            bn.MessageBoxButtonSet.YesNoCancelButtonSet,
            bn.MessageBoxIcon.QuestionIcon,
        )
        if answer == bn.MessageBoxButtonResult.CancelButton:
            return None
        replace_existing = answer == bn.MessageBoxButtonResult.YesButton
    result = tag_report(bv, report, replace_existing=replace_existing, tag_functions=run_config.tag_functions)
    parts = [f"Added {result.added} tag(s) of type 'Library Fingerprint'"]
    if result.functions:
        parts.append(f"{result.functions} of them on functions that reference the evidence")
    if result.removed:
        parts.append(f"removed {result.removed} older tag(s)")
    if result.duplicates:
        parts.append(f"{result.duplicates} location(s) were already tagged")
    if result.skipped:
        parts.append(f"{result.skipped} location(s) were skipped (not mapped, or over the limit of 1000 tags)")
    message = "; ".join(parts) + ". Undo removes them in one step."
    _log("info", message)
    _message(message)
    return result


def remove_evidence_tags(bv: object) -> int:
    """Command: delete every Library Fingerprint tag of the view (one undo step)."""
    removed = remove_tags(bv)
    if removed:
        message = f"Removed {removed} Library Fingerprint tag(s). Undo restores them."
    else:
        message = "There are no Library Fingerprint tags in this view."
    _log("info", message)
    _message(message)
    return removed


_EXPORTS = {
    "json": ("JSON", "*.json", ".libs.json", to_json),
    "md": ("Markdown", "*.md", ".libs.md", lambda report: to_markdown(report)),
    "cyclonedx": ("CycloneDX SBOM", "*.json", ".cdx.json", to_cyclonedx),
    "spdx": ("SPDX SBOM", "*.json", ".spdx.json", to_spdx),
}


def _write(path: str, text: str) -> str | None:
    try:
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
    except OSError as exc:
        _log("error", f"could not write {path}: {exc}")
        _message(f"Could not write {path}: {exc}", error=True)
        return None
    return path


def export_report(bv: object, fmt: str) -> str | None:
    """Write a stored report to a file chosen by the user (``fmt``: json, md, cyclonedx or spdx)."""
    report = _last_report(bv, "export")
    if report is None:
        return None
    label, pattern, suffix, render = _EXPORTS[fmt]
    scope = ".selection" if report.scope else ""
    default = view_name(bv) + scope + suffix
    chosen = interaction.get_save_filename_input(f"Save report as {label}", pattern, default)
    if not chosen:
        return None
    path = os.fspath(chosen)
    if _write(path, render(report)) is None:
        return None
    _log("info", f"wrote the report as {label} to {path}")
    _message(f"Report saved as {label} to {path}.")
    return path


def export_json(bv: object) -> str | None:
    return export_report(bv, "json")


def export_markdown(bv: object) -> str | None:
    return export_report(bv, "md")


def export_cyclonedx(bv: object) -> str | None:
    return export_report(bv, "cyclonedx")


def export_spdx(bv: object) -> str | None:
    return export_report(bv, "spdx")


def export_signatures(bv: object) -> str | None:
    """Command: save the built-in signatures as a signature file to start custom signatures from."""
    chosen = interaction.get_save_filename_input(
        "Save built-in signatures as", "*.json", "lib-fingerprint-signatures.json"
    )
    if not chosen:
        return None
    path = os.fspath(chosen)
    if _write(path, signatures_to_json(SIGNATURES)) is None:
        return None
    _log("info", f"wrote {len(SIGNATURES)} built-in signatures to {path}")
    _message(
        f"Saved {len(SIGNATURES)} built-in signatures to {path}.\n\nEdit the file (keep only what you change; "
        "an entry with the same name replaces a built-in one) and select it in the 'Custom signature file' setting."
    )
    return path


def _report_is_valid(bv: object) -> bool:
    # Called whenever a menu or the command palette is drawn: reads only the small info entries.
    return _has_any_report(bv)


def _tags_are_valid(bv: object) -> bool:
    # Cheap check for menu rendering: the tag type exists once the plugin has tagged this view.
    try:
        return bv.get_tag_type(TAG_TYPE_NAME) is not None  # type: ignore[attr-defined]
    except Exception:  # host API failure: keep the command available
        return True


#: ``(kind, name, description, action, is_valid)`` of every command, in menu order.
COMMANDS: tuple[tuple[str, str, str, Callable[..., object], Callable[..., bool] | None], ...] = (
    ("view", CMD_SCAN, "Find statically linked libraries in the loaded segments and unmapped file data (see settings)",
     scan_binary, None),
    ("range", CMD_SCAN_SELECTION, "Find statically linked libraries in the selected range only", scan_selection,
     _selection_is_valid),
    ("view", CMD_SHOW, "Show the last library report of this view (asks which one if there is also a selection "
     "report)", show_last_report, _report_is_valid),
    ("view", CMD_TAG, "Tag the evidence locations (and referencing functions) of the last whole-binary or "
     "selection report", tag_last_report, _report_is_valid),
    ("view", CMD_REMOVE_TAGS, "Delete every Library Fingerprint tag in this view", remove_evidence_tags,
     _tags_are_valid),
    ("view", CMD_EXPORT_JSON, "Save the last whole-binary or selection report as JSON", export_json,
     _report_is_valid),
    ("view", CMD_EXPORT_MARKDOWN, "Save the last library report as Markdown", export_markdown, _report_is_valid),
    ("view", CMD_EXPORT_CYCLONEDX, "Save the last library report as a CycloneDX 1.5 SBOM", export_cyclonedx,
     _report_is_valid),
    ("view", CMD_EXPORT_SPDX, "Save the last library report as an SPDX 2.3 SBOM", export_spdx, _report_is_valid),
    ("view", CMD_EXPORT_SIGNATURES, "Save the built-in signatures as a template for custom signatures",
     export_signatures, None),
)


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(config.SETTINGS_GROUP, config.SETTINGS_GROUP_TITLE)
    for spec in config.SETTINGS:
        if not settings.register_setting(spec.key, config.setting_properties(spec)):
            _log("warn", f"setting {spec.key} was rejected by Binary Ninja; its default will be used")


def register() -> bool:
    """Register settings and commands once; return False when already registered."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    _register_settings()
    for kind, name, description, action, is_valid in COMMANDS:
        if kind == "range":
            bn.PluginCommand.register_for_range(name, description, action, is_valid)
        elif is_valid is None:
            bn.PluginCommand.register(name, description, action)
        else:
            bn.PluginCommand.register(name, description, action, is_valid)
    return True
