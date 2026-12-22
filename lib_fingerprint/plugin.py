"""Binary Ninja integration: settings registration and plugin commands."""

from __future__ import annotations

import functools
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
    TagResult,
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
_BUSY = "Library Fingerprint is already scanning or tagging this file. Wait for it to finish first."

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
    """Background task that runs ``work(task)`` (cancellable unless ``cancellable`` is false).

    Binary Ninja's thread wrapper calls ``finish()`` after ``run()``; ``run``
    makes sure no exception escapes unreported and always calls ``done``.
    ``outcome`` is what ``work`` returned (a :class:`ScanOutcome` for a scan).
    """

    def __init__(
        self,
        title: str,
        work: Callable[[ScanTask], object],
        done: Callable[[], None] | None = None,
        cancellable: bool = True,
    ) -> None:
        super().__init__(f"{TITLE}: {title}", cancellable)
        self.title = title
        self.outcome: object = None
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


def _start(
    bv: object,
    title: str,
    work: Callable[[ScanTask], object],
    *,
    exclusive: bool,
    busy: str = _BUSY,
    cancellable: bool = True,
) -> ScanTask | None:
    """Run ``work`` in a background task; ``None`` (after telling the user) when the file is busy.

    An ``exclusive`` task (a scan or a tagging run) holds the per-file guard
    while it runs, so two of them never overlap on one file.
    """
    release: Callable[[], None] | None = None
    if exclusive:
        view = _view_key(bv)
        with _RUNNING_LOCK:
            if view in _RUNNING:
                _message(busy)
                return None
            _RUNNING.add(view)
        release = functools.partial(_release, view)
    task = ScanTask(title, work, release, cancellable)
    try:
        task.start()
    except Exception:
        if release is not None:
            release()
        raise
    return task


def _release(view: object) -> None:
    """Let the next scan or tagging run of ``view`` start."""
    with _RUNNING_LOCK:
        _RUNNING.discard(view)


def _finished(task: ScanTask | None) -> object:
    """What ``task`` produced if it has already finished (a synchronous runner), else ``None``."""
    return None if task is None else task.outcome


def _scan(bv: object, title: str, runner: Callable[..., ScanOutcome], key: str) -> ScanTask | None:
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

    busy = (
        "A Library Fingerprint scan is already running for this file. Wait for it to finish "
        "or cancel it in the status bar first."
    )
    return _start(bv, title, work, exclusive=True, busy=busy)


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


def _load_chosen(bv: object, key: str) -> Report | None:
    """The report stored under ``key``, or ``None`` after telling the user why (runs in a background task)."""
    report, problem = load_report(bv, key)
    if problem:
        _log("warn", problem)
        _message(problem.capitalize() + ". Scan the binary again to replace it.", error=True)
        return None
    if report is None:
        _message(_NO_REPORT)
    return report


def show_last_report(bv: object) -> Report | None:
    """Command: show a stored report again (asks which one when both kinds exist).

    The report is loaded and rendered in a background task, since a large
    one takes a while. Returns the report when that task has already
    finished (as with a synchronous task runner; Binary Ninja ignores the
    value), else ``None``.
    """
    key = _choose_report_key(bv, "show")
    if key is None:
        return None

    def work(task: ScanTask) -> Report | None:
        report = _load_chosen(bv, key)
        if report is not None:
            _show_report(bv, report)
        return report

    outcome = _finished(_start(bv, "showing the report", work, exclusive=False, cancellable=False))
    return outcome if isinstance(outcome, Report) else None


def tag_last_report(bv: object) -> TagResult | None:
    """Command: tag every evidence location of a stored report (one undo step).

    The questions are asked here; loading the report and tagging run in a
    background task that no scan of the same file overlaps. Returns the
    :class:`~.bn_adapter.TagResult` when that task has already finished,
    else ``None``.
    """
    key = _choose_report_key(bv, "tag")
    if key is None:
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

    def work(task: ScanTask) -> TagResult | None:
        report = _load_chosen(bv, key)
        if report is None:
            return None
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

    outcome = _finished(_start(bv, "tagging evidence", work, exclusive=True, cancellable=False))
    return outcome if isinstance(outcome, TagResult) else None


def remove_evidence_tags(bv: object) -> int:
    """Command: delete every Library Fingerprint tag of the view (one undo step).

    The tags are listed and removed in a background task (there may be many)
    that holds the same per-file guard as a scan or tagging run, so it never
    overlaps a background tagging task (whose tags it would partly miss).
    Returns how many were removed when that task has already finished, else 0.
    """

    def work(task: ScanTask) -> int:
        removed = remove_tags(bv)
        if removed:
            message = f"Removed {removed} Library Fingerprint tag(s). Undo restores them."
        else:
            message = "There are no Library Fingerprint tags in this view."
        _log("info", message)
        _message(message)
        return removed

    outcome = _finished(_start(bv, "removing evidence tags", work, exclusive=True, cancellable=False))
    return outcome if isinstance(outcome, int) else 0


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
    """Write a stored report to a file chosen by the user (``fmt``: json, md, cyclonedx or spdx).

    The file name is asked here; loading, rendering and writing run in a
    background task. Returns the path when that task has already finished,
    else ``None``.
    """
    key = _choose_report_key(bv, "export")
    if key is None:
        return None
    label, pattern, suffix, render = _EXPORTS[fmt]
    # The small info entry says whether it is a selection report, without loading the report.
    info = report_info(bv, key)
    selection = key == SELECTION_METADATA_KEY or bool(info and info[1])
    default = view_name(bv) + (".selection" if selection else "") + suffix
    chosen = interaction.get_save_filename_input(f"Save report as {label}", pattern, default)
    if not chosen:
        return None
    path = os.fspath(chosen)

    def work(task: ScanTask) -> str | None:
        report = _load_chosen(bv, key)
        if report is None or _write(path, render(report)) is None:
            return None
        _log("info", f"wrote the report as {label} to {path}")
        _message(f"Report saved as {label} to {path}.")
        return path

    outcome = _finished(_start(bv, f"exporting the report as {label}", work, exclusive=False, cancellable=False))
    return outcome if isinstance(outcome, str) else None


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


_SCOPED_GETTERS = {
    "number": "get_double_with_scope",
    "boolean": "get_bool_with_scope",
    "string": "get_string_with_scope",
    "array": "get_string_list_with_scope",
}
_SETTERS = {"number": "set_double", "boolean": "set_bool", "string": "set_string", "array": "set_string_list"}


def _carry_over_legacy_settings(settings: object) -> int:
    """Copy user values saved under the earlier keys (``libfingerprint.*``) to the current keys.

    Every current setting names its earlier key in ``aliases``, and Binary
    Ninja reads a value saved under that key as the current one by itself.
    This covers what aliases cannot: an earlier key that is registered as a
    setting of its own (an older copy of the plugin loaded in the same
    session), whose saved value would otherwise be ignored. A value is copied
    only when the current key has no user value, so a value chosen under the
    current key always wins and running this again copies nothing. Returns
    how many values were copied.
    """
    user = bn.SettingsScope.SettingsUserScope
    copied = 0
    for spec in config.SETTINGS:
        legacy = config.legacy_key(spec.key)
        try:
            read = getattr(settings, _SCOPED_GETTERS[spec.kind])
            _current, scope = read(spec.key, None, user)
            if scope == user:
                continue
            value, legacy_scope = read(legacy, None, user)
            if legacy_scope != user:
                continue
            if getattr(settings, _SETTERS[spec.kind])(spec.key, value, None, user):
                copied += 1
                _log("info", f"carried the value of {legacy} over to {spec.key}")
        except Exception as exc:  # host API failure: the current key keeps its value or default
            _log("warn", f"could not carry {legacy} over to {spec.key}: {exc!r}")
    return copied


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(config.SETTINGS_GROUP, config.SETTINGS_GROUP_TITLE)
    for spec in config.SETTINGS:
        # Registering a key a second time (the plugin loaded twice in one process) also returns False.
        if not settings.register_setting(spec.key, config.setting_properties(spec)) and not settings.contains(spec.key):
            _log("warn", f"setting {spec.key} was rejected by Binary Ninja; its default will be used")
    _carry_over_legacy_settings(settings)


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
