"""Plugin commands against the fake Binary Ninja API (registration, scans, reports, tags, exports)."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest

from lib_fingerprint import plugin
from lib_fingerprint.bn_adapter import METADATA_KEY, SELECTION_METADATA_KEY, TAG_TYPE_NAME, load_report, store_report
from lib_fingerprint.core import config
from lib_fingerprint.core.models import Hit, LibMatch, Report
from lib_fingerprint.core.reporter import from_json
from lib_fingerprint.core.sigfile import signatures_from_json
from lib_fingerprint.core.signatures import SIGNATURES

ZLIB_TEXT = (
    b"\x00" * 16 + b"deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler\x00"
    b"incorrect header check\x00invalid distance too far back\x00"
)


@pytest.fixture(autouse=True)
def settings_registered():
    plugin._register_settings()
    plugin._RUNNING.clear()
    yield
    plugin._RUNNING.clear()


def view(data=ZLIB_TEXT):
    return bn.FakeBinaryView(data, start=0x400000, filename="/samples/app.exe", view_type="PE")


def messages():
    return [text for _title, text in bn.MESSAGES]


# ------------------------------------------------------------------ registration


def test_register_once_with_enablement_callbacks():
    plugin._REGISTERED = False
    try:
        assert plugin.register() is True
        assert plugin.register() is False
    finally:
        plugin._REGISTERED = False
    registered = {entry["name"]: entry for entry in bn.PluginCommand.registered}
    assert list(registered) == [name for _kind, name, _desc, _action, _valid in plugin.COMMANDS]
    assert registered[plugin.CMD_SCAN]["is_valid"] is None
    assert registered[plugin.CMD_SCAN_SELECTION]["kind"] == "range"
    for name in (plugin.CMD_SHOW, plugin.CMD_TAG, plugin.CMD_EXPORT_JSON, plugin.CMD_EXPORT_MARKDOWN,
                 plugin.CMD_EXPORT_CYCLONEDX, plugin.CMD_EXPORT_SPDX):
        assert registered[name]["is_valid"] is plugin._report_is_valid
    assert registered[plugin.CMD_REMOVE_TAGS]["is_valid"] is plugin._tags_are_valid
    assert registered[plugin.CMD_EXPORT_SIGNATURES]["is_valid"] is None
    assert set(bn.Settings.schema) == {spec.key for spec in config.SETTINGS}
    assert "unmapped file data" in registered[plugin.CMD_SCAN]["description"]


def test_rejected_settings_are_logged(monkeypatch):
    bn.reset_fake_state()
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, props: False)
    plugin._register_settings()
    assert any("was rejected by Binary Ninja" in text for _level, text in bn.LOG)


def test_menu_enablement():
    bv = view()
    assert not plugin._report_is_valid(bv) and not plugin._tags_are_valid(bv)
    store_report(bv, Report(), False, SELECTION_METADATA_KEY)
    assert plugin._report_is_valid(bv)
    bv.create_tag_type(TAG_TYPE_NAME, "x")
    assert plugin._tags_are_valid(bv)

    class Failing:
        def get_tag_type(self, name):
            raise RuntimeError("x")

    assert plugin._tags_are_valid(Failing())
    assert plugin._selection_is_valid(bv, 0, 1) and not plugin._selection_is_valid(bv, 0, 0)


# ------------------------------------------------------------------ scans


def test_scan_binary_stores_and_shows_a_linked_report():
    bv = view()
    task = plugin.scan_binary(bv)
    assert task.finished and task.error is None
    report, _problem = load_report(bv)
    assert [m.lib for m in report.matches] == ["zlib"] and report.scope == ""
    assert bv.metadata_persistent[METADATA_KEY] is True
    (title, markdown, plaintext) = bv.reports[0]
    assert title == "Library Fingerprint - app.exe"
    assert "[0x400010](binaryninja://?expr=0x400010)" in markdown
    assert "zlib 1.3.1 [compression]" in plaintext
    assert any("1 library detected: zlib 1.3.1" in text for _level, text in bn.LOG)
    assert task.progress_history[-1] == "Library Fingerprint: scanning app.exe (100%)"
    assert plugin._RUNNING == set()


def test_scan_without_persistence():
    bn.Settings().set_bool(config.KEY_STORE_RESULTS, False)
    bv = view()
    plugin.scan_binary(bv)
    assert bv.metadata_persistent[METADATA_KEY] is False


def test_selection_scan_keeps_the_whole_binary_report():
    bv = view()
    plugin.scan_binary(bv)
    full = load_report(bv)[0]
    plugin.scan_selection(bv, 0x400010, 0x60)
    assert load_report(bv)[0] == full
    selection = load_report(bv, SELECTION_METADATA_KEY)[0]
    assert selection.scope == "selection 0x400010-0x400070"
    assert bv.metadata_persistent[SELECTION_METADATA_KEY] is False
    assert bv.reports[-1][0] == "Library Fingerprint - app.exe (selection 0x400010-0x400070)"


def test_setting_problems_and_custom_signature_failures_reach_the_report(tmp_path):
    settings = bn.Settings()
    settings.set_double(config.KEY_MIN_CONFIDENCE, 7.0)
    settings.set_string(config.KEY_CUSTOM_SIGNATURES, str(tmp_path / "missing.json"))
    bv = view()
    plugin.scan_binary(bv)
    report = load_report(bv)[0]
    assert any(note.startswith("Setting problem: libfingerprint.minConfidence: 7.0 is outside") for note in report.notes)
    assert any("were NOT loaded" in note for note in report.notes)
    assert any("were NOT loaded" in text for text in messages())
    assert bn.MESSAGE_DETAILS[-1][3] == bn.MessageBoxIcon.ErrorIcon
    assert any(level == "warn" and "NOT loaded" in text for level, text in bn.LOG)


def test_loaded_custom_signatures_are_noted(tmp_path):
    path = tmp_path / "sigs.json"
    path.write_text(json.dumps({"format": "lib-fingerprint-signatures", "format_version": 2,
                                "signatures": [{"name": "OpenSSL", "disabled": True}]}))
    bn.Settings().set_string(config.KEY_CUSTOM_SIGNATURES, str(path))
    bv = view()
    plugin.scan_binary(bv)
    report = load_report(bv)[0]
    assert f"Loaded 0 custom signature(s) from {path}." in report.notes
    assert "Disabled signatures: OpenSSL." in report.notes
    assert messages() == []


def test_a_second_scan_of_the_same_file_is_refused():
    bv = view()
    plugin._RUNNING.add(plugin._view_key(bv))
    assert plugin.scan_binary(bv) is None
    assert messages() == [
        "A Library Fingerprint scan is already running for this file. Wait for it to finish or cancel it in "
        "the status bar first."
    ]
    assert METADATA_KEY not in bv.metadata
    other = view()
    assert plugin.scan_binary(other) is not None  # another file is not blocked


def test_failing_scan_shows_an_error_and_releases_the_guard(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(plugin, "scan_view", broken)
    bv = view()
    task = plugin.scan_binary(bv)
    assert isinstance(task.error, RuntimeError)
    assert messages() == ["Scanning app.exe failed: disk on fire\n\nSee the log for details."]
    assert bn.MESSAGE_DETAILS[-1][3] == bn.MessageBoxIcon.ErrorIcon
    assert plugin._RUNNING == set()
    assert any(level == "error" and "Traceback" in text for level, text in bn.LOG)


def test_task_start_failure_releases_the_guard(monkeypatch):
    def boom(self):
        raise RuntimeError("no threads")

    monkeypatch.setattr(plugin.ScanTask, "start", boom)
    with pytest.raises(RuntimeError):
        plugin.scan_binary(view())
    assert plugin._RUNNING == set()


def test_cancelled_scan_stores_nothing(monkeypatch):
    original = plugin.ScanTask.is_cancelled
    monkeypatch.setattr(plugin.ScanTask, "is_cancelled", lambda self: True)
    bv = view()
    task = plugin.scan_binary(bv)
    assert task.outcome.cancelled and METADATA_KEY not in bv.metadata and bv.reports == []
    assert any("cancelled; nothing was stored" in text for _level, text in bn.LOG)
    monkeypatch.setattr(plugin.ScanTask, "is_cancelled", original)


def test_view_key_prefers_the_session():
    bv = view()
    assert plugin._view_key(bv) == ("session", bv.file.session_id)

    class NoSession:
        class file:
            pass

    assert plugin._view_key(NoSession())[0] == "file"

    class Bare:
        pass

    assert plugin._view_key(Bare())[0] == "view"


def test_progress_text():
    task = plugin.ScanTask("scanning x", lambda task: None)
    task.set_progress(5, 10)
    assert task.progress == "Library Fingerprint: scanning x (50%)"
    task.set_progress(0, 0)
    assert task.progress.endswith("(100%)")
    task.set_progress(20, 10)
    assert task.progress.endswith("(100%)")


def test_report_falls_back_to_the_global_viewer():
    class NoViewer:
        class file:
            filename = "/x/y.bin"

    plugin._show_report(NoViewer(), Report(source="y.bin"))
    assert bn.REPORTS[-1][0] == "Library Fingerprint - y.bin"


# ------------------------------------------------------------------ stored report commands


def test_show_last_report_messages():
    bv = view()
    assert plugin.show_last_report(bv) is None
    assert messages() == ["No report yet: run 'Library Fingerprint > Scan binary' first."]
    bv.metadata[METADATA_KEY] = "{"
    assert plugin.show_last_report(bv) is None
    assert messages()[-1].startswith("The stored report is damaged") and messages()[-1].endswith(
        "Scan the binary again to replace it."
    )


def test_show_last_report_uses_the_only_stored_report():
    bv = view()
    store_report(bv, Report(source="sel", scope="selection 0x1-0x2"), False, SELECTION_METADATA_KEY)
    assert plugin.show_last_report(bv).scope == "selection 0x1-0x2"
    assert [kind for kind, _args in bn.PROMPTS] == []  # nothing to choose


def test_stored_report_commands_ask_which_report_when_both_exist():
    bv = view()
    store_report(bv, Report(source="full", created="2026-01-01T00:00:00Z"))
    store_report(bv, Report(source="sel", scope="selection 0x1-0x2", created="2026-01-02T00:00:00Z"), False,
                 SELECTION_METADATA_KEY)
    # The more recent (selection) report is offered first.
    bn.ANSWERS["choice"].append(0)
    assert plugin.show_last_report(bv).source == "sel"
    kind, (prompt, title, choices) = bn.PROMPTS[-1]
    assert kind == "choice" and prompt == "Report to show:" and title == "Library Fingerprint"
    assert choices == (
        "Selection report (selection 0x1-0x2), scanned 2026-01-02T00:00:00Z",
        "Whole-binary report, scanned 2026-01-01T00:00:00Z",
    )
    bn.ANSWERS["choice"].append(1)
    assert plugin.show_last_report(bv).source == "full"
    # Cancelling the choice does nothing (no message box either).
    bn.MESSAGES.clear()
    assert plugin.show_last_report(bv) is None and messages() == []
    bn.ANSWERS["choice"].append(7)  # out of range: treated as cancelled
    assert plugin.show_last_report(bv) is None


def test_selection_report_can_be_tagged_and_exported_after_a_whole_binary_scan(tmp_path):
    bv = view()
    store_report(bv, Report(source="full", created="2026-01-01T00:00:00Z"))
    store_report(bv, Report(matches=tagged_report().matches, scope="selection 0x400000-0x400100",
                            created="2026-01-03T00:00:00Z"), False, SELECTION_METADATA_KEY)
    bn.ANSWERS["choice"].append(0)
    result = plugin.tag_last_report(bv)
    assert result.added == 1 and bn.PROMPTS[-1][1][0] == "Report to tag:"
    target = tmp_path / "out.json"
    bn.ANSWERS["choice"].append(0)
    bn.ANSWERS["save_filename"].append(str(target))
    assert plugin.export_json(bv) == str(target)
    assert from_json(target.read_text()).scope == "selection 0x400000-0x400100"
    assert bn.PROMPTS[-2][1][0] == "Report to export:"
    # The default file name says it is the selection report.
    assert bn.PROMPTS[-1][1][2].endswith(".selection.libs.json")


def tagged_report():
    return Report(matches=(LibMatch("zlib", "1.3", 0.9, ("e",), ("1.3",), "compression",
                                    (Hit("string", 0x400010, 5, "x"),)),))


def test_tag_command_without_existing_tags():
    bv = view()
    store_report(bv, tagged_report())
    result = plugin.tag_last_report(bv)
    assert result.added == 1 and len(bv.tags) == 1
    assert messages() == ["Added 1 tag(s) of type 'Library Fingerprint'. Undo removes them in one step."]
    assert plugin.tag_last_report(view()) is None


def test_tag_command_asks_before_touching_existing_tags():
    bv = view()
    store_report(bv, tagged_report())
    plugin.tag_last_report(bv)
    bn.MESSAGES.clear()
    bn.ANSWERS["message"].append(bn.MessageBoxButtonResult.CancelButton)
    assert plugin.tag_last_report(bv) is None and len(bv.tags) == 1
    assert messages()[0].startswith("This view already has 1 Library Fingerprint tag(s).")
    bn.ANSWERS["message"].append(bn.MessageBoxButtonResult.NoButton)
    result = plugin.tag_last_report(bv)
    assert (result.added, result.duplicates, result.removed) == (0, 1, 0)
    assert "1 location(s) were already tagged" in messages()[-1]
    bn.ANSWERS["message"].append(bn.MessageBoxButtonResult.YesButton)
    result = plugin.tag_last_report(bv)
    assert (result.added, result.removed) == (1, 1) and len(bv.tags) == 1
    assert "removed 1 older tag(s)" in messages()[-1]


def test_tag_command_reports_functions_and_skips():
    bv = bn.FakeBinaryView(ZLIB_TEXT, start=0x400000, filename="/samples/app.exe", functions=[(0x400040, "f")])
    bv.code_refs = {0x400010: [0x400040]}
    store_report(bv, Report(matches=(LibMatch("zlib", "1.3", 0.9, ("e",), ("1.3",), "compression",
                                              (Hit("string", 0x400010, 5, "x"), Hit("string", 0x10, 1, "y"))),)))
    result = plugin.tag_last_report(bv)
    assert result.functions == 1
    assert "1 of them on functions that reference the evidence" in messages()[-1]
    assert "1 location(s) were skipped (not mapped, or over the limit of 1000 tags)" in messages()[-1]
    bn.Settings().set_bool(config.KEY_TAG_FUNCTIONS, False)
    fresh = bn.FakeBinaryView(ZLIB_TEXT, start=0x400000, functions=[(0x400040, "f")])
    fresh.code_refs = {0x400010: [0x400040]}
    store_report(fresh, tagged_report())
    assert plugin.tag_last_report(fresh).functions == 0


def test_remove_tags_command():
    bv = view()
    assert plugin.remove_evidence_tags(bv) == 0
    assert messages() == ["There are no Library Fingerprint tags in this view."]
    store_report(bv, tagged_report())
    plugin.tag_last_report(bv)
    assert plugin.remove_evidence_tags(bv) == 1
    assert messages()[-1] == "Removed 1 Library Fingerprint tag(s). Undo restores them."
    assert bv.tags == []


# ------------------------------------------------------------------ exports


@pytest.mark.parametrize(
    "fmt,action,pattern,suffix,marker",
    [
        ("json", plugin.export_json, "*.json", ".libs.json", '"format": "lib-fingerprint-report"'),
        ("md", plugin.export_markdown, "*.md", ".libs.md", "# Library fingerprint: app.exe"),
        ("cyclonedx", plugin.export_cyclonedx, "*.json", ".cdx.json", '"bomFormat": "CycloneDX"'),
        ("spdx", plugin.export_spdx, "*.json", ".spdx.json", '"spdxVersion": "SPDX-2.3"'),
    ],
)
def test_exports(tmp_path, fmt, action, pattern, suffix, marker):
    bv = view()
    plugin.scan_binary(bv)
    target = tmp_path / ("out" + suffix)
    bn.ANSWERS["save_filename"].append(str(target))
    assert action(bv) == str(target)
    kind, (prompt, ext, default) = bn.PROMPTS[-1]
    assert kind == "save_filename" and ext == pattern and default == "app.exe" + suffix
    text = target.read_text(encoding="utf-8")
    assert marker in text and "binaryninja://" not in text
    assert messages()[-1].startswith("Report saved as ") and messages()[-1].endswith(f"to {target}.")


def test_export_of_a_selection_report_is_named_so(tmp_path):
    bv = view()
    plugin.scan_selection(bv, 0x400000, 0x40)
    bn.ANSWERS["save_filename"].append(str(tmp_path / "s.json"))
    plugin.export_json(bv)
    assert bn.PROMPTS[-1][1][2] == "app.exe.selection.libs.json"
    assert from_json((tmp_path / "s.json").read_text()).scope.startswith("selection ")


def test_export_cancel_and_failures(tmp_path):
    bv = view()
    assert plugin.export_json(bv) is None  # no report yet
    store_report(bv, Report())
    assert plugin.export_json(bv) is None  # dialog cancelled
    bn.ANSWERS["save_filename"].append(str(tmp_path / "missing-dir" / "x.json"))
    assert plugin.export_json(bv) is None
    assert messages()[-1].startswith("Could not write ")
    assert bn.MESSAGE_DETAILS[-1][3] == bn.MessageBoxIcon.ErrorIcon


def test_export_built_in_signatures(tmp_path):
    target = tmp_path / "sigs.json"
    bn.ANSWERS["save_filename"].append(str(target))
    assert plugin.export_signatures(view()) == str(target)
    assert signatures_from_json(target.read_text()) == SIGNATURES
    assert bn.PROMPTS[-1][1] == ("Save built-in signatures as", "*.json", "lib-fingerprint-signatures.json")
    assert messages()[-1].startswith(f"Saved {len(SIGNATURES)} built-in signatures to {target}.")
    assert plugin.export_signatures(view()) is None
    bn.ANSWERS["save_filename"].append(str(tmp_path / "no" / "x.json"))
    assert plugin.export_signatures(view()) is None


def test_summary_wording():
    many = Report(matches=tuple(LibMatch(f"lib{i}", None, 0.5) for i in range(10))
                  + (LibMatch("m", None, 0.9, category="go-module"),))
    assert plugin._summary(many) == (
        "10 libraries detected: lib0, lib1, lib2, lib3, lib4, lib5, lib6, lib7 and 2 more; 1 Go module(s)/Rust crate(s)"
    )
    assert plugin._summary(Report()) == "0 libraries detected"


def test_menu_checks_do_not_copy_the_stored_report():
    class Counting(bn.FakeBinaryView):
        queries: list[str] = []

        def query_metadata(self, key):
            self.queries.append(key)
            return super().query_metadata(key)

    bv = Counting(ZLIB_TEXT, start=0x400000)
    bv.queries = []
    assert not plugin._report_is_valid(bv)
    store_report(bv, tagged_report())
    bv.queries.clear()
    for _ in range(10):  # every menu or command-palette refresh
        assert plugin._report_is_valid(bv)
    assert METADATA_KEY not in bv.queries and SELECTION_METADATA_KEY not in bv.queries
