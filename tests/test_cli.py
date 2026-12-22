"""The command-line scanner (python -m lib_fingerprint), which lives outside the core because it does file I/O."""

from __future__ import annotations

import hashlib
import json
import os
import runpy
import sys

import pytest

from lib_fingerprint import cli
from lib_fingerprint.core.errors import ParseError
from lib_fingerprint.core.models import Report
from lib_fingerprint.core.reporter import from_json
from lib_fingerprint.core.scanner import ScanOptions
from lib_fingerprint.core.signatures import SIGNATURES

ZLIB = b"\x7fELF" + bytes(60) + b"deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler\x00incorrect header check\x00"


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(ZLIB)
    return path


def run(capsys, *args):
    status = cli.main([str(arg) for arg in args])
    captured = capsys.readouterr()
    return status, captured.out, captured.err


def test_text_output(sample, capsys):
    status, out, err = run(capsys, sample)
    assert status == 0 and err == ""
    assert out.startswith("Library fingerprint: sample.bin\n")
    assert "zlib 1.3.1 [compression]" in out and "Offsets are file offsets." in out
    assert "File: ELF, SHA-256 " + hashlib.sha256(ZLIB).hexdigest() + "." in out


def test_json_output_round_trips(sample, capsys):
    status, out, _err = run(capsys, sample, "--format", "json")
    report = from_json(out)
    assert status == 0 and report.address_space == "file" and report.file_format == "ELF"
    assert [m.lib for m in report.matches] == ["zlib"]
    assert report.sha256 == hashlib.sha256(ZLIB).hexdigest()
    assert dict(report.settings)["data"] == "raw"


@pytest.mark.parametrize("fmt,marker", [("markdown", "# Library fingerprint"), ("cyclonedx", '"bomFormat"'), ("spdx", '"spdxVersion"')])
def test_other_formats(sample, capsys, fmt, marker):
    status, out, _err = run(capsys, sample, "-f", fmt)
    assert status == 0 and marker in out


def test_output_file(sample, tmp_path, capsys):
    target = tmp_path / "out.json"
    status, out, _err = run(capsys, sample, "-f", "json", "-o", target)
    assert status == 0 and out == ""
    assert [m.lib for m in from_json(target.read_text()).matches] == ["zlib"]


def test_usage_errors(sample, capsys):
    with pytest.raises(SystemExit) as info:
        cli.main([str(sample), str(sample), "-o", "x.json"])
    assert info.value.code == 2
    with pytest.raises(SystemExit):
        cli.main([str(sample), "--max-mib", "0"])
    with pytest.raises(SystemExit):
        cli.main([str(sample), "--min-confidence", "2"])
    with pytest.raises(SystemExit):
        cli.main([])
    capsys.readouterr()


def test_missing_file_is_an_error_but_others_are_scanned(sample, tmp_path, capsys):
    status, out, err = run(capsys, tmp_path / "missing.bin", sample)
    assert status == 1 and "missing.bin" in err and "zlib 1.3.1" in out


def test_custom_signatures_and_disabling(sample, tmp_path, capsys):
    sigfile = tmp_path / "sigs.json"
    sigfile.write_text(json.dumps({
        "format": "lib-fingerprint-signatures",
        "format_version": 2,
        "signatures": [
            {"name": "ELF magic", "version_patterns": [{"regex": r"deflate (\d+\.\d+)\.1 Copyright"}]},
            {"name": "OpenSSL", "disabled": True},
        ],
    }))
    status, out, _err = run(capsys, sample, "-s", sigfile, "-d", "zlib", "-d", "nosuchlib")
    assert status == 0
    assert "ELF magic 1.3" in out and "zlib 1.3.1" not in out
    assert "Loaded 1 custom signature(s)" in out
    assert "Unknown names in the disabled list: nosuchlib." in out
    assert "Disabled: zlib, nosuchlib, OpenSSL." in out


def test_bad_signature_file(sample, tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{")
    status, out, err = run(capsys, sample, "-s", bad)
    assert status == 1 and out == "" and "were not loaded" in err
    status, _out, err = run(capsys, sample, "-s", tmp_path / "absent.json")
    assert status == 1 and "were not loaded" in err


def test_oversized_signature_file(sample, tmp_path, capsys, monkeypatch):
    big = tmp_path / "big.json"
    big.write_text("{}")
    monkeypatch.setattr(cli, "MAX_SIGNATURE_FILE_BYTES", 1)
    status, _out, err = run(capsys, sample, "-s", big)
    assert status == 1 and "larger than 1 bytes" in err


def test_scan_file_chunks_limits_and_notes(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CHUNK_SIZE", 64)
    monkeypatch.setattr(cli, "CHUNK_OVERLAP", 16)
    path = tmp_path / "big.bin"
    data = b"MZ" + bytes(90) + b"incorrect header check\x00invalid distance too far back\x00" + bytes(200)
    path.write_bytes(data)
    report = cli.scan_file(str(path), SIGNATURES, ScanOptions(), max_bytes=1 << 20, notes=("n",))
    assert isinstance(report, Report) and report.file_format == "PE" and report.notes == ("n",)
    assert [m.lib for m in report.matches] == ["zlib"]  # strings across chunk boundaries are found
    assert report.sha256 == hashlib.sha256(data).hexdigest()
    limited = cli.scan_file(str(path), SIGNATURES, ScanOptions(), max_bytes=100)
    assert "Only the first 0 MiB were scanned." in limited.notes
    assert limited.sha256 == hashlib.sha256(data).hexdigest()  # the whole file is hashed anyway
    assert limited.stats.bytes_scanned < len(data)


def test_scan_file_notes_pointer_format_go(tmp_path):
    from lib_fingerprint.core.extractors import build_go_pointer_header

    path = tmp_path / "go116"
    path.write_bytes(bytes(16) + build_go_pointer_header(0x1000, 0x2000) + bytes(16))
    report = cli.scan_file(str(path), SIGNATURES, ScanOptions())
    assert any("pre-1.18 pointer format needs virtual addresses" in note for note in report.notes)


@pytest.mark.parametrize(
    "head,expected",
    [
        (b"\x7fELF", "ELF"),
        (b"MZ\x90\x00", "PE"),
        (b"\xcf\xfa\xed\xfe", "Mach-O"),
        (b"\xca\xfe\xba\xbe", "Mach-O universal"),
        (b"\x00\x00\x00\x00", ""),
    ],
)
def test_file_format(head, expected):
    assert cli._file_format(head) == expected


def test_module_entry_point(sample, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["lib_fingerprint", str(sample), "-f", "json"])
    # runpy executes the module afresh; an already imported copy would only trigger a warning.
    monkeypatch.delitem(sys.modules, "lib_fingerprint.__main__", raising=False)
    with pytest.raises(SystemExit) as info:
        runpy.run_module("lib_fingerprint", run_name="__main__")
    assert info.value.code == 0
    assert '"format": "lib-fingerprint-report"' in capsys.readouterr().out


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as info:
        cli.main(["--version"])
    assert info.value.code == 0
    assert "1.2.4" in capsys.readouterr().out


def test_no_wide_and_string_options(tmp_path, capsys):
    path = tmp_path / "wide.bin"
    path.write_bytes("incorrect header check".encode("utf-16-le") + b"\x00\x00")
    status, out, _err = run(capsys, path, "--min-strings", "1", "--min-confidence", "0")
    assert status == 0 and "zlib unknown version" in out and "(UTF-16LE)" in out
    status, out, _err = run(capsys, path, "--min-strings", "1", "--min-confidence", "0", "--no-wide")
    assert status == 0 and "No known libraries were detected." in out
    status, out, _err = run(capsys, path, "--constants-alone")
    assert "constants alone on" in out
    assert os.path.exists(path)


# ------------------------------------------------------------------ several files


@pytest.fixture
def two_samples(tmp_path):
    first = tmp_path / "a" / "same.bin"
    second = tmp_path / "b" / "same.bin"
    for path in (first, second):
        path.parent.mkdir()
        path.write_bytes(ZLIB)
    return first, second


@pytest.mark.parametrize("fmt", ["json", "cyclonedx", "spdx"])
def test_several_files_give_one_json_array(two_samples, capsys, fmt):
    status, out, _err = run(capsys, *two_samples, "-f", fmt)
    documents = json.loads(out)  # valid JSON, not documents back to back
    assert status == 0 and isinstance(documents, list) and len(documents) == 2
    if fmt == "json":
        assert [from_json(json.dumps(doc)).source for doc in documents] == ["same.bin", "same.bin"]


def test_one_file_stays_a_single_document(sample, capsys):
    _status, out, _err = run(capsys, sample, "-f", "cyclonedx")
    assert isinstance(json.loads(out), dict)


def test_json_array_skips_unreadable_files(sample, tmp_path, capsys):
    status, out, err = run(capsys, tmp_path / "missing.bin", sample, "-f", "json")
    assert status == 1 and "missing.bin" in err
    assert len(json.loads(out)) == 1
    status, out, _err = run(capsys, tmp_path / "missing.bin", tmp_path / "gone.bin", "-f", "json")
    assert status == 1 and json.loads(out) == []


def test_text_formats_are_still_concatenated(two_samples, capsys):
    _status, out, _err = run(capsys, *two_samples)
    assert out.count("Library fingerprint: same.bin\n") == 2


def test_output_dir_writes_one_file_per_input(two_samples, tmp_path, capsys):
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    status, out, _err = run(capsys, *two_samples, "-f", "cyclonedx", "--output-dir", out_dir)
    assert status == 0 and out == ""
    # Inputs with the same name do not overwrite each other.
    assert sorted(p.name for p in out_dir.iterdir()) == ["same-2.bin.cdx.json", "same.bin.cdx.json"]
    for path in out_dir.iterdir():
        assert json.loads(path.read_text())["bomFormat"] == "CycloneDX"
    status, _out, _err = run(capsys, two_samples[0], "-f", "markdown", "--output-dir", out_dir)
    assert (out_dir / "same.bin.libs.md").read_text().startswith("# Library fingerprint")


def test_output_dir_errors(sample, tmp_path, capsys):
    with pytest.raises(SystemExit) as info:
        cli.main([str(sample), "--output-dir", str(tmp_path / "nope")])
    assert info.value.code == 2
    with pytest.raises(SystemExit) as info:
        cli.main([str(sample), "-o", "x.json", "--output-dir", str(tmp_path)])
    assert info.value.code == 2
    (tmp_path / "sample.bin.libs.txt").mkdir()  # the target name is taken by a directory
    status, _out, err = run(capsys, sample, "--output-dir", tmp_path)
    assert status == 1 and "sample.bin.libs.txt" in err


def test_json_array_helper():
    assert cli._json_array([]) == "[]\n"
    assert json.loads(cli._json_array(['{\n  "a": 1\n}\n', "[2]\n"])) == [{"a": 1}, [2]]


# ------------------------------------------------------------------ hardening


def test_many_disabled_names_still_give_a_report(sample, capsys):
    args = [sample, "-f", "json"]
    for number in range(200):
        args += ["-d", f"no-such-library-{number:03d}"]
    status, out, err = run(capsys, *args)
    assert status == 0 and err == ""
    report = from_json(out)
    assert all(len(note) <= 1024 for note in report.notes)
    assert "Disabled: no-such-library-000" in report.notes[-1] and report.notes[-1].endswith(" and 184 more.")
    assert any(note.startswith("Unknown names in the disabled list: ") for note in report.notes)


def test_signature_file_must_be_a_regular_file(sample, tmp_path, capsys):
    status, out, err = run(capsys, sample, "-s", tmp_path)
    assert status == 1 and out == "" and "not a regular file" in err


def test_a_parse_error_while_scanning_is_reported_without_a_traceback(sample, tmp_path, capsys, monkeypatch):
    def broken(path, *args, **kwargs):
        raise ParseError("bad region")

    monkeypatch.setattr(cli, "scan_file", broken)
    status, out, err = run(capsys, sample)
    assert status == 1 and out == "" and err == f"error: {sample}: bad region\n"


def test_output_dir_numbers_names_that_differ_only_in_case(tmp_path, capsys):
    first = tmp_path / "a" / "Sample.bin"
    second = tmp_path / "b" / "sample.bin"
    for path in (first, second):
        path.parent.mkdir()
        path.write_bytes(ZLIB)
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    status, out, _err = run(capsys, first, second, "-f", "json", "--output-dir", out_dir)
    assert status == 0 and out == ""
    # Case-insensitive file systems (macOS, Windows) would otherwise let the second overwrite the first.
    assert sorted(p.name for p in out_dir.iterdir()) == ["Sample.bin.libs.json", "sample-2.bin.libs.json"]


def test_a_device_or_fifo_is_refused_before_it_is_read(sample, tmp_path, monkeypatch, capsys):
    # /dev/zero would be hashed forever and a FIFO without a writer blocks in open().
    with pytest.raises(ParseError, match="not a regular file"):
        cli.scan_file(str(tmp_path), SIGNATURES, ScanOptions())
    real_stat = os.stat

    class Device:
        st_mode = 0o020666  # a character device
        st_size = 0

    def fake_stat(path, *args, **kwargs):
        return Device() if str(path) == str(sample) else real_stat(path, *args, **kwargs)

    monkeypatch.setattr(cli.os, "stat", fake_stat)
    with pytest.raises(ParseError, match="not a regular file"):  # before the scan would read the device
        cli.scan_file(str(sample), SIGNATURES, ScanOptions(), max_bytes=1 << 20)
    monkeypatch.undo()
    status, out, err = run(capsys, "--max-mib", "1", tmp_path)
    assert status == 1 and out == "" and "not a regular file" in err
