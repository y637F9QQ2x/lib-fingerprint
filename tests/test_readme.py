"""The README describes the plugin as it is (signature count, commands, settings, example file)."""

from __future__ import annotations

import os
import re

from lib_fingerprint import plugin
from lib_fingerprint.core import config
from lib_fingerprint.core.sigfile import parse_signature_file
from lib_fingerprint.core.signatures import SIGNATURES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def readme() -> str:
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        return handle.read()


def test_signature_count_is_current():
    assert f"- {len(SIGNATURES)} built-in signatures" in readme()


def test_every_command_is_documented():
    text = readme()
    for _kind, name, _description, _action, _valid in plugin.COMMANDS:
        label = name.split("\\", 1)[1].split("\\")[-1]
        assert f"`{label}" in text or label in text, label


def test_every_setting_is_documented():
    text = readme()
    for spec in config.SETTINGS:
        assert f"| {spec.title} |" in text, spec.title


def test_every_command_is_documented_with_its_menu_path():
    text = readme()
    for _kind, name, _description, _action, _valid in plugin.COMMANDS:
        path = "Plugins > " + name.replace("\\", " > ")
        if path.endswith(("Markdown...", "SPDX SBOM...")):
            # Second entries of a submenu share a row with the first: "... > JSON...` / `Markdown...`".
            assert f"/ `{name.rsplit(chr(92), 1)[1]}`" in text, path
            continue
        assert f"`{path}`" in text, path


def test_every_setting_key_is_documented_next_to_its_title():
    text = readme()
    for spec in config.SETTINGS:
        assert f"| {spec.title} | `{spec.key}` |" in text, spec.key


def section(title: str) -> str:
    text = readme()
    start = text.index(f"\n## {title}\n")
    end = text.find("\n## ", start + 1)
    return text[start : end if end != -1 else len(text)]


def test_the_readme_credits_the_prior_art():
    text = readme()
    for name in ("Karta", "github.com/CheckPointSW/Karta", "Check Point Research", "cve-bin-tool",
                 "github.com/intel/cve-bin-tool", "syft", "github.com/anchore/syft", "debug/buildinfo",
                 "go version -m"):
        assert name in text, name
    assert "No code from these projects is used" in text
    assert "not affiliated with or endorsed by" in text


def test_the_prior_art_names_each_license_and_claims_no_superiority():
    prior = section("Prior art")
    for owner, license_name in (("Check Point Research", "MIT"), ("Intel", "GPL-3.0-or-later"),
                                ("Anchore", "Apache-2.0"), ("Go Authors", "BSD-3-Clause")):
        assert owner in prior and license_name in prior, owner
    assert "Many thanks" in prior
    assert "not taken from cve-bin-tool's checkers, Karta's identifiers or syft's" in prior
    words = set(re.findall(r"[a-z]+", prior.lower()))
    assert not words & {"first", "only", "best", "better", "faster", "superior", "unlike", "outperforms"}


def test_the_license_section_ends_the_readme_and_points_to_the_provenance():
    text = readme()
    assert text.endswith("\n\nMIT, see [LICENSE](LICENSE).\n")
    assert "Kazuma Matsumoto" not in text
    license_section = section("License")
    assert "lib_fingerprint/core/PROVENANCE.md" in license_section and "public domain" in license_section
    provenance = os.path.join(ROOT, "lib_fingerprint", "core", "PROVENANCE.md")
    with open(provenance, encoding="utf-8") as handle:
        notes = handle.read()
    for name in ("signatures.py", "constants.py", "releases.py", "cve-bin-tool", "Karta", "syft",
                 "sqlite.org/chronology.html", "FIPS-197", "FIPS 180-4", "RFC 1951"):
        assert name in notes, name


def test_the_limitations_record_the_tables_left_out_for_licence_reasons():
    limitations = section("Limitations")
    assert "bzip2's block randomisation table and Brotli's" in limitations
    assert "would have to be copied" in limitations


def test_the_readme_shows_the_command_line_and_the_settings_migration():
    text = readme()
    assert "python -m lib_fingerprint FILE..." in text
    assert "python -m lib_fingerprint.core FILE" not in text
    assert "(keys `lib_fingerprint.*`)" in text and "`libfingerprint.*`" in text


def test_no_personal_paths_in_shipped_text_files():
    # Built from pieces so that this file does not match itself.
    homes = ["/" + name + "/" for name in ("home", "Users", "root")]
    patterns = re.compile(
        r"[A-Za-z]:[\\/](?:Users|Tools)[\\/]|" + "|".join(re.escape(home) for home in homes)
    )
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories
                             if name not in (".git", "__pycache__", ".pytest_cache", "htmlcov")]
        for name in files:
            if not name.endswith((".py", ".md", ".json", ".toml", ".yml", ".txt", ".gitignore", ".gitattributes")):
                continue
            path = os.path.join(directory, name)
            with open(path, encoding="utf-8") as handle:
                found = patterns.search(handle.read())
            assert found is None, (os.path.relpath(path, ROOT), found and found.group(0))


def test_the_readme_has_the_required_sections_and_ci_commands():
    text = readme()
    headings = [line for line in text.split("\n") if line.startswith("## ")]
    for heading in ("## Installation", "## Usage", "## Limitations", "## Prior art", "## Development", "## License"):
        assert heading in headings, heading
    assert headings.index("## Prior art") < headings.index("## Development") < headings.index("## License")
    for command in ('python -m pip install pytest "coverage[toml]"', "python -m coverage run -m pytest tests/ -v",
                    "python -m coverage report", "LIB_FINGERPRINT_PERF=1", "BN_PYTHON_DIR"):
        assert command in text, command


def test_custom_signature_example_is_a_valid_file():
    block = re.search(r"```json\n(.*?)```", readme(), re.S).group(1)
    signatures, disabled = parse_signature_file(block)
    assert [sig.name for sig in signatures] == ["examplelib"] and disabled == ("OpenSSL",)
    sig = signatures[0]
    assert sig.version_patterns[1].identifier and sig.terminated_strings == ("bad header",)
    assert sig.string_weights == (1.0, 1.0, 2.0)


def test_custom_signature_example_uses_the_new_keys():
    block = re.search(r"```json\n(.*?)```", readme(), re.S).group(1)
    (sig,), _disabled = parse_signature_file(block)
    near = sig.version_patterns[2]
    assert (near.near, near.distance, near.weak, near.encodings) == ("examplelib", 512, True, ("ascii",))
    assert sig.version_patterns[1].label == "build id"
    assert sig.version_symbols == ("examplelib_version",)
    assert sig.ported_by == ("github.com/example/goexamplelib",)


def test_scripting_example_matches_the_adapter_docstring():
    # Binary Ninja loads the plugin under its folder name: both show the sys.modules lookup.
    from lib_fingerprint import bn_adapter

    lookup = 'bn_adapter = next(m for n, m in list(sys.modules.items()) if n.endswith("lib_fingerprint.bn_adapter"))'
    assert lookup in readme() and lookup in bn_adapter.__doc__
    assert "from lib_fingerprint import bn_adapter" not in bn_adapter.__doc__
    assert "from lib_fingerprint import bn_adapter" not in readme()
