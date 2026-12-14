from __future__ import annotations

import json

from lib_fingerprint.core.models import LibMatch, Report
from lib_fingerprint.core.sbom import SBOM_FORMATS, sbom_components, to_cyclonedx, to_spdx

DIGEST = "ab" * 32


def report(**changes):
    values = {
        "matches": (
            LibMatch("zlib", "1.3.1", 0.95, ("version 1.3.1",), ("1.3.1",), "compression",
                     details=(("identifier", "x"),), purl="pkg:generic/zlib@1.3.1",
                     cpe="cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*"),
            LibMatch("golang.org/x/net", "v0.17.0", 0.95, ("dep",), ("v0.17.0",), "go-module",
                     purl="pkg:golang/golang.org/x/net@v0.17.0"),
            LibMatch("serde", None, 0.7, ("symbols",), (), "rust-crate"),
            LibMatch("Unattributed AES implementation", None, 0.1, ("tables",), (), "crypto"),
        ),
        "source": "app.exe",
        "sha256": DIGEST,
        "file_format": "PE",
        "arch": "x86_64",
        "scope": "",
        "tool_version": "1.1.0",
        "created": "2026-11-29T10:00:00Z",
    }
    values.update(changes)
    return Report(**values)


def test_formats_and_components():
    assert SBOM_FORMATS == ("cyclonedx", "spdx")
    assert [m.lib for m in sbom_components(report())] == ["zlib", "golang.org/x/net", "serde"]


def test_cyclonedx_document():
    document = json.loads(to_cyclonedx(report()))
    assert document["bomFormat"] == "CycloneDX" and document["specVersion"] == "1.5" and document["version"] == 1
    assert document["serialNumber"].startswith("urn:uuid:")
    metadata = document["metadata"]
    assert metadata["timestamp"] == "2026-11-29T10:00:00Z"
    assert metadata["tools"]["components"] == [{"type": "application", "name": "Library Fingerprint", "version": "1.1.0"}]
    root = metadata["component"]
    assert root["name"] == "app.exe" and root["hashes"] == [{"alg": "SHA-256", "content": DIGEST}]
    assert {"name": "lib-fingerprint:file-format", "value": "PE"} in root["properties"]
    assert {"name": "lib-fingerprint:architecture", "value": "x86_64"} in root["properties"]
    zlib, net, serde = document["components"]
    assert zlib["purl"] == "pkg:generic/zlib@1.3.1" and zlib["cpe"].startswith("cpe:2.3:a:zlib:zlib:1.3.1")
    assert zlib["version"] == "1.3.1" and zlib["type"] == "library" and zlib["bom-ref"] == "component-1"
    assert {"name": "lib-fingerprint:confidence", "value": "0.9500"} in zlib["properties"]
    assert {"name": "lib-fingerprint:identifier", "value": "x"} in zlib["properties"]
    assert {"name": "lib-fingerprint:evidence", "value": "version 1.3.1"} in zlib["properties"]
    assert net["purl"] == "pkg:golang/golang.org/x/net@v0.17.0" and "cpe" not in net
    assert "version" not in serde and "purl" not in serde
    assert document["dependencies"] == [{"ref": "binary", "dependsOn": ["component-1", "component-2", "component-3"]}]


def test_cyclonedx_is_deterministic_and_minimal_without_identity():
    assert to_cyclonedx(report()) == to_cyclonedx(report())
    assert json.loads(to_cyclonedx(report()))["serialNumber"] != json.loads(to_cyclonedx(report(sha256="cd" * 32)))["serialNumber"]
    bare = json.loads(to_cyclonedx(Report()))
    assert bare["metadata"]["component"] == {"type": "application", "bom-ref": "binary", "name": "binary"}
    assert "timestamp" not in bare["metadata"]
    assert bare["metadata"]["tools"]["components"][0]["version"] == "unknown"
    assert bare["components"] == [] and bare["dependencies"] == [{"ref": "binary", "dependsOn": []}]
    scoped = json.loads(to_cyclonedx(Report(scope="selection 0x1-0x2")))
    assert scoped["metadata"]["component"]["properties"] == [{"name": "lib-fingerprint:scope", "value": "selection 0x1-0x2"}]


def test_spdx_document():
    document = json.loads(to_spdx(report()))
    assert document["spdxVersion"] == "SPDX-2.3" and document["dataLicense"] == "CC0-1.0"
    assert document["SPDXID"] == "SPDXRef-DOCUMENT" and document["name"] == "app.exe libraries"
    assert document["documentNamespace"].startswith("https://spdx.org/spdxdocs/lib-fingerprint-")
    assert document["creationInfo"] == {"created": "2026-11-29T10:00:00Z", "creators": ["Tool: Library Fingerprint-1.1.0"]}
    root, zlib, net, serde = document["packages"]
    assert root["SPDXID"] == "SPDXRef-binary" and root["checksums"] == [{"algorithm": "SHA256", "checksumValue": DIGEST}]
    assert zlib["SPDXID"] == "SPDXRef-zlib-1.3.1" and zlib["versionInfo"] == "1.3.1"
    assert zlib["externalRefs"] == [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:generic/zlib@1.3.1"},
        {"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
         "referenceLocator": "cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*"},
    ]
    assert net["SPDXID"] == "SPDXRef-golang.org-x-net-v0.17.0"
    assert serde["SPDXID"] == "SPDXRef-serde" and "externalRefs" not in serde and "versionInfo" not in serde
    assert "confidence 0.70 (rust-crate)" in serde["comment"]
    relations = document["relationships"]
    assert relations[0] == {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                            "relatedSpdxElement": "SPDXRef-binary"}
    assert [r["relatedSpdxElement"] for r in relations[1:]] == [p["SPDXID"] for p in document["packages"][1:]]


def test_spdx_ids_stay_unique_and_defaults_apply():
    twins = Report(matches=(LibMatch("a b", None, 0.5), LibMatch("a/b", None, 0.5), LibMatch("!!!", None, 0.5)))
    document = json.loads(to_spdx(twins))
    ids = [p["SPDXID"] for p in document["packages"]]
    assert ids == ["SPDXRef-binary", "SPDXRef-a-b", "SPDXRef-a-b-2", "SPDXRef-package"]
    assert document["creationInfo"]["created"] == "1970-01-01T00:00:00Z"
    assert document["name"] == "binary libraries" and "checksums" not in document["packages"][0]


def test_spdx_ids_of_many_colliding_names_cost_linear_time():
    # Go modules with a long common path prefix share one 100-character id base.
    from lib_fingerprint.core.sbom import _SPDX_ID_RE, _spdx_id

    def reference(text, used):  # the plain first-free numbering the ids must keep
        base = "SPDXRef-" + (_SPDX_ID_RE.sub("-", text).strip("-") or "package")[:100]
        candidate, number = base, 2
        while candidate in used:
            candidate, number = f"{base}-{number}", number + 1
        used.add(candidate)
        return candidate

    names = ["a", "a", "a-2", "a", "!!!", "", "a-3", "a", "a-5", "a", "b"]
    names += ["example.com/" + "a" * 120 + f"/m{i}" for i in range(50)]
    expected_used: set[str] = {"SPDXRef-DOCUMENT"}
    expected = [reference(name, expected_used) for name in names]
    used: set[str] = {"SPDXRef-DOCUMENT"}
    numbers: dict[str, int] = {}
    assert [_spdx_id(name, used, numbers) for name in names] == expected
    assert "SPDXRef-a-6" in expected  # the numbering went on past a name that took "a-5"
    assert _spdx_id("a", {"SPDXRef-a"}) == "SPDXRef-a-2"  # without the counters it starts from 2

    class Counting(set):
        lookups = 0

        def __contains__(self, item):
            Counting.lookups += 1
            return super().__contains__(item)

    counting = Counting()
    numbers = {}
    for index in range(3000):
        _spdx_id("example.com/" + "a" * 120 + f"/m{index}", counting, numbers)
    assert len(counting) == 3000 and Counting.lookups < 3 * 3000
