"""Software bill of materials export: CycloneDX 1.5 JSON and SPDX 2.3 JSON.

Every reported library, Go module and Rust crate becomes a component (a
package in SPDX) with its version, package URL and, where known, CPE. The
scanned file is the described component, with its SHA-256 when the report
has one. Unattributed implementations (shared lookup tables without a
library) are left out: they name no component. The output is deterministic:
identifiers are derived from the report content, and the time stamp is the
report's ``created`` value.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from typing import Any

from . import jsonsafe
from .models import LibMatch, Report

__all__ = ["SBOM_FORMATS", "sbom_components", "to_cyclonedx", "to_spdx"]

#: Formats :func:`to_cyclonedx` and :func:`to_spdx` write.
SBOM_FORMATS = ("cyclonedx", "spdx")
_TOOL = "Library Fingerprint"
_NAMESPACE = uuid.UUID("6f1d1a2e-3b0c-5e4b-9a57-0c1f2d3e4b5a")
_SPDX_ID_RE = re.compile(r"[^A-Za-z0-9.-]+")


def sbom_components(report: Report) -> list[LibMatch]:
    """Matches that name a component (everything but unattributed implementations)."""
    return [match for match in report.matches if not match.lib.startswith("Unattributed ")]


def _digest(report: Report) -> str:
    text = jsonsafe.dumps(
        {
            "source": report.source,
            "sha256": report.sha256,
            "scope": report.scope,
            "created": report.created,
            "components": [[m.lib, m.version, m.category, m.purl] for m in report.matches],
        }
    )
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _properties(match: LibMatch) -> list[dict[str, str]]:
    props = [
        {"name": "lib-fingerprint:confidence", "value": f"{match.confidence:.4f}"},
        {"name": "lib-fingerprint:category", "value": match.category},
    ]
    for key, value in match.details[:32]:
        props.append({"name": f"lib-fingerprint:{key}", "value": value})
    for line in match.evidence[:8]:
        props.append({"name": "lib-fingerprint:evidence", "value": line})
    return props


def to_cyclonedx(report: Report) -> str:
    """CycloneDX 1.5 JSON document for ``report``."""
    digest = _digest(report)
    root_ref = "binary"
    root: dict[str, Any] = {"type": "application", "bom-ref": root_ref, "name": report.source or "binary"}
    if report.sha256:
        root["hashes"] = [{"alg": "SHA-256", "content": report.sha256}]
    root_props = []
    if report.file_format:
        root_props.append({"name": "lib-fingerprint:file-format", "value": report.file_format})
    if report.arch:
        root_props.append({"name": "lib-fingerprint:architecture", "value": report.arch})
    if report.scope:
        root_props.append({"name": "lib-fingerprint:scope", "value": report.scope})
    if root_props:
        root["properties"] = root_props
    metadata: dict[str, Any] = {
        "tools": {"components": [{"type": "application", "name": _TOOL, "version": report.tool_version or "unknown"}]},
        "component": root,
    }
    if report.created:
        metadata["timestamp"] = report.created
    components = []
    refs = []
    for index, match in enumerate(sbom_components(report)):
        ref = f"component-{index + 1}"
        refs.append(ref)
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": ref,
            "name": match.lib,
            "properties": _properties(match),
        }
        if match.version:
            component["version"] = match.version
        if match.purl:
            component["purl"] = match.purl
        if match.cpe:
            component["cpe"] = match.cpe
        components.append(component)
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(_NAMESPACE, digest)}",
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": [{"ref": root_ref, "dependsOn": refs}],
    }
    return jsonsafe.dumps(document)


def _spdx_id(text: str, used: set[str], next_number: dict[str, int] | None = None) -> str:
    """A new SPDX id for ``text``: its sanitized base, numbered ``-2``, ``-3``... when ``used`` has it.

    ``next_number`` remembers per base where the numbering goes on, so many
    names sharing one base cost linear, not quadratic, time (the ids are the
    same, since ``used`` only grows).
    """
    base = "SPDXRef-" + (_SPDX_ID_RE.sub("-", text).strip("-") or "package")[:100]
    candidate = base
    number = 2 if next_number is None else next_number.get(base, 2)
    if candidate in used:
        candidate = f"{base}-{number}"
        while candidate in used:
            number += 1
            candidate = f"{base}-{number}"
        number += 1
    if next_number is not None:
        next_number[base] = number
    used.add(candidate)
    return candidate


def to_spdx(report: Report) -> str:
    """SPDX 2.3 JSON document for ``report``."""
    digest = _digest(report)
    used: set[str] = {"SPDXRef-DOCUMENT"}
    numbers: dict[str, int] = {}
    root_id = _spdx_id("binary", used, numbers)
    root: dict[str, Any] = {
        "SPDXID": root_id,
        "name": report.source or "binary",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "primaryPackagePurpose": "APPLICATION",
    }
    if report.sha256:
        root["checksums"] = [{"algorithm": "SHA256", "checksumValue": report.sha256}]
    packages = [root]
    relationships = [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root_id}
    ]
    for match in sbom_components(report):
        package_id = _spdx_id(match.lib + ("-" + match.version if match.version else ""), used, numbers)
        package: dict[str, Any] = {
            "SPDXID": package_id,
            "name": match.lib,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "primaryPackagePurpose": "LIBRARY",
            "comment": f"Detected by {_TOOL} with confidence {match.confidence:.2f} ({match.category}).",
        }
        if match.version:
            package["versionInfo"] = match.version
        refs = []
        if match.purl:
            refs.append({"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": match.purl})
        if match.cpe:
            refs.append({"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": match.cpe})
        if refs:
            package["externalRefs"] = refs
        packages.append(package)
        relationships.append(
            {"spdxElementId": root_id, "relationshipType": "CONTAINS", "relatedSpdxElement": package_id}
        )
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{report.source or 'binary'} libraries",
        "documentNamespace": f"https://spdx.org/spdxdocs/lib-fingerprint-{uuid.uuid5(_NAMESPACE, digest)}",
        "creationInfo": {
            "created": report.created or "1970-01-01T00:00:00Z",
            "creators": [f"Tool: {_TOOL}-{report.tool_version or 'unknown'}"],
        },
        "packages": packages,
        "relationships": relationships,
    }
    return jsonsafe.dumps(document)
