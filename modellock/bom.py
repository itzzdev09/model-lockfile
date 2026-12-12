"""Emit a CycloneDX 1.6 ML-BOM from a lockfile.

CycloneDX 1.6 defines the ``machine-learning-model`` component type, so a
locked model becomes a first-class component with its pinned revision as the
version, its license, and per-file SHA-256 hashes. Owner identity is carried
as properties so downstream tooling can spot namespace drift.
"""
from __future__ import annotations

import datetime as _dt
import json
import uuid

from .lock import Lockfile

_SPEC = "1.6"


def to_cyclonedx(lock: Lockfile, tool_version: str = "0.0.1") -> dict:
    components = []
    for key in lock.keys():
        m = lock.models[key]
        hashes = [
            {"alg": "SHA-256", "content": h.split(":", 1)[-1]}
            for h in m.files.values()
            if h.startswith("sha256:")
        ]
        props = [{"name": f"modellock:file:{n}", "value": h}
                 for n, h in sorted(m.files.items())]
        for field_name, value in (("owner.id", m.owner.id),
                                   ("owner.created", m.owner.created),
                                   ("owner.type", m.owner.type)):
            if value:
                props.append({"name": f"modellock:{field_name}", "value": value})

        comp: dict = {
            "type": "machine-learning-model" if m.kind == "model" else "data",
            "bom-ref": key,
            "name": m.repo,
            "purl": f"pkg:huggingface/{m.repo}@{m.revision}" if m.revision else None,
        }
        if m.revision:
            comp["version"] = m.revision
        if hashes:
            comp["hashes"] = hashes
        if m.license:
            comp["licenses"] = [{"license": {"id": m.license}}]
        if props:
            comp["properties"] = props
        components.append({k: v for k, v in comp.items() if v is not None})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": _SPEC,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _dt.datetime.now(_dt.timezone.utc)
            .replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {"components": [
                {"type": "application", "name": "modellock", "version": tool_version}
            ]},
        },
        "components": components,
    }


def dumps(lock: Lockfile) -> str:
    return json.dumps(to_cyclonedx(lock), indent=2) + "\n"
