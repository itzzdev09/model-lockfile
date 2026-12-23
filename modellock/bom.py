"""Emit a CycloneDX 1.6 ML-BOM from a lockfile.

Each locked model becomes a ``machine-learning-model`` component (datasets are
``data``) with its pinned commit as the version. Its files are nested ``file``
components carrying their SHA-256, and the owning account is recorded as
properties so downstream tooling can spot namespace drift.
"""
from __future__ import annotations

import datetime as _dt
import json
import uuid

from . import __version__
from .lock import Lockfile, _PREFIX

_SPEC = "1.6"
# Hub license tags are lower-case; CycloneDX wants SPDX ids. Others go in as names.
_SPDX = {s.lower(): s for s in (
    "Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "AGPL-3.0", "GPL-2.0",
    "GPL-3.0", "LGPL-2.1", "LGPL-3.0", "MPL-2.0", "ISC", "Unlicense", "CC0-1.0",
    "CC-BY-2.0", "CC-BY-3.0", "CC-BY-4.0", "CC-BY-SA-3.0", "CC-BY-SA-4.0",
    "CC-BY-NC-2.0", "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "CC-BY-NC-ND-4.0",
    "CC-BY-ND-4.0", "Artistic-2.0", "BSL-1.0", "WTFPL", "Zlib", "ODbL-1.0", "PDDL-1.0")}


def to_cyclonedx(lock: Lockfile) -> dict:
    components = []
    for key in lock.keys():
        m = lock.models[key]
        comp: dict = {
            "type": "data" if m.kind == "dataset" else
                    "application" if m.kind == "space" else "machine-learning-model",
            "bom-ref": key,
            "name": m.repo,
        }
        if m.revision:
            comp["version"] = m.revision
            if m.kind == "model":
                comp["purl"] = f"pkg:huggingface/{m.repo}@{m.revision}"
        if m.license:
            spdx = _SPDX.get(m.license.lower())
            comp["licenses"] = [{"license": {"id": spdx} if spdx else {"name": m.license}}]
        comp["externalReferences"] = [{
            "type": "distribution",
            "url": f"https://huggingface.co/{_PREFIX.get(m.kind, '')}{m.repo}"}]
        props = [{"name": f"modellock:{n}", "value": v} for n, v in (
            ("repo.uid", m.uid), ("owner.id", m.owner.id), ("owner.uid", m.owner.uid),
            ("owner.created", m.owner.created), ("owner.type", m.owner.type)) if v]
        if props:
            comp["properties"] = props
        files = [{"type": "file", "bom-ref": f"{key}#{n}", "name": n,
                  "hashes": [{"alg": "SHA-256", "content": h.split(":", 1)[1]}]}
                 for n, h in sorted(m.files.items()) if h.startswith("sha256:")]
        if files:
            comp["components"] = files
        components.append(comp)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": _SPEC,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _dt.datetime.now(_dt.timezone.utc)
            .replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {"components": [
                {"type": "application", "name": "modellock", "version": __version__}
            ]},
        },
        "components": components,
    }


def dumps(lock: Lockfile) -> str:
    return json.dumps(to_cyclonedx(lock), indent=2) + "\n"
