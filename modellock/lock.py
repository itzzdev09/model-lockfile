"""Read / write ``models.lock`` — the pinned dependency set for ML models.

The lock records, per model, the commit it is pinned to, a content hash of
each file at that commit, a snapshot of the owning account's identity (so a
re-registered namespace is detectable later) and the license. Hashes and
owner data are populated by ``verify`` against the Hub; this module only owns
the file format and merge logic.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

LOCK_VERSION = 1


@dataclass
class Owner:
    id: str | None = None
    created: str | None = None  # ISO date
    type: str | None = None     # "user" | "org"


@dataclass
class LockedModel:
    repo: str
    revision: str | None = None
    files: dict[str, str] = field(default_factory=dict)  # name -> "sha256:..."
    owner: Owner = field(default_factory=Owner)
    license: str | None = None
    kind: str = "model"  # "model" | "dataset"


@dataclass
class Lockfile:
    version: int = LOCK_VERSION
    models: dict[str, LockedModel] = field(default_factory=dict)

    # -- io --------------------------------------------------------------
    @classmethod
    def load(cls, path: str | Path) -> "Lockfile":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        models = {}
        for key, m in (data.get("models") or {}).items():
            owner = Owner(**(m.get("owner") or {}))
            models[key] = LockedModel(
                repo=m["repo"], revision=m.get("revision"),
                files=m.get("files") or {}, owner=owner,
                license=m.get("license"), kind=m.get("kind", "model"),
            )
        return cls(version=data.get("version", LOCK_VERSION), models=models)

    def dump(self, path: str | Path) -> None:
        Path(path).write_text(self.to_json(), encoding="utf-8")

    def to_json(self) -> str:
        return json.dumps(
            {"version": self.version,
             "models": {k: asdict(v) for k, v in sorted(self.models.items())}},
            indent=2,
        ) + "\n"

    # -- mutation --------------------------------------------------------
    def upsert(self, key: str, model: LockedModel) -> None:
        self.models[key] = model

    def keys(self) -> list[str]:
        return sorted(self.models)
