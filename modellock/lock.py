"""Read / write ``models.lock`` — the pinned dependency set for ML models.

The lock records, per entry, the commit it is pinned to, a content hash of
each file at that commit, the license, and two *immutable* Hub ids: one for
the repository and one for the owning account. Names can be re-registered by
someone else; those ids cannot, which is what makes a takeover detectable.

Entries are keyed by the id used in source code. Datasets and spaces are
prefixed the way Hub URLs are: ``datasets/org/name``, ``spaces/org/name``.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

LOCK_VERSION = 1
_PREFIX = {"dataset": "datasets/", "space": "spaces/"}


def lock_key(repo: str, kind: str = "model") -> str:
    return _PREFIX.get(kind, "") + repo


def key_id(key: str, kind: str) -> str:
    """The id to ask the Hub for: the lock key without its kind prefix."""
    return key.removeprefix(_PREFIX.get(kind, ""))


@dataclass
class Owner:
    id: str | None = None       # account name — reusable, so not proof of identity
    uid: str | None = None      # immutable account id
    created: str | None = None  # ISO date
    type: str | None = None     # "user" | "org"


@dataclass
class LockedModel:
    repo: str                   # canonical repo the id resolved to
    revision: str | None = None
    files: dict[str, str] = field(default_factory=dict)  # name -> "sha256:…" | "git-sha1:…"
    owner: Owner = field(default_factory=Owner)
    license: str | None = None
    kind: str = "model"         # "model" | "dataset" | "space"
    uid: str | None = None      # immutable repository id


@dataclass
class Lockfile:
    version: int = LOCK_VERSION
    models: dict[str, LockedModel] = field(default_factory=dict)

    # -- io --------------------------------------------------------------
    @classmethod
    def loads(cls, text: str) -> "Lockfile":
        data = json.loads(text)
        if data.get("version", LOCK_VERSION) > LOCK_VERSION:
            raise ValueError(f"lock version {data['version']} needs a newer modellock")
        known = {f.name for f in fields(Owner)}
        models = {}
        for key, m in (data.get("models") or {}).items():
            kind = m.get("kind", "model")
            owner = Owner(**{k: v for k, v in (m.get("owner") or {}).items() if k in known})
            models[lock_key(key_id(key, kind), kind)] = LockedModel(
                repo=m["repo"], revision=m.get("revision"),
                files=m.get("files") or {}, owner=owner,
                license=m.get("license"), kind=kind, uid=m.get("uid"),
            )
        return cls(version=LOCK_VERSION, models=models)

    @classmethod
    def load(cls, path: str | Path) -> "Lockfile":
        return cls.loads(Path(path).read_text(encoding="utf-8"))

    def dump(self, path: str | Path) -> None:
        Path(path).write_text(self.to_json(), encoding="utf-8", newline="\n")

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
