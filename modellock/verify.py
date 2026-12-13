"""Verify a lockfile against live Hub state and report drift.

The diff is pure and testable offline: ``diff(locked, live)`` compares a
locked entry against a ``Snapshot`` of the current Hub state. ``fetch_snapshot``
builds that snapshot online via ``huggingface_hub`` when it is installed; it is
the only part that touches the network.

Drift kinds, worst first:
  repo_gone       the repo no longer resolves (deleted / namespace freed)
  owner_changed   the owning account identity changed  -> takeover signal
  renamed         the id now redirects to a different canonical repo
  commit_vanished the pinned revision is gone from the repo
  hash_changed    a locked file's content hash differs at the pinned revision
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .lock import LockedModel, Lockfile

_ORDER = ["repo_gone", "owner_changed", "renamed", "commit_vanished", "hash_changed"]


@dataclass
class Snapshot:
    exists: bool = True
    revision_exists: bool = True
    revision: str | None = None         # commit sha the snapshot was taken at
    canonical_repo: str | None = None   # where the id resolves to now
    owner_id: str | None = None
    owner_created: str | None = None
    files: dict[str, str] = field(default_factory=dict)  # name -> "sha256:..."


@dataclass
class Drift:
    repo: str
    kind: str
    detail: str


def diff(locked: LockedModel, live: Snapshot | None) -> list[Drift]:
    out: list[Drift] = []
    repo = locked.repo
    if live is None or not live.exists:
        return [Drift(repo, "repo_gone",
                      "repo no longer resolves — namespace may be free to re-register")]

    if locked.owner.id and live.owner_id and locked.owner.id != live.owner_id:
        out.append(Drift(repo, "owner_changed",
                         f"owner {locked.owner.id!r} -> {live.owner_id!r}"))
    elif (locked.owner.created and live.owner_created
          and locked.owner.created != live.owner_created):
        out.append(Drift(repo, "owner_changed",
                         f"owner account creation date changed "
                         f"({locked.owner.created} -> {live.owner_created})"))

    if live.canonical_repo and live.canonical_repo != repo:
        out.append(Drift(repo, "renamed", f"now redirects to {live.canonical_repo!r}"))

    if locked.revision and not live.revision_exists:
        out.append(Drift(repo, "commit_vanished",
                         f"pinned revision {locked.revision} is gone"))

    for name, locked_hash in sorted(locked.files.items()):
        live_hash = live.files.get(name)
        if live_hash and live_hash != locked_hash:
            out.append(Drift(repo, "hash_changed",
                             f"{name}: {locked_hash} -> {live_hash}"))

    out.sort(key=lambda d: _ORDER.index(d.kind))
    return out


def verify_lockfile(lock: Lockfile, fetch) -> dict[str, list[Drift]]:
    """``fetch(repo, revision, kind) -> Snapshot | None`` for each locked entry."""
    report: dict[str, list[Drift]] = {}
    for key in lock.keys():
        m = lock.models[key]
        drifts = diff(m, fetch(m.repo, m.revision, m.kind))
        if drifts:
            report[key] = drifts
    return report


def fetch_snapshot(repo: str, revision: str | None, kind: str = "model"):  # pragma: no cover - online
    """Build a Snapshot from the live Hub. Requires ``huggingface_hub``."""
    try:
        from huggingface_hub import HfApi
        from huggingface_hub.utils import RepositoryNotFoundError, RevisionNotFoundError
    except ImportError as e:
        raise RuntimeError("install extra 'hub' (pip install modellock[hub])") from e

    api = HfApi()
    get = api.dataset_info if kind == "dataset" else api.model_info
    try:
        info = get(repo, revision=revision, files_metadata=True)
    except RepositoryNotFoundError:
        return Snapshot(exists=False)
    except RevisionNotFoundError:
        base = get(repo, files_metadata=True)
        return Snapshot(revision_exists=False, revision=base.sha,
                        canonical_repo=base.id, owner_id=base.author)

    files: dict[str, str] = {}
    for sib in info.siblings or []:
        lfs = getattr(sib, "lfs", None)
        sha = (lfs or {}).get("sha256") if isinstance(lfs, dict) else getattr(lfs, "sha256", None)
        if sha:
            files[sib.rfilename] = f"sha256:{sha}"
    return Snapshot(revision=info.sha, canonical_repo=info.id,
                    owner_id=info.author, files=files)
