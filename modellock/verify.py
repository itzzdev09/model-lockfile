"""Verify a lockfile against live Hub state, or against files on disk.

``diff(locked, live)`` is pure and testable offline; ``hub.fetch_snapshot``
supplies the live side.

Drift kinds, worst first:
  repo_gone       the id no longer resolves (deleted, private, namespace freed)
  repo_replaced   the same name now points at a different repository -> takeover
  owner_changed   the owning account is a different account           -> takeover
  renamed         the id now redirects to a different canonical repo
  commit_vanished the pinned revision is gone from the repo
  hash_changed    a locked file's content differs
  file_missing    a locked file is absent (local check only)
"""
from __future__ import annotations

import hashlib
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from .lock import LockedModel, Lockfile, key_id

_ORDER = ["repo_gone", "repo_replaced", "owner_changed", "renamed",
          "commit_vanished", "hash_changed", "file_missing"]


@dataclass
class Snapshot:
    exists: bool = True
    revision_exists: bool = True
    revision: str | None = None         # commit sha the snapshot was taken at
    canonical_repo: str | None = None   # where the id resolves to now
    repo_uid: str | None = None         # immutable repository id
    owner_id: str | None = None         # account name
    owner_uid: str | None = None        # immutable account id
    owner_created: str | None = None
    owner_type: str | None = None
    license: str | None = None
    files: dict[str, str] = field(default_factory=dict)


@dataclass
class Drift:
    repo: str
    kind: str
    detail: str


def identity_drift(locked: LockedModel, live: Snapshot) -> list[Drift]:
    """Signs that the name is now controlled by someone else."""
    out: list[Drift] = []
    if locked.uid and live.repo_uid and locked.uid != live.repo_uid:
        out.append(Drift(locked.repo, "repo_replaced",
                         "same name, different repository "
                         f"(id {locked.uid} -> {live.repo_uid})"))
    was, now = locked.owner, live
    if was.id and now.owner_id and was.id != now.owner_id:
        out.append(Drift(locked.repo, "owner_changed",
                         f"owner {was.id!r} -> {now.owner_id!r}"))
    elif was.uid and now.owner_uid and was.uid != now.owner_uid:
        out.append(Drift(locked.repo, "owner_changed",
                         f"account {was.id!r} was re-registered "
                         f"(id {was.uid} -> {now.owner_uid})"))
    elif was.created and now.owner_created and was.created != now.owner_created:
        out.append(Drift(locked.repo, "owner_changed",
                         f"owner account creation date changed "
                         f"({was.created} -> {now.owner_created})"))
    return out


def diff(locked: LockedModel, live: Snapshot | None) -> list[Drift]:
    repo = locked.repo
    if live is None or not live.exists:
        return [Drift(repo, "repo_gone",
                      "no longer resolves (deleted or private) - "
                      "the name may be free to re-register")]

    out = identity_drift(locked, live)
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


def fetch_all(lock: Lockfile, fetch, at_locked: bool = True) -> dict[str, Snapshot | None]:
    """Fetch every entry in parallel, by the id the source code uses."""
    keys = lock.keys()

    def one(key: str):
        m = lock.models[key]
        return fetch(key_id(key, m.kind), m.revision if at_locked else None, m.kind)

    if sys.platform == "emscripten":  # no threads in the browser demo
        return {k: one(k) for k in keys}
    with ThreadPoolExecutor(max_workers=8) as pool:
        return dict(zip(keys, pool.map(one, keys)))


def verify_lockfile(lock: Lockfile, fetch) -> dict[str, list[Drift]]:
    """``fetch(repo, revision, kind) -> Snapshot | None`` for each locked entry."""
    live = fetch_all(lock, fetch)
    report = {k: diff(lock.models[k], live[k]) for k in lock.keys()}
    return {k: v for k, v in report.items() if v}


# -- files on disk -------------------------------------------------------
def hash_file(path: Path, scheme: str) -> str:
    if scheme == "git-sha1":  # git blob id: sha1 over a header plus content
        h = hashlib.sha1(b"blob %d\0" % path.stat().st_size, usedforsecurity=False)
    else:
        h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return f"{scheme}:{h.hexdigest()}"


def verify_local(locked: LockedModel, root: str | Path,
                 require_all: bool = False) -> tuple[list[Drift], int]:
    """Hash downloaded files against the lock. Returns (drift, files checked)."""
    root = Path(root)
    out: list[Drift] = []
    checked = 0
    for name, expected in sorted(locked.files.items()):
        path = root / name
        if not path.is_file():
            if require_all:
                out.append(Drift(locked.repo, "file_missing", name))
            continue
        checked += 1
        actual = hash_file(path, expected.split(":", 1)[0])
        if actual != expected:
            out.append(Drift(locked.repo, "hash_changed", f"{name}: {expected} -> {actual}"))
    return out, checked
