"""Create, update and apply a lockfile.

  build_lock   discovered loads -> models.lock (optionally resolving each entry
               against the Hub: head commit, file hashes, owner)
  update_lock  move entries to the latest commit, like a dependency bump —
               but never across an owner change (that is the takeover signal;
               it is reported as blocked and left for a human)
  pin_source   rewrite source so every load passes revision="<locked sha>"

``fetch(repo, revision, kind) -> Snapshot | None`` is injected, so all of this
is testable offline; the CLI passes ``verify.fetch_snapshot``.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass

from .discover import Load, _LOADERS, _REV_KW, _SHA_RE, _call_name, _literal
from .lock import Lockfile, LockedModel, Owner


@dataclass
class Update:
    key: str
    old: str | None
    new: str | None
    blocked: str | None = None  # reason the bump was refused


def _fill(entry: LockedModel, fetch) -> str | None:
    """Resolve an entry against the Hub. Returns a warning or None."""
    snap = fetch(entry.repo, entry.revision, entry.kind)
    if snap is None or not snap.exists:
        return f"{entry.repo}: not found on the Hub"
    if not snap.revision_exists:
        return f"{entry.repo}: revision {entry.revision} not found"
    entry.revision = snap.revision or entry.revision
    entry.files = dict(snap.files)
    entry.owner = Owner(id=snap.owner_id, created=snap.owner_created,
                        type=entry.owner.type)
    return None


def build_lock(loads: list[Load], fetch=None,
               existing: Lockfile | None = None) -> tuple[Lockfile, list[str]]:
    lock = existing or Lockfile()
    warnings: list[str] = []
    for load in loads:
        where = f"{load.file}:{load.line}"
        if not load.model_id:
            warnings.append(f"{where}: model id is not a string literal; lock it by hand")
            continue
        key = load.model_id
        pinned = load.revision if load.pinned else None
        if key in lock.models:
            cur = lock.models[key].revision
            if pinned and cur and pinned != cur:
                warnings.append(f"{where}: {key} pinned to {pinned[:12]} here but "
                                f"{cur[:12]} in the lock; lock kept")
            continue
        entry = LockedModel(repo=key, revision=pinned, kind=load.kind)
        if fetch is not None:
            w = _fill(entry, fetch)
            if w:
                warnings.append(f"{where}: {w}")
        elif not pinned:
            warnings.append(f"{where}: {key} is unpinned; run `lock --hub` to resolve a commit")
        lock.upsert(key, entry)
    return lock, warnings


def update_lock(lock: Lockfile, fetch) -> list[Update]:
    out: list[Update] = []
    for key in lock.keys():
        m = lock.models[key]
        snap = fetch(m.repo, None, m.kind)
        if snap is None or not snap.exists:
            out.append(Update(key, m.revision, None, "repo no longer resolves"))
            continue
        if m.owner.id and snap.owner_id and snap.owner_id != m.owner.id:
            out.append(Update(key, m.revision, snap.revision,
                              f"owner changed {m.owner.id!r} -> {snap.owner_id!r}"))
            continue
        if snap.revision and snap.revision != m.revision:
            out.append(Update(key, m.revision, snap.revision))
            m.revision = snap.revision
            m.files = dict(snap.files)
            if snap.owner_id:
                m.owner.id = snap.owner_id
    return out


def pin_source(code: str, lock: Lockfile) -> tuple[str, int]:
    """Add/replace ``revision=`` on loads whose model is locked to a sha."""
    tree = ast.parse(code)
    lines = code.splitlines(keepends=True)
    offsets = [0]
    for ln in lines:
        offsets.append(offsets[-1] + len(ln))

    def pos(lineno: int, col: int) -> int:
        # ast columns are utf-8 byte offsets
        line = lines[lineno - 1]
        return offsets[lineno - 1] + len(line.encode("utf-8")[:col].decode("utf-8", "replace"))

    edits: list[tuple[int, int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _call_name(node) not in _LOADERS:
            continue
        if _call_name(node) == "pipeline":
            model_id = None
        else:
            model_id = _literal(node.args[0]) if node.args else None
        rev_kw = None
        for kw in node.keywords:
            if model_id is None and kw.arg in ("pretrained_model_name_or_path", "repo_id",
                                               "model", "path", "model_id",
                                               "model_name_or_path"):
                model_id = _literal(kw.value)
            if kw.arg in _REV_KW:
                rev_kw = kw
        entry = lock.models.get(model_id or "")
        if not entry or not entry.revision or not _SHA_RE.match(entry.revision):
            continue
        value = f'"{entry.revision}"'
        if rev_kw is not None:
            if _literal(rev_kw.value) == entry.revision:
                continue
            v = rev_kw.value
            edits.append((pos(v.lineno, v.col_offset),
                          pos(v.end_lineno, v.end_col_offset), value))
        else:
            end = pos(node.end_lineno, node.end_col_offset) - 1  # the ')'
            before = code[:end].rstrip()
            sep = " " if before.endswith(",") or before.endswith("(") else ", "
            edits.append((end, end, f"{sep}revision={value}"
                          if not before.endswith("(") else f"revision={value}"))

    for start, stop, text in sorted(edits, reverse=True):
        code = code[:start] + text + code[stop:]
    return code, len(edits)
