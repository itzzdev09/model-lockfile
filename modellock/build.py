"""Create, update and apply a lockfile.

  build_lock   discovered loads -> models.lock (optionally resolving each entry
               against the Hub: head commit, file hashes, repo and owner identity)
  update_lock  move entries to the latest commit, like a dependency bump —
               but never when the repo or account behind the name was replaced
               (the takeover signal); those are reported as blocked for a human
  pin_source   rewrite source so every load passes revision="<locked sha>"

``fetch(repo, revision, kind) -> Snapshot | None`` is injected, so all of this
is testable offline; the CLI passes ``hub.fetch_snapshot``.
"""
from __future__ import annotations

import ast
import json
from dataclasses import dataclass

from . import discover as disc
from .discover import Load, _SHA_RE
from .lock import Lockfile, LockedModel, Owner, lock_key
from .verify import Snapshot, fetch_all, identity_drift


@dataclass
class Update:
    key: str
    old: str | None
    new: str | None
    blocked: str | None = None  # reason the bump was refused


def _apply(entry: LockedModel, snap: Snapshot) -> None:
    entry.repo = snap.canonical_repo or entry.repo
    entry.revision = snap.revision or entry.revision
    entry.files = dict(snap.files)
    entry.uid = snap.repo_uid or entry.uid
    entry.license = snap.license or entry.license
    if snap.owner_id:
        entry.owner = Owner(id=snap.owner_id, uid=snap.owner_uid,
                            created=snap.owner_created, type=snap.owner_type)


def build_lock(loads: list[Load], fetch=None,
               existing: Lockfile | None = None) -> tuple[Lockfile, list[str]]:
    lock = existing or Lockfile()
    warnings: list[str] = []
    todo: dict[str, str] = {}  # key -> where it was first seen
    for load in loads:
        if not load.model_id:
            warnings.append(f"{load.where}: model id is not a string literal; lock it by hand")
            continue
        key = lock_key(load.model_id, load.kind)
        pinned = load.revision if load.pinned else None
        if key not in lock.models:
            lock.upsert(key, LockedModel(repo=load.model_id, revision=pinned, kind=load.kind))
            todo[key] = load.where
            continue
        cur = lock.models[key]
        if pinned and cur.revision and pinned != cur.revision:
            warnings.append(f"{load.where}: {key} pinned to {pinned[:12]} here but "
                            f"{cur.revision[:12]} in the lock; lock kept")
        elif not cur.files and not cur.uid:  # locked offline earlier; finish it
            cur.revision = cur.revision or pinned
            todo.setdefault(key, load.where)

    if fetch is None:
        warnings += [f"{where}: {key} is unpinned; run `lock --hub` to resolve a commit"
                     for key, where in todo.items() if not lock.models[key].revision]
        return lock, warnings

    snaps = fetch_all(Lockfile(models={k: lock.models[k] for k in todo}), fetch)
    for key, where in todo.items():
        snap, entry = snaps[key], lock.models[key]
        if snap is None or not snap.exists:
            warnings.append(f"{where}: {key}: not found on the Hub")
        elif not snap.revision_exists:
            warnings.append(f"{where}: {key}: revision {entry.revision} not found")
        else:
            _apply(entry, snap)
    return lock, warnings


def update_lock(lock: Lockfile, fetch) -> list[Update]:
    out: list[Update] = []
    heads = fetch_all(lock, fetch, at_locked=False)
    for key in lock.keys():
        m, snap = lock.models[key], heads[key]
        if snap is None or not snap.exists:
            out.append(Update(key, m.revision, None, "repo no longer resolves"))
            continue
        drift = identity_drift(m, snap)
        if drift:
            out.append(Update(key, m.revision, snap.revision,
                              f"{drift[0].kind.replace('_', ' ')}: {drift[0].detail}"))
            continue
        if snap.revision and snap.revision != m.revision:
            out.append(Update(key, m.revision, snap.revision))
            _apply(m, snap)
    return out


# -- pin -----------------------------------------------------------------
def _pin_edits(code: str, tree: ast.AST, sites: list[disc.CallSite],
               lock: Lockfile) -> list[tuple[int, int, str]]:
    lines = disc.split_lines(code)
    offsets = [0]
    for ln in lines:
        offsets.append(offsets[-1] + len(ln))

    def pos(lineno: int, col: int) -> int:
        # ast columns are utf-8 byte offsets
        line = lines[lineno - 1]
        return offsets[lineno - 1] + len(line.encode("utf-8")[:col].decode("utf-8", "replace"))

    edits: list[tuple[int, int, str]] = []
    for c in sites:
        entry = lock.models.get(lock_key(c.model_id or "", c.kind))
        if not entry or not entry.revision or not _SHA_RE.match(entry.revision):
            continue
        if c.revision == entry.revision:
            continue
        value, node = f'"{entry.revision}"', c.node
        if any(disc.IGNORE in ln for ln in lines[node.lineno - 1:node.end_lineno]):
            continue
        if c.rev_kw is not None:
            v = c.rev_kw.value
            edits.append((pos(v.lineno, v.col_offset),
                          pos(v.end_lineno, v.end_col_offset), value))
            continue
        # Insert right after the last argument, so a trailing comma or comment
        # before the closing parenthesis is left alone.
        last = max([*node.args, *(k.value for k in node.keywords)], default=None,
                   key=lambda n: (n.end_lineno, n.end_col_offset))
        if last is None:
            continue
        end = pos(last.end_lineno, last.end_col_offset)
        stop = pos(node.end_lineno, node.end_col_offset) - 1
        i = end
        while i < stop:  # step over a parenthesised last argument, not comments
            if code[i] == "#":
                i = code.index("\n", i)
            elif code[i] == ")":
                end = i + 1
            i += 1
        edits.append((end, end, f", revision={value}"))
    return edits


def _splice(code: str, edits: list[tuple[int, int, str]]) -> str:
    for start, stop, text in sorted(edits, reverse=True):
        code = code[:start] + text + code[stop:]
    return code


def pin_source(code: str, lock: Lockfile) -> tuple[str, int]:
    """Add/replace ``revision=`` on loads whose model is locked to a sha."""
    tree = disc.parse(code)
    edits = _pin_edits(code, tree, disc.call_sites(tree), lock)
    return _splice(code, edits), len(edits)


def pin_notebook(text: str, lock: Lockfile) -> tuple[str, int]:
    nb = json.loads(text)
    cells = disc.notebook_trees(nb)
    consts = disc.shared_constants([t for *_, t in cells])
    total = 0
    for _, cell, src, tree in cells:
        edits = _pin_edits(src, tree, disc.call_sites(tree, consts), lock)
        if edits:
            total += len(edits)
            new = _splice(src, edits)
            cell["source"] = new.splitlines(keepends=True) \
                if isinstance(cell["source"], list) else new
    if not total:
        return text, 0
    return json.dumps(nb, indent=1, ensure_ascii=False) + "\n", total
