"""Find model loads in source and flag the unpinned ones (static, via ``ast``).

A load is *pinned* only when it passes a full 40-hex commit SHA as the
revision. A branch or tag ("main", "v1.0") is mutable and still lets a
namespace takeover swap the bytes, so it counts as unpinned.

Recognised calls (by attribute/function name, any import alias):
  from_pretrained, hf_hub_download, snapshot_download, pipeline, load_dataset

The model id is read from the first positional arg or from a conventional
keyword (pretrained_model_name_or_path / repo_id / model / path).
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

_LOADERS = {"from_pretrained", "hf_hub_download", "snapshot_download",
            "pipeline", "load_dataset"}
_REV_KW = {"revision", "commit_hash"}
_ID_KW = ("pretrained_model_name_or_path", "repo_id", "model", "path",
          "model_id", "model_name_or_path")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


@dataclass
class Load:
    file: str
    line: int
    func: str
    model_id: str | None
    revision: str | None
    pinned: bool
    reason: str
    kind: str = "model"  # "model" | "dataset"


def _literal(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _call_name(node: ast.Call) -> str | None:
    f = node.func
    if isinstance(f, ast.Attribute):
        return f.attr
    if isinstance(f, ast.Name):
        return f.id
    return None


def _scan_tree(tree: ast.AST, file: str) -> list[Load]:
    out: list[Load] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        if name not in _LOADERS:
            continue

        # pipeline(task, model=...): the first positional arg is the task name,
        # not a repo id, so only the `model` keyword identifies the model.
        if name == "pipeline":
            model_id = None
        else:
            model_id = _literal(node.args[0]) if node.args else None
        revision = None
        for kw in node.keywords:
            if kw.arg in _ID_KW and model_id is None:
                model_id = _literal(kw.value)
            if kw.arg in _REV_KW:
                revision = _literal(kw.value)
        kind = "dataset" if name == "load_dataset" else "model"

        if revision is None:
            pinned, reason = False, "no revision pinned"
        elif _SHA_RE.match(revision):
            pinned, reason = True, "pinned to commit sha"
        else:
            pinned, reason = False, f"revision {revision!r} is mutable (not a commit sha)"

        out.append(Load(file, node.lineno, name, model_id, revision, pinned, reason, kind))
    return out


def scan_source(code: str, file: str = "<string>") -> list[Load]:
    return _scan_tree(ast.parse(code), file)


def scan_path(root: str | Path) -> list[Load]:
    """Scan a .py file or recurse a directory for .py files."""
    root = Path(root)
    files = [root] if root.is_file() else sorted(root.rglob("*.py"))
    out: list[Load] = []
    for f in files:
        try:
            out.extend(scan_source(f.read_text(encoding="utf-8", errors="replace"), str(f)))
        except SyntaxError:
            continue  # not valid py3 source; skip rather than crash the scan
    return out


def unpinned(loads: list[Load]) -> list[Load]:
    return [l for l in loads if not l.pinned]
