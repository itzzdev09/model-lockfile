"""Find model loads in source and flag the unpinned ones (static, via ``ast``).

A load is *pinned* only when it passes a full 40-hex commit SHA as the
revision. A branch or tag ("main", "v1.0") is mutable and still lets a
namespace takeover swap the bytes, so it counts as unpinned.

Recognised calls (by attribute/function name, any import alias):
  from_pretrained, hf_hub_download, snapshot_download, pipeline, load_dataset

The model id is read from the first positional arg or a conventional keyword.
Names assigned exactly one string in the file (``MODEL = "org/name"``) are
resolved. Local paths and built-in dataset loaders ("csv", "json", …) are not
Hub loads and are ignored, as is any line with a ``modellock: ignore`` comment.
Both ``.py`` files and Jupyter notebooks are read.
"""
from __future__ import annotations

import ast
import json
import re
import warnings
from dataclasses import dataclass
from pathlib import Path

from ._walk import source_files

_LOADERS = {"from_pretrained", "hf_hub_download", "snapshot_download",
            "pipeline", "load_dataset"}
_REV_KW = {"revision", "commit_hash"}
_ID_KW = ("pretrained_model_name_or_path", "repo_id", "model", "path",
          "model_id", "model_name_or_path")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_][\w.\-]*(/[A-Za-z0-9_][\w.\-]*)?$")
_BUILDERS = {"csv", "json", "parquet", "text", "arrow", "pandas", "xml", "sql",
             "webdataset", "imagefolder", "audiofolder", "videofolder",
             "generator", "spark"}
_MAGIC_RE = re.compile(r"^(\s*)[%!]", re.M)
IGNORE = "modellock: ignore"


@dataclass
class Load:
    file: str
    line: int
    func: str
    model_id: str | None
    revision: str | None
    pinned: bool
    reason: str
    kind: str = "model"  # "model" | "dataset" | "space"
    remote_code: bool = False  # passes trust_remote_code=True
    cell: int | None = None    # 1-based notebook cell

    @property
    def where(self) -> str:
        cell = f"#cell{self.cell}" if self.cell else ""
        return f"{self.file}{cell}:{self.line}"


@dataclass
class CallSite:
    node: ast.Call
    func: str
    model_id: str | None
    revision: str | None
    rev_kw: ast.keyword | None
    kind: str
    remote_code: bool


def _literal(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def split_lines(code: str) -> list[str]:
    """Lines as ``ast`` numbers them (str.splitlines also breaks on form feeds)."""
    return re.findall(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+$", code)


def parse(code: str) -> ast.AST:
    with warnings.catch_warnings():  # invalid escapes in scanned code are not ours
        warnings.simplefilter("ignore")
        return ast.parse(code)


def string_constants(tree: ast.AST) -> dict[str, str]:
    """Names bound exactly once in the file, to a string literal."""
    values: dict[str, str | None] = {}
    bound: dict[str, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            bound[node.id] = bound.get(node.id, 0) + 1
        elif isinstance(node, ast.arg):  # a parameter shadows the constant
            bound[node.arg] = bound.get(node.arg, 0) + 1
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name):
            values[node.targets[0].id] = _literal(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            values[node.target.id] = _literal(node.value)
    return {n: v for n, v in values.items() if v is not None and bound.get(n) == 1}


def _foreign_pipeline(tree: ast.AST) -> bool:
    """True when bare ``pipeline`` was imported from something else (kfp, …)."""
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module \
                and node.module.split(".")[0] not in ("transformers", "optimum"):
            if any((a.asname or a.name) == "pipeline" for a in node.names):
                return True
    return False


def call_sites(tree: ast.AST, constants: dict[str, str] | None = None) -> list[CallSite]:
    """Every Hub load in a tree, with ids and revisions resolved where possible."""
    consts = string_constants(tree) if constants is None else constants
    foreign = _foreign_pipeline(tree)

    def value(node: ast.AST | None) -> str | None:
        if isinstance(node, ast.Name):
            return consts.get(node.id)
        return _literal(node)

    out: list[CallSite] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", None)
        if name not in _LOADERS:
            continue
        kws = {kw.arg: kw for kw in node.keywords if kw.arg}

        # pipeline(task, model=...): the first positional arg is the task name,
        # not a repo id; the model is the second positional or a keyword.
        if name == "pipeline":
            if isinstance(f, ast.Attribute):
                if getattr(f.value, "id", None) != "transformers":
                    continue
            elif foreign:
                continue
            id_node = node.args[1] if len(node.args) > 1 else None
        else:
            id_node = node.args[0] if node.args else None
        if id_node is None:
            id_node = next((kws[k].value for k in _ID_KW if k in kws), None)
        model_id = value(id_node)

        kind = "dataset" if name == "load_dataset" else "model"
        if "repo_type" in kws:
            rt = value(kws["repo_type"].value)
            kind = rt if rt in ("dataset", "space") else kind
        if model_id is not None and (not _REPO_RE.match(model_id) or
                                     (name == "load_dataset" and model_id in _BUILDERS)):
            continue  # a path on disk or a built-in loader

        rev_kw = next((kws[k] for k in _REV_KW if k in kws), None)
        trust = kws.get("trust_remote_code")
        out.append(CallSite(
            node, name, model_id, value(rev_kw.value) if rev_kw else None, rev_kw, kind,
            isinstance(getattr(trust, "value", None), ast.Constant) and trust.value.value is True))
    return sorted(out, key=lambda c: (c.node.lineno, c.node.col_offset))


def _loads(sites: list[CallSite], code: str, file: str, cell: int | None = None) -> list[Load]:
    lines = split_lines(code)
    out: list[Load] = []
    for c in sites:
        span = lines[c.node.lineno - 1:c.node.end_lineno]
        if any(IGNORE in ln for ln in span):
            continue
        if c.revision and _SHA_RE.match(c.revision):
            pinned, reason = True, "pinned to commit sha"
        elif c.revision:
            pinned, reason = False, f"revision {c.revision!r} is mutable (not a commit sha)"
        elif c.rev_kw is not None:
            pinned, reason = False, "revision is computed at runtime; cannot confirm a commit sha"
        else:
            pinned, reason = False, "no revision pinned"
        if c.remote_code and not pinned:
            reason += "; trust_remote_code=True runs whatever code the repo ships"
        out.append(Load(file, c.node.lineno, c.func, c.model_id, c.revision, pinned,
                        reason, c.kind, c.remote_code, cell))
    return out


def scan_source(code: str, file: str = "<string>") -> list[Load]:
    return _loads(call_sites(parse(code)), code, file)


# -- notebooks -----------------------------------------------------------
def mask_magics(code: str) -> str:
    """Turn IPython ``%magic`` / ``!shell`` lines into comments, same length."""
    return _MAGIC_RE.sub(r"\1#", code)


def notebook_cells(nb: dict) -> list[tuple[int, dict, str]]:
    """(1-based index, cell, source) for each code cell."""
    out = []
    for i, cell in enumerate(nb.get("cells") or [], 1):
        if cell.get("cell_type") == "code":
            src = cell.get("source") or ""
            out.append((i, cell, "".join(src) if isinstance(src, list) else src))
    return out


def notebook_trees(nb: dict) -> list[tuple[int, dict, str, ast.AST]]:
    out = []
    for i, cell, src in notebook_cells(nb):
        try:
            out.append((i, cell, src, parse(mask_magics(src))))
        except (SyntaxError, ValueError):
            continue
    return out


def shared_constants(trees: list[ast.AST]) -> dict[str, str]:
    """Constants visible across notebook cells (one cell sets MODEL, another uses it)."""
    return string_constants(ast.Module(body=[s for t in trees for s in t.body],
                                       type_ignores=[]))


def scan_notebook(text: str, file: str = "<notebook>") -> list[Load]:
    cells = notebook_trees(json.loads(text))
    consts = shared_constants([t for *_, t in cells])
    return [ld for i, _, src, tree in cells
            for ld in _loads(call_sites(tree, consts), src, file, i)]


def scan_path(root: str | Path) -> list[Load]:
    """Scan a file, or recurse a directory for .py files and notebooks."""
    out: list[Load] = []
    for f in source_files(root, {".py", ".ipynb"}):
        text = f.read_text(encoding="utf-8-sig", errors="replace")
        scan = scan_notebook if f.suffix.lower() == ".ipynb" else scan_source
        try:
            out.extend(scan(text, f.as_posix()))
        except (SyntaxError, ValueError, AttributeError, RecursionError):
            continue  # not valid py3 source / notebook JSON; skip, don't crash
    return out


def unpinned(loads: list[Load]) -> list[Load]:
    return [l for l in loads if not l.pinned]
