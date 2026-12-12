"""Static scan of model artifacts — never unpickles.

Pickle files run arbitrary code on load via ``__reduce__``. This scanner walks
the opcode stream with ``pickletools.genops`` (which does **not** execute it)
and flags GLOBAL / STACK_GLOBAL references to dangerous callables and the
REDUCE opcodes that would invoke them. It also flags custom code in a repo
(`.py` files, which only run when ``trust_remote_code=True``).

Newer PyTorch checkpoints (`.pt`, `.ckpt`) are zip archives with a `data.pkl`
member inside; those members are scanned too. `.safetensors` carry no pickle
and are treated as safe.
"""
from __future__ import annotations

import io
import pickletools
import zipfile
from dataclasses import dataclass
from pathlib import Path

# module -> names that are dangerous when reachable from a pickle
_DANGER = {
    "os": {"*"}, "posix": {"*"}, "nt": {"*"}, "subprocess": {"*"},
    "sys": {"*"}, "socket": {"*"}, "shutil": {"*"}, "pty": {"*"},
    "importlib": {"*"}, "runpy": {"*"}, "ctypes": {"*"},
    "builtins": {"eval", "exec", "compile", "open", "__import__",
                 "getattr", "setattr", "globals", "vars"},
    "__builtin__": {"eval", "exec", "compile", "open", "__import__",
                    "getattr", "setattr"},
    "operator": {"attrgetter", "methodcaller"},
    "functools": {"partial"},
    "webbrowser": {"*"},
}
_PICKLE_EXT = {".pkl", ".pickle", ".bin", ".pt", ".pth", ".ckpt", ".model", ".data"}
_SAFE_EXT = {".safetensors", ".json", ".txt", ".md", ".onnx", ".gguf"}


@dataclass
class ScanFinding:
    path: str
    member: str | None
    opcode: str
    target: str
    severity: str  # "high" | "medium"
    detail: str


def _danger(module: str, name: str) -> bool:
    allowed = _DANGER.get(module)
    if allowed is None:
        return False
    return "*" in allowed or name in allowed


def scan_pickle(data: bytes, path: str = "<bytes>", member: str | None = None) -> list[ScanFinding]:
    """Walk pickle opcodes; flag dangerous globals and reduces. No execution."""
    out: list[ScanFinding] = []
    recent: list[str] = []  # recent string pushes, for STACK_GLOBAL
    had_danger = False
    try:
        for opcode, arg, _pos in pickletools.genops(io.BytesIO(data)):
            name = opcode.name
            if name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE",
                        "SHORT_BINSTRING", "BINSTRING", "STRING"):
                if isinstance(arg, (str, bytes)):
                    recent.append(arg.decode() if isinstance(arg, bytes) else arg)
                    recent[:] = recent[-4:]
            elif name == "GLOBAL" and isinstance(arg, str):
                parts = arg.split(" ", 1) if " " in arg else arg.split("\n", 1)
                mod, nm = (parts + [""])[:2]
                if _danger(mod, nm):
                    had_danger = True
                    out.append(ScanFinding(path, member, "GLOBAL", f"{mod}.{nm}",
                                           "high", "imports a dangerous callable"))
            elif name == "STACK_GLOBAL" and len(recent) >= 2:
                mod, nm = recent[-2], recent[-1]
                if _danger(mod, nm):
                    had_danger = True
                    out.append(ScanFinding(path, member, "STACK_GLOBAL", f"{mod}.{nm}",
                                           "high", "imports a dangerous callable"))
            elif name in ("REDUCE", "INST", "OBJ", "NEWOBJ") and had_danger:
                out.append(ScanFinding(path, member, name, "<reduce>",
                                       "high", "invokes a flagged callable at load time"))
    except Exception as e:  # truncated/corrupt stream — report, don't crash
        out.append(ScanFinding(path, member, "ERROR", str(e), "medium",
                               "could not fully parse pickle stream"))
    return out


def scan_file(path: str | Path) -> list[ScanFinding]:
    path = Path(path)
    data = path.read_bytes()
    if data[:4] == b"PK\x03\x04":  # zip (e.g. torch checkpoint)
        out: list[ScanFinding] = []
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if info.filename.endswith((".pkl", ".pickle", "/data.pkl")):
                        out += scan_pickle(zf.read(info), str(path), info.filename)
        except zipfile.BadZipFile:
            pass
        return out
    return scan_pickle(data, str(path))


def scan_dir(root: str | Path) -> list[ScanFinding]:
    """Scan every pickle-bearing artifact and flag custom code in a repo dir."""
    root = Path(root)
    out: list[ScanFinding] = []
    for f in sorted(root.rglob("*")):
        if not f.is_file():
            continue
        ext = f.suffix.lower()
        if ext in _PICKLE_EXT:
            out += scan_file(f)
        elif ext == ".py":
            out.append(ScanFinding(str(f), None, "CUSTOM_CODE", f.name, "medium",
                                   "repo ships python; runs if trust_remote_code=True"))
    return out
