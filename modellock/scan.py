"""Static scan of model artifacts — never unpickles.

Pickle files run arbitrary code on load via ``__reduce__``. This scanner reads
the opcode stream with ``pickletools.genops`` (which does **not** execute it)
while emulating the pickle stack and memo, so it knows which callable each
import and call refers to even when the name was memoised or pushed earlier.

Every import is sorted into one of three groups:

  known-safe   what PyTorch / NumPy checkpoints normally need  -> not reported
  dangerous    can run commands, read files, open sockets      -> high
  anything else                                                -> medium (review)

Containers handled: raw and concatenated pickles (legacy ``torch.save``), zip
and tar checkpoints, gzip/bz2/xz/zlib (joblib), NumPy object arrays, and Keras
files with Lambda layers. ``.safetensors`` / ``.gguf`` carry no code.
"""
from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import os
import pickletools
import re
import tarfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

# Importing anything from these (or a submodule) is dangerous.
_DANGER_MODULES = {
    "os", "posix", "nt", "posixpath", "ntpath", "subprocess", "_posixsubprocess",
    "_winapi", "sys", "socket", "_socket", "ssl", "shutil", "pty", "importlib",
    "imp", "zipimport", "pkgutil", "runpy", "ctypes", "_ctypes", "cffi",
    "webbrowser", "pickle", "_pickle", "dill", "cloudpickle", "joblib", "marshal",
    "shelve", "code", "codeop", "pdb", "bdb", "timeit", "trace", "cProfile",
    "profile", "asyncio", "multiprocessing", "concurrent", "threading", "_thread",
    "signal", "urllib", "urllib3", "http", "requests", "httpx", "aiohttp", "ftplib",
    "smtplib", "telnetlib", "xmlrpc", "tempfile", "pathlib", "io", "_io", "platform",
    "commands", "pip", "setuptools", "distutils", "ensurepip", "venv", "site",
    "inspect", "doctest", "unittest", "pydoc", "gc", "sqlite3", "logging",
    "tkinter", "idlelib", "lib2to3",
}
# Dangerous members of modules that are otherwise ordinary.
_DANGER_NAMES = {
    "builtins": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr",
                 "delattr", "globals", "locals", "vars", "input", "breakpoint",
                 "execfile", "apply"},
    "operator": {"attrgetter", "methodcaller", "itemgetter"},
    "types": {"FunctionType", "CodeType", "LambdaType", "ModuleType", "MethodType"},
    "torch": {"load", "hub", "compile"},
    "torch.serialization": {"load"},
    "torch.jit": {"load", "script"},
    "numpy": {"load", "fromfile", "loadtxt", "genfromtxt"},
    "pandas": {"read_pickle", "eval"},
}
_DANGER_PREFIX = ("torch.hub", "torch.utils.collect_env", "torch.utils.cpp_extension",
                  "numpy.testing", "numpy.f2py", "numpy.distutils")
_DANGER_PARTS = {"system", "popen", "Popen", "eval", "exec", "__globals__",
                 "__builtins__", "__subclasses__", "__import__", "__getattribute__"}

_SAFE = {
    "collections": {"OrderedDict", "defaultdict", "Counter", "deque"},
    "builtins": {"set", "frozenset", "list", "dict", "tuple", "int", "float", "bool",
                 "str", "bytes", "bytearray", "complex", "slice", "range", "object"},
    "_codecs": {"encode"},
    "copyreg": {"_reconstructor"},
    "copy_reg": {"_reconstructor"},
    "datetime": {"datetime", "date", "time", "timedelta", "timezone"},
    "argparse": {"Namespace"},
    "numpy": {"dtype", "ndarray", "generic", "bool_"},
    "torch": {"Size", "device", "dtype", "Tensor"},
    "torch._tensor": {"_rebuild_from_type_v2"},
    "torch.serialization": {"_get_layout"},
    "torch.nn.parameter": {"Parameter"},
    "joblib.numpy_pickle": {"NumpyArrayWrapper"},
}
_SAFE_RE = re.compile(
    r"^torch\._utils\._rebuild_\w+$"
    r"|^torch(\.cuda)?\.\w+Storage$"
    r"|^torch\.storage\.\w+Storage$"
    r"|^torch\.(q?u?int\d+|b?float\d*\w*|double|half|long|short|bool|complex\d+|strided|sparse_\w+)$"
    r"|^numpy\.(_core|core)\.multiarray\.(_reconstruct|scalar|_frombuffer)$"
    r"|^numpy\.(_core|core)\.numeric\._frombuffer$"
    r"|^numpy\.random\._pickle\.__(randomstate|generator|bit_generator)_ctor$"
    r"|^numpy\.random\.(_(mt19937|pcg64|philox|sfc64)\.\w+|bit_generator\.\w*SeedSequence)$"
    r"|^numpy\.dtypes\.\w+DType$"
    r"|^numpy\.u?(int|float|complex)\d+$")

_PICKLE_EXT = {".pkl", ".pickle", ".bin", ".pt", ".pth", ".ckpt", ".model", ".data",
               ".joblib", ".npy", ".npz", ".h5", ".hdf5", ".keras", ".pt2", ".mar", ".tar"}
_SAFE_EXT = {".safetensors", ".gguf", ".txt", ".md", ".onnx"}  # carry no code
_ZLIB_CAP = 512 << 20  # decompressed bytes we are willing to hold in memory


@dataclass
class ScanFinding:
    path: str
    member: str | None
    opcode: str
    target: str
    severity: str  # "high" | "medium"
    detail: str


def classify(module: str, name: str) -> str:
    """'safe' | 'high' | 'medium' for an import of ``module.name``."""
    module = {"__builtin__": "builtins"}.get(module, module)
    if name in _SAFE.get(module, ()) or _SAFE_RE.match(f"{module}.{name}"):
        return "safe"
    if module.split(".")[0] in _DANGER_MODULES or module.startswith(_DANGER_PREFIX):
        return "high"
    parts = name.split(".")  # protocol 4 names may walk attributes: "os.system"
    if parts[0] in _DANGER_NAMES.get(module, ()):
        return "high"
    if _DANGER_PARTS & set(parts) or (len(parts) > 1 and _DANGER_MODULES & set(parts)):
        return "high"
    return "medium"


_RESYNC_RE = re.compile(  # <len>module <len>name STACK_GLOBAL, or c module\\n name\\n
    rb"\x8c(.)([\w.]{1,80}?)\x94?\x8c(.)([\w.]{1,80}?)\x94?\x93"
    rb"|c([a-zA-Z_][\w.]{1,80})\n([a-zA-Z_][\w.]{1,80})\n[(\x80-\x9fXUq]", re.S)


def _resync(fh, path: str, member: str | None) -> list[ScanFinding]:
    """Search what follows a break for dangerous imports by byte pattern."""
    out: dict[str, ScanFinding] = {}
    tail = b""
    while chunk := fh.read(16 << 20):
        for m in _RESYNC_RE.finditer(tail + chunk):
            n1, mod, n2, name, gmod, gname = m.groups()
            if mod is not None and (n1[0] != len(mod) or n2[0] != len(name)):
                continue
            ref = ((mod or gmod).decode("ascii", "replace"), (name or gname).decode("ascii", "replace"))
            if classify(*ref) == "high":
                out.setdefault(".".join(ref), ScanFinding(
                    path, member, "GLOBAL", ".".join(ref), "high",
                    "imports a dangerous callable (after a break in the stream)"))
        tail = chunk[-256:]
    return list(out.values())


# -- the pickle machine --------------------------------------------------
_MARK = object()


class _Ref(str):
    """A resolved ``module.name`` on the emulated stack."""
    level = "medium"


def _walk(fh, path: str, member: str | None) -> tuple[list[ScanFinding], bool, str | None]:
    """Emulate one pickle. Returns (findings, saw STOP, error)."""
    out: list[ScanFinding] = []
    stack: list = []
    memo: dict[int, object] = {}
    seen: set[tuple[str, str]] = set()

    def report(op: str, target: str, sev: str, detail: str) -> None:
        if (op, target) not in seen:
            seen.add((op, target))
            out.append(ScanFinding(path, member, op, target, sev, detail))

    def resolve(op: str, module, name) -> object:
        if type(module) is not str or type(name) is not str:
            report(op, "<computed>", "high", "import name is computed at load time")
            return None
        ref = _Ref(f"{module}.{name}")
        ref.level = classify(module, name)
        if ref.level == "high":
            report(op, ref, "high", "imports a dangerous callable")
        elif ref.level == "medium":
            report(op, ref, "medium", "imports a callable outside the known-safe list")
        return ref

    def call(op: str, target) -> None:
        if isinstance(target, _Ref) and target.level == "high":
            report(op, target, "high", "calls it while loading")

    try:
        for op, arg, _pos in pickletools.genops(fh):
            name = op.name
            if name == "STOP":
                return out, True, None
            before, after = op.stack_before, list(op.stack_after)
            popped: list = []
            if pickletools.markobject in before or (name == "POP" and stack and stack[-1] is _MARK):
                while stack and stack[-1] is not _MARK:
                    popped.append(stack.pop())
                if stack:
                    stack.pop()
                popped.reverse()
                n = before.index(pickletools.markobject) if pickletools.markobject in before else 0
            else:
                n = len(before)
            args = stack[-n:] if n else []
            if n:
                del stack[-n:]

            result: object = None
            if name in ("PUT", "BINPUT", "LONG_BINPUT"):
                memo[arg] = args[-1] if args else (stack[-1] if stack else None)
            elif name == "MEMOIZE":
                memo[len(memo)] = args[-1] if args else None
            if name in ("PUT", "BINPUT", "LONG_BINPUT", "MEMOIZE"):
                result = args[-1] if args else None
            elif name in ("GET", "BINGET", "LONG_BINGET"):
                result = memo.get(arg)
            elif name == "DUP":
                stack.extend([args[-1] if args else None] * 2)
                continue
            elif "UNICODE" in name or "STRING" in name:
                result = arg.decode("latin-1") if isinstance(arg, bytes) else arg
            elif name == "GLOBAL":
                result = resolve(name, *(arg.split(" ", 1) + [""])[:2])
            elif name == "STACK_GLOBAL":
                result = resolve(name, *(args if len(args) == 2 else (None, None)))
            elif name == "INST":
                call(name, resolve(name, *(arg.split(" ", 1) + [""])[:2]))
            elif name == "OBJ":
                call(name, popped[0] if popped else None)
            elif name in ("REDUCE", "NEWOBJ", "NEWOBJ_EX"):
                call(name, args[0] if args else None)
            elif name in ("EXT1", "EXT2", "EXT4"):
                report(name, f"extension #{arg}", "medium", "uses the copyreg extension registry")
            for obj in after:
                stack.append(_MARK if obj is pickletools.markobject else result)
        return out, False, "no STOP opcode"
    except Exception as e:  # truncated / corrupt / not a pickle: report, don't crash
        return out, False, str(e) or type(e).__name__


def scan_stream(fh, path: str = "<bytes>", member: str | None = None) -> list[ScanFinding]:
    """Scan every pickle stored back to back in ``fh`` (legacy torch files hold
    several, and only a later one carries the objects)."""
    start = fh.tell()
    looks_pickled = fh.read(1) == b"\x80"
    fh.seek(start)
    out: list[ScanFinding] = []
    first = True
    while True:
        found, complete, error = _walk(fh, path, member)
        if complete:
            out += found
        else:
            # Trailing tensor bytes can decode as junk; only trust alarms there.
            out += [f for f in found if first and looks_pickled or f.severity == "high"]
            if first and looks_pickled:
                fh.seek(start)  # the exact break position is not trustworthy
                joblib = b"NumpyArrayWrapper" in fh.read(1 << 16)
                fh.seek(start)
                out += _resync(fh, path, member)
                out.append(ScanFinding(
                    path, member, "JOBLIB_ARRAYS" if joblib else "ERROR",
                    "numpy data inside the stream" if joblib else error or "", "medium",
                    "only pattern-scanned past the first array" if joblib else
                    "pickle stream is broken; code before the break still runs"))
            break
        first = False
        if not fh.read(1):
            break
        fh.seek(-1, os.SEEK_CUR)
    unique = {(f.opcode, f.target): f for f in reversed(out)}
    return list(unique.values())[::-1]


def scan_pickle(data: bytes, path: str = "<bytes>", member: str | None = None) -> list[ScanFinding]:
    return scan_stream(io.BytesIO(data), path, member)


# -- containers ----------------------------------------------------------
def _scan_npy(fh, path: str, member: str | None) -> list[ScanFinding]:
    fh.seek(6)
    major = fh.read(2)[0]
    size = int.from_bytes(fh.read(2 if major == 1 else 4), "little")
    header = fh.read(size)
    if b"'O'" not in header and b"|O" not in header:
        return []
    return [ScanFinding(path, member, "OBJECT_ARRAY", "dtype=object", "medium",
                        "array is stored as a pickle (needs allow_pickle=True)"),
            *scan_stream(fh, path, member)]


def _scan_keras_config(text: str, path: str, member: str | None) -> list[ScanFinding]:
    if re.search(r'"class_name"\s*:\s*"Lambda"', text):
        return [ScanFinding(path, member, "LAMBDA_LAYER", "Lambda", "high",
                            "Keras Lambda layer carries marshalled Python bytecode")]
    return []


def _scan_zip(fh, path: str) -> list[ScanFinding]:
    out: list[ScanFinding] = []
    try:
        with zipfile.ZipFile(fh) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                with zf.open(info) as m:
                    head = m.read(8)
                    if info.filename.endswith((".pkl", ".pickle")) or _is_pickle(head) \
                            or head[:6] == b"\x93NUMPY":
                        m.seek(0)
                        out += _scan_handle(m, path, info.filename)
                    elif info.filename.endswith("config.json"):
                        m.seek(0)
                        out += _scan_keras_config(m.read().decode("utf-8", "replace"),
                                                  path, info.filename)
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError,
            zlib.error, OSError) as e:
        out.append(ScanFinding(path, None, "ERROR", str(e), "high",
                               "archive cannot be read, so it cannot be cleared"))
    return out


def _is_pickle(head: bytes) -> bool:
    return len(head) > 1 and head[0] == 0x80 and 2 <= head[1] <= 5


def _scan_handle(fh, path: str, member: str | None = None) -> list[ScanFinding]:
    """Dispatch on content, not on the file name."""
    head = fh.read(262)
    fh.seek(0)
    if head[:4] == b"PK\x03\x04" and member is None:
        return _scan_zip(fh, path)
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return [ScanFinding(path, member, "ARCHIVE", "7z", "high",
                            "7z archive posing as a model; used to slip past scanners")]
    if head[:6] == b"\x93NUMPY":
        return _scan_npy(fh, path, member)
    if head[:8] == b"\x89HDF\r\n\x1a\n":
        config = fh.read(_ZLIB_CAP).decode("latin-1")
        return _scan_keras_config(config, path, member)
    if head[257:262] == b"ustar" and member is None:
        out: list[ScanFinding] = []
        with tarfile.open(fileobj=fh) as tf:
            for info in tf:
                m = tf.extractfile(info) if info.isfile() else None
                if m:
                    out += _scan_handle(m, path, info.name)
        return out
    if member is None:
        inner = None
        if head[:2] == b"\x1f\x8b":
            inner = gzip.GzipFile(fileobj=fh)
        elif head[:3] == b"BZh":
            inner = bz2.BZ2File(fh)
        elif head[:6] == b"\xfd7zXZ\x00":
            inner = lzma.LZMAFile(fh)
        elif head[:2] in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda"):
            d = zlib.decompressobj()
            inner = io.BytesIO(d.decompress(fh.read(_ZLIB_CAP), _ZLIB_CAP))
        if inner is not None:
            return _scan_handle(inner, path, "<compressed>")
    return scan_stream(fh, path, member)


def scan_file(path: str | Path) -> list[ScanFinding]:
    name = Path(path).as_posix()
    try:
        with open(path, "rb") as fh:
            return _scan_handle(fh, name)
    except (OSError, EOFError, zlib.error, lzma.LZMAError, tarfile.TarError, IndexError) as e:
        if isinstance(e, FileNotFoundError):
            raise
        return [ScanFinding(name, None, "ERROR", str(e), "high",
                            "file cannot be read, so it cannot be cleared")]


def _scan_auto_map(path: Path) -> list[ScanFinding]:
    try:
        auto_map = json.loads(path.read_text(encoding="utf-8")).get("auto_map") or {}
    except (ValueError, OSError, AttributeError):
        return []
    refs = {r for v in getattr(auto_map, "values", list)()
            for r in (v if isinstance(v, list) else [v]) if isinstance(r, str)}
    return [ScanFinding(path.as_posix(), None, "AUTO_MAP", ref, "medium",
                        f"pulls code from another repo ({ref.split('--')[0]}) "
                        "when trust_remote_code=True" if "--" in ref else
                        "loads this class when trust_remote_code=True")
            for ref in sorted(refs)]


def scan_dir(root: str | Path) -> list[ScanFinding]:
    """Scan every pickle-bearing artifact and flag custom code in a repo dir."""
    out: list[ScanFinding] = []
    for f in sorted(Path(root).rglob("*")):
        if not f.is_file() or ".git" in f.parts:
            continue
        ext = f.suffix.lower()
        if ext in _PICKLE_EXT:
            out += scan_file(f)
        elif ext == ".py":
            out.append(ScanFinding(f.as_posix(), None, "CUSTOM_CODE", f.name, "medium",
                                   "repo ships python; runs if trust_remote_code=True"))
        elif f.name in ("config.json", "tokenizer_config.json"):
            out += _scan_auto_map(f)
        elif ext not in _SAFE_EXT:
            with open(f, "rb") as fh:  # a pickle under an unexpected name
                if _is_pickle(fh.read(2)):
                    out += scan_file(f)
    return out
