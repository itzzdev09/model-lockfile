"""modellock CLI.

    modellock discover src/              # flag unpinned model loads (CI gate)
    modellock lock src/ --hub            # create models.lock (resolve on the Hub)
    modellock pin src/                   # write revision=<locked sha> into source
    modellock verify                     # diff the lock against the live Hub
    modellock verify --local DIR --model org/name   # hash downloaded files
    modellock update                     # bump to latest; refuses identity changes
    modellock scan ./model_dir           # static pickle + custom-code scan
    modellock bom                        # emit a CycloneDX ML-BOM

Exit codes: 0 clean, 1 findings, 2 could not run.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import bom as bom_mod
from . import build as build_mod
from . import discover as disc
from . import hub
from . import sarif
from . import scan as scan_mod
from . import verify as verify_mod
from ._walk import source_files
from .lock import Lockfile


def _discover(paths: list[str]) -> list[disc.Load]:
    return [ld for p in paths for ld in disc.scan_path(p)]


def _cmd_discover(args: argparse.Namespace) -> int:
    loads = _discover(args.paths)
    bad = disc.unpinned(loads)
    if args.format == "json":
        print(json.dumps([ld.__dict__ for ld in (bad if args.unpinned_only else loads)], indent=2))
    elif args.format == "sarif":
        print(sarif.dumps([{
            "rule": "unpinned-dataset" if ld.kind == "dataset" else "unpinned-model",
            "level": "error" if ld.remote_code else "warning",
            "message": f"{ld.func}({ld.model_id or '?'}): {ld.reason}",
            "file": ld.file, "line": ld.line} for ld in bad]))
    else:
        for ld in bad if args.unpinned_only else loads:
            flag = "OK " if ld.pinned else "!! "
            print(f"{flag}{ld.where} {ld.func}({ld.model_id or '?'}) - {ld.reason}")
        print(f"\n{len(loads)} load(s), {len(bad)} unpinned")
    return 1 if bad else 0


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.exists():
        raise FileNotFoundError(f"no such file or directory: {target}")
    findings = scan_mod.scan_dir(target) if target.is_dir() else scan_mod.scan_file(target)
    if args.format == "json":
        print(json.dumps([f.__dict__ for f in findings], indent=2))
    elif args.format == "sarif":
        print(sarif.dumps([{
            "rule": "model-" + f.opcode.lower().replace("_", "-"),
            "level": "error" if f.severity == "high" else "warning",
            "message": f"{f.target}: {f.detail}" + (f" (in {f.member})" if f.member else ""),
            "file": f.path} for f in findings]))
    else:
        for f in findings:
            loc = f.path + (f"::{f.member}" if f.member else "")
            print(f"[{f.severity}] {loc} {f.opcode} {f.target} - {f.detail}")
        high = sum(f.severity == "high" for f in findings)
        print(f"\n{len(findings)} finding(s), {high} high")
    bad = ("high", "medium") if args.strict else ("high",)
    return 1 if any(f.severity in bad for f in findings) else 0


def _cmd_lock(args: argparse.Namespace) -> int:
    existing = Lockfile.load(args.lock) if Path(args.lock).exists() else None
    lock, warnings = build_mod.build_lock(
        _discover(args.paths), hub.fetch_snapshot if args.hub else None, existing)
    lock.dump(args.lock)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    n = len(lock.models)
    print(f"wrote {args.lock}: {n} entr{'y' if n == 1 else 'ies'}")
    return 0


def _cmd_update(args: argparse.Namespace) -> int:
    lock = Lockfile.load(args.lock)
    updates = build_mod.update_lock(lock, hub.fetch_snapshot)
    if not args.dry_run:
        lock.dump(args.lock)
    for u in updates:
        if u.blocked:
            print(f"BLOCKED {u.key}: {u.blocked}")
        else:
            print(f"{'would bump' if args.dry_run else 'bumped'}  {u.key}: "
                  f"{(u.old or 'unpinned')[:12]} -> {u.new[:12]}")
    if not updates:
        print("all entries at latest")
    return 1 if any(u.blocked for u in updates) else 0


def _cmd_pin(args: argparse.Namespace) -> int:
    lock = Lockfile.load(args.lock)
    total = 0
    for f in [f for p in args.paths for f in source_files(p, {".py", ".ipynb"})]:
        pin = build_mod.pin_notebook if f.suffix.lower() == ".ipynb" else build_mod.pin_source
        try:
            with open(f, encoding="utf-8", newline="") as fh:
                new, n = pin(fh.read(), lock)
        except (SyntaxError, ValueError):
            continue
        if n:
            total += n
            print(f"{f.as_posix()}: pinned {n} load(s)")
            if not args.dry_run:
                with open(f, "w", encoding="utf-8", newline="") as fh:
                    fh.write(new)
    print(f"{total} load(s) {'would be ' if args.dry_run else ''}pinned")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    lock = Lockfile.load(args.lock)
    ok = "ok - no drift"
    if args.local:
        key = args.model or (lock.keys()[0] if len(lock.models) == 1 else None)
        if key not in lock.models:
            raise ValueError("--local needs --model, one of: " + ", ".join(lock.keys()))
        if not Path(args.local).is_dir():
            raise FileNotFoundError(f"no such directory: {args.local}")
        drifts, checked = verify_mod.verify_local(lock.models[key], args.local, args.all_files)
        if not checked and not drifts:
            raise ValueError(f"none of the files locked for {key} are in {args.local}")
        report = {key: drifts} if drifts else {}
        ok = f"ok - {checked} file(s) match the lock"
    else:
        report = verify_mod.verify_lockfile(lock, hub.fetch_snapshot)
    if args.format == "json":
        print(json.dumps({k: [d.__dict__ for d in v] for k, v in report.items()}, indent=2))
    elif not report:
        print(ok)
    else:
        for key, drifts in report.items():
            for d in drifts:
                print(f"[{d.kind}] {key} - {d.detail}")
    return 1 if report else 0


def _cmd_bom(args: argparse.Namespace) -> int:
    out = bom_mod.dumps(Lockfile.load(args.lock))
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8", newline="\n")
    else:
        print(out, end="")
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="modellock", description="Lockfile + verifier for ML models.",
        epilog="exit codes: 0 clean, 1 findings, 2 could not run")
    parser.add_argument("--version", action="version", version=f"modellock {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def cmd(name, fn, help_, lock=False, paths=False, formats=()):
        p = sub.add_parser(name, help=help_)
        if paths:
            p.add_argument("paths", nargs="+")
        if lock:
            p.add_argument("--lock", default="models.lock", help="default: models.lock")
        if formats:
            p.add_argument("--format", choices=formats, default="text")
        p.set_defaults(fn=fn)
        return p

    d = cmd("discover", _cmd_discover, "flag unpinned model loads in source",
            paths=True, formats=("text", "json", "sarif"))
    d.add_argument("--unpinned-only", action="store_true")

    s = cmd("scan", _cmd_scan, "static pickle + custom-code scan of a model",
            formats=("text", "json", "sarif"))
    s.add_argument("target")
    s.add_argument("--strict", action="store_true", help="exit 1 on medium findings too")

    lk = cmd("lock", _cmd_lock, "create/extend models.lock from discovered loads",
             lock=True, paths=True)
    lk.add_argument("--hub", action="store_true",
                    help="resolve commits, file hashes and owners on the Hub")

    up = cmd("update", _cmd_update, "bump locked entries to the latest commit", lock=True)
    up.add_argument("--dry-run", action="store_true")

    pn = cmd("pin", _cmd_pin, "write revision=<locked sha> into source", lock=True, paths=True)
    pn.add_argument("--dry-run", action="store_true")

    v = cmd("verify", _cmd_verify, "diff a lockfile against the live Hub or files on disk",
            lock=True, formats=("text", "json"))
    v.add_argument("--local", metavar="DIR", help="hash downloaded files instead (offline)")
    v.add_argument("--model", metavar="KEY", help="lock entry that --local holds")
    v.add_argument("--all-files", action="store_true",
                   help="with --local, also report locked files that are absent")

    b = cmd("bom", _cmd_bom, "emit a CycloneDX ML-BOM from a lockfile", lock=True)
    b.add_argument("-o", "--output")
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:  # legacy Windows code pages cannot print every model name
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    args = _parser().parse_args(argv)
    try:
        return args.fn(args)
    except (OSError, ValueError, KeyError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
