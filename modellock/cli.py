"""modellock CLI.

    modellock discover src/              # flag unpinned model loads (CI gate)
    modellock lock src/ --hub            # create models.lock (resolve on the Hub)
    modellock pin src/                   # write revision=<locked sha> into source
    modellock verify                     # diff the lock against the live Hub
    modellock update                     # bump to latest; refuses owner changes
    modellock scan ./model_dir           # static pickle + custom-code scan
    modellock bom --lock models.lock     # emit a CycloneDX ML-BOM
"""
from __future__ import annotations

import argparse
import json
import sys

from . import bom as bom_mod
from . import build as build_mod
from . import discover as disc
from . import scan as scan_mod
from . import verify as verify_mod
from .lock import Lockfile


def _cmd_discover(args: argparse.Namespace) -> int:
    loads: list[disc.Load] = []
    for p in args.paths:
        loads += disc.scan_path(p)
    shown = disc.unpinned(loads) if args.unpinned_only else loads
    if args.format == "json":
        print(json.dumps([l.__dict__ for l in shown], indent=2))
    else:
        for l in shown:
            flag = "OK " if l.pinned else "!! "
            print(f"{flag}{l.file}:{l.line} {l.func}({l.model_id or '?'}) — {l.reason}")
        n = len(disc.unpinned(loads))
        print(f"\n{len(loads)} load(s), {n} unpinned")
    return 1 if disc.unpinned(loads) else 0


def _cmd_scan(args: argparse.Namespace) -> int:
    findings = scan_mod.scan_dir(args.target) if _is_dir(args.target) \
        else scan_mod.scan_file(args.target)
    if args.format == "json":
        print(json.dumps([f.__dict__ for f in findings], indent=2))
    else:
        for f in findings:
            loc = f"{f.path}" + (f"::{f.member}" if f.member else "")
            print(f"[{f.severity}] {loc} {f.opcode} {f.target} — {f.detail}")
        print(f"\n{len(findings)} finding(s)")
    return 1 if any(f.severity == "high" for f in findings) else 0


def _cmd_lock(args: argparse.Namespace) -> int:
    from pathlib import Path
    loads: list[disc.Load] = []
    for p in args.paths:
        loads += disc.scan_path(p)
    existing = Lockfile.load(args.lock) if Path(args.lock).exists() else None
    fetch = verify_mod.fetch_snapshot if args.hub else None
    try:
        lock, warnings = build_mod.build_lock(loads, fetch, existing)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    lock.dump(args.lock)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    print(f"wrote {args.lock}: {len(lock.models)} entr{'y' if len(lock.models) == 1 else 'ies'}")
    return 0


def _cmd_update(args: argparse.Namespace) -> int:
    lock = Lockfile.load(args.lock)
    try:
        updates = build_mod.update_lock(lock, verify_mod.fetch_snapshot)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    lock.dump(args.lock)
    blocked = [u for u in updates if u.blocked]
    for u in updates:
        if u.blocked:
            print(f"BLOCKED {u.key}: {u.blocked}")
        else:
            print(f"bumped  {u.key}: {(u.old or 'unpinned')[:12]} -> {u.new[:12]}")
    if not updates:
        print("all entries at latest")
    return 1 if blocked else 0


def _cmd_pin(args: argparse.Namespace) -> int:
    from pathlib import Path
    lock = Lockfile.load(args.lock)
    files = []
    for p in args.paths:
        p = Path(p)
        files += [p] if p.is_file() else sorted(p.rglob("*.py"))
    total = 0
    for f in files:
        with open(f, encoding="utf-8", newline="") as fh:
            code = fh.read()
        try:
            new, n = build_mod.pin_source(code, lock)
        except SyntaxError:
            continue
        if n:
            total += n
            print(f"{f}: pinned {n} load(s)")
            if not args.dry_run:
                with open(f, "w", encoding="utf-8", newline="") as fh:
                    fh.write(new)
    print(f"{total} load(s) {'would be ' if args.dry_run else ''}pinned")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    lock = Lockfile.load(args.lock)
    try:
        report = verify_mod.verify_lockfile(lock, verify_mod.fetch_snapshot)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps({k: [d.__dict__ for d in v] for k, v in report.items()}, indent=2))
    else:
        if not report:
            print("ok — no drift")
        for key, drifts in report.items():
            for d in drifts:
                print(f"[{d.kind}] {key} ({d.repo}) — {d.detail}")
    return 1 if report else 0


def _cmd_bom(args: argparse.Namespace) -> int:
    lock = Lockfile.load(args.lock)
    out = bom_mod.dumps(lock)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
    else:
        print(out, end="")
    return 0


def _is_dir(p: str) -> bool:
    from pathlib import Path
    return Path(p).is_dir()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="modellock",
                                     description="Lockfile + verifier for ML models.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("discover", help="flag unpinned model loads in source")
    d.add_argument("paths", nargs="+")
    d.add_argument("--format", choices=("text", "json"), default="text")
    d.add_argument("--unpinned-only", action="store_true")
    d.set_defaults(fn=_cmd_discover)

    s = sub.add_parser("scan", help="static pickle + custom-code scan of a model")
    s.add_argument("target")
    s.add_argument("--format", choices=("text", "json"), default="text")
    s.set_defaults(fn=_cmd_scan)

    lk = sub.add_parser("lock", help="create/extend models.lock from discovered loads")
    lk.add_argument("paths", nargs="+")
    lk.add_argument("--lock", default="models.lock")
    lk.add_argument("--hub", action="store_true",
                    help="resolve commits, file hashes and owners on the Hub")
    lk.set_defaults(fn=_cmd_lock)

    up = sub.add_parser("update", help="bump locked entries to the latest commit")
    up.add_argument("--lock", default="models.lock")
    up.set_defaults(fn=_cmd_update)

    pn = sub.add_parser("pin", help="write revision=<locked sha> into source")
    pn.add_argument("paths", nargs="+")
    pn.add_argument("--lock", default="models.lock")
    pn.add_argument("--dry-run", action="store_true")
    pn.set_defaults(fn=_cmd_pin)

    v = sub.add_parser("verify", help="diff a lockfile against live Hub state")
    v.add_argument("--lock", required=True)
    v.add_argument("--format", choices=("text", "json"), default="text")
    v.set_defaults(fn=_cmd_verify)

    b = sub.add_parser("bom", help="emit a CycloneDX ML-BOM from a lockfile")
    b.add_argument("--lock", required=True)
    b.add_argument("--output")
    b.set_defaults(fn=_cmd_bom)

    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
