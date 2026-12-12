"""modellock CLI: discover | scan | bom.

    modellock discover src/              # flag unpinned model loads (CI gate)
    modellock scan ./model_dir           # static pickle + custom-code scan
    modellock bom --lock models.lock     # emit a CycloneDX ML-BOM
"""
from __future__ import annotations

import argparse
import json
import sys

from . import bom as bom_mod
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
