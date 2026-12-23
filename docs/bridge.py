"""What the demo page calls. Also used by build.py, so the results shipped with
the page come from the same code that runs in the browser."""
import difflib
import json

from modellock import bom, build, discover, hub, scan
from modellock.lock import Lockfile
from modellock.verify import Snapshot


def check(code: str) -> str:
    try:
        loads = discover.scan_source(code, "app.py")
    except SyntaxError as e:
        return json.dumps({"error": f"line {e.lineno}: {e.msg}"})
    return json.dumps({"loads": [{**ld.__dict__} for ld in loads]})


def lock(code: str, replies: str) -> str:
    """``replies``: {"kind id": {"info": …, "account": …} | null} from the Hub."""
    hub_data = json.loads(replies)

    def fetch(repo, revision, kind):
        r = hub_data.get(f"{kind} {repo}")
        return hub.snapshot_from_info(r["info"], r["account"]) if r else Snapshot(exists=False)

    lockfile, warnings = build.build_lock(discover.scan_source(code, "app.py"), fetch)
    pinned, count = build.pin_source(code, lockfile)
    diff = "".join(difflib.unified_diff(code.splitlines(True), pinned.splitlines(True),
                                        "a/app.py", "b/app.py"))
    return json.dumps({"lock": lockfile.to_json(), "bom": bom.dumps(lockfile), "diff": diff,
                       "pinned": count, "warnings": warnings,
                       "entries": len(Lockfile.loads(lockfile.to_json()).models)})


def scan_file(path: str) -> str:
    return json.dumps({"findings": [f.__dict__ for f in scan.scan_file(path)]})
