"""SARIF 2.1.0 output, so findings show up in GitHub code scanning."""
from __future__ import annotations

import json

from . import __version__


def dumps(results: list[dict]) -> str:
    """``results``: dicts with rule, level, message, file and optional line."""
    rules = sorted({r["rule"] for r in results})
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "modellock", "version": __version__,
                "informationUri": "https://github.com/itzzdev09/model-lockfile",
                "rules": [{"id": r, "shortDescription": {"text": r.replace("-", " ")}}
                          for r in rules],
            }},
            "results": [{
                "ruleId": r["rule"], "level": r["level"],
                "message": {"text": r["message"]},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": r["file"].removeprefix("./")},
                    "region": {"startLine": r.get("line") or 1},
                }}],
            } for r in results],
        }],
    }, indent=2)
