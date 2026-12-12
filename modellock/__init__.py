"""modellock — a lockfile and verifier for ML models.

Offline core: discover (AST scan for unpinned loads), lock (models.lock),
scan (static pickle + custom-code), bom (CycloneDX ML-BOM). Online verify /
update against the Hub build on top of these. See ../README.md.
"""

__version__ = "0.0.1"
