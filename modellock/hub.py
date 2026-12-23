"""Minimal Hugging Face Hub client — standard library only.

Only three read-only endpoints are used: repo info (at a revision or HEAD) and
the organization / user overview, which carries the account's immutable id.

Environment: ``HF_TOKEN`` for private repos, ``HF_ENDPOINT`` for a mirror.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from .verify import Snapshot

_KIND_PATH = {"model": "models", "dataset": "datasets", "space": "spaces"}
_RETRY = {429, 500, 502, 503, 504}


class HubError(RuntimeError):
    """The Hub could not be queried, so nothing can be concluded."""


class _SameHostAuth(urllib.request.HTTPRedirectHandler):
    """Follow redirects (renamed repos) but never forward the token elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new and urllib.parse.urlsplit(new.full_url).netloc != \
                urllib.parse.urlsplit(req.full_url).netloc:
            new.remove_header("Authorization")
        return new


_opener = urllib.request.build_opener(_SameHostAuth)


def _get(path: str, retries: int = 3) -> tuple[int, str | None, dict]:
    """GET an API path -> (status, X-Error-Code, json body)."""
    base = os.environ.get("HF_ENDPOINT", "https://huggingface.co").rstrip("/")
    req = urllib.request.Request(f"{base}/api/{path}",
                                 headers={"User-Agent": f"modellock/{__version__}"})
    token = os.environ.get("HF_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    for attempt in range(retries + 1):
        try:
            with _opener.open(req, timeout=20) as r:
                return r.status, None, json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in _RETRY and attempt < retries:
                time.sleep(2 ** attempt)
                continue
            return e.code, e.headers.get("X-Error-Code"), {}
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            if attempt < retries:
                time.sleep(2 ** attempt)
                continue
            raise HubError(f"cannot reach the Hub: {getattr(e, 'reason', e)}") from e
    raise AssertionError("unreachable")


def _files(info: dict) -> dict[str, str]:
    """LFS files carry a SHA-256; everything else has its git blob id."""
    out: dict[str, str] = {}
    for sib in info.get("siblings") or []:
        sha = (sib.get("lfs") or {}).get("sha256")
        if sha:
            out[sib["rfilename"]] = f"sha256:{sha}"
        elif sib.get("blobId"):
            out[sib["rfilename"]] = f"git-sha1:{sib['blobId']}"
    return out


def snapshot_from_info(info: dict, account: dict | None = None,
                       revision_exists: bool = True) -> Snapshot:
    """Pure: Hub JSON -> Snapshot."""
    account = account or {}
    lic = (info.get("cardData") or {}).get("license")
    return Snapshot(
        revision_exists=revision_exists,
        revision=info.get("sha"),
        canonical_repo=info.get("id"),
        repo_uid=info.get("_id"),
        owner_id=info.get("author"),
        owner_uid=account.get("_id"),
        owner_created=(account.get("createdAt") or "")[:10] or None,
        owner_type=("user" if account.get("type") == "user" else "org") if account else None,
        license=lic if isinstance(lic, str) else None,
        files=_files(info) if revision_exists else {},
    )


_accounts: dict[str, dict | None] = {}


def _account(name: str | None) -> dict | None:
    if not name:
        return None
    if name not in _accounts:
        q = urllib.parse.quote(name, safe="")
        found = None
        for path in (f"organizations/{q}/overview", f"users/{q}/overview"):
            status, _, body = _get(path)
            if status == 200:
                found = body
                break
        _accounts[name] = found
    return _accounts[name]


def fetch_snapshot(repo: str, revision: str | None, kind: str = "model") -> Snapshot:
    """Live Hub state of ``repo`` at ``revision`` (default: HEAD)."""
    base = f"{_KIND_PATH[kind]}/{urllib.parse.quote(repo, safe='/')}"
    at_rev = f"{base}/revision/{urllib.parse.quote(revision, safe='')}" if revision else base
    status, code, info = _get(f"{at_rev}?blobs=true")
    exists_at_rev = True
    if status == 404 and revision and code != "RepoNotFound":
        exists_at_rev = False
        status, code, info = _get(base)
    if status == 200:
        return snapshot_from_info(info, _account(info.get("author")), exists_at_rev)
    # Without a token the Hub answers 401 for repos that do not exist (or are
    # private). With one, 401 means the token itself was refused.
    if status == 404 or (status == 401 and not os.environ.get("HF_TOKEN")):
        return Snapshot(exists=False)
    hint = " (check HF_TOKEN)" if status in (401, 403) else ""
    raise HubError(f"{repo}: the Hub answered HTTP {status}{hint}")
