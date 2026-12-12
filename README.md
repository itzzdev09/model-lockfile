# modellock

A **lockfile and verifier for ML models** — `package-lock.json` + Dependabot,
but for Hugging Face (and friends).

## The risk

"Model Namespace Reuse" (Unit 42): when a Hugging Face author/org is deleted
or transferred, anyone can re-register the `Author/ModelName` and serve a
malicious model in its place. Thousands of open-source projects hard-code such
names and fetch the floating `latest`, so a takeover ships straight into their
pipeline. The standard fix is pinning an immutable commit `revision`.

## What exists, and the gap

`hfpin` already flags unpinned downloads and adds `revision=` SHAs, and ships a
GitHub Action. `modellock` goes further by treating models like a locked
dependency tree:

- a real **lockfile** with per-file content hashes, not just a commit SHA;
- **org-identity drift** detection (creation date / owner id), to catch a
  re-registered namespace even when a name still resolves;
- **pickle / `trust_remote_code` scanning** (delegating to `picklescan` /
  `fickling`, not reinventing them);
- a **CycloneDX ML-BOM** export;
- **update PRs** that bump pinned revisions with a diff summary.

(Some of this could instead land as contributions to `hfpin` — decide once the
scanner exists.)

## Architecture

```
modellock/
  discover.py   # [built] AST scan for unpinned from_pretrained/hf_hub_download/... loads
  lock.py       # [built] read/write models.lock (commit SHA + per-file sha256 + owner snapshot)
  verify.py     # [built] diff live hub state vs lock: hash change, vanished commit, owner drift, rename
  scan.py       # [built] static pickle opcode scan + trust_remote_code / custom-code flags
  bom.py        # [built] CycloneDX 1.6 ML-BOM emit
  cli.py        # [built] modellock discover | scan | verify | bom
  update.py     # [planned] open PRs that re-pin revisions
```

## Usage

```bash
pip install -e .            # offline core, no deps
pip install -e ".[hub]"     # + huggingface_hub for `verify`

modellock discover src/                 # flag unpinned loads; exit 1 on any (CI gate)
modellock scan ./model_dir              # static pickle + custom-code scan; exit 1 on high
modellock verify --lock models.lock     # diff the lock against the live Hub
modellock bom --lock models.lock        # emit a CycloneDX ML-BOM
```

`discover` and `scan` are fully static — no network, no unpickling. `verify`
is the only command that reaches the Hub. A GitHub Action
([`action.yml`](action.yml), sample [workflow](.github/workflows/modellock.yml))
runs `discover`/`scan` as a CI gate.

### `models.lock` (sketch)

```json
{
  "version": 1,
  "models": {
    "bert-base-uncased": {
      "repo": "google-bert/bert-base-uncased",
      "revision": "86b5e0934494bd15c9632b12f734a8a67f723594",
      "files": { "model.safetensors": "sha256:…", "config.json": "sha256:…" },
      "owner": { "id": "google-bert", "created": "2022-11-02", "type": "org" },
      "license": "apache-2.0"
    }
  }
}
```

## Cost

Free. The Hugging Face public API works without a paid key.

## Enhancements

- Verify OpenSSF model-signing (Sigstore) signatures.
- Cover datasets, and other registries: ModelScope, Ollama, `torch.hub`
  (which loads from GitHub repos — same takeover risk).
- Check the local HF cache against the lock.
- Publish a dataset of abandoned orgs still referenced by popular repos and
  notify maintainers. **Do not register the names yourself — report them.**

## Status

Offline core built and tested (discover, lock, scan, verify-diff, bom, CLI,
Action). Remaining: `update.py` (re-pin PRs) and live-Hub integration testing
for `verify`.

## License

Apache-2.0.
