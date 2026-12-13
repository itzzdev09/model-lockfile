# modellock

A **lockfile and verifier for ML models** — `package-lock.json` + Dependabot,
but for Hugging Face models and datasets.

## The risk

"Model Namespace Reuse" (Unit 42): when a Hugging Face author/org is deleted
or transferred, anyone can re-register the `Author/ModelName` and serve a
malicious model in its place. Thousands of open-source projects hard-code such
names and fetch the floating `latest`, so a takeover ships straight into their
pipeline. The standard fix is pinning an immutable commit `revision`.

## What it does

`hfpin` already flags unpinned downloads and adds `revision=` SHAs. `modellock`
treats models like a locked dependency tree:

- a **lockfile** with the pinned commit, per-file SHA-256 (from the Hub's LFS
  metadata) and the owning account, for models *and* datasets;
- **drift detection** against the live Hub: repo gone, owner changed, renamed,
  pinned commit vanished, file hash changed;
- **safe updates**: `update` bumps entries to the latest commit but refuses any
  entry whose owner changed — that is the takeover signal, left for a human;
- **source pinning**: `pin` writes `revision="<sha>"` into your calls;
- a **static pickle scanner** that walks opcodes with `pickletools` (never
  unpickles) and flags dangerous imports, plus repos that ship custom code;
- a **CycloneDX 1.6 ML-BOM** export.

## Install

```bash
pip install -e .            # offline core, standard library only
pip install -e ".[hub]"     # + huggingface_hub for lock --hub / verify / update
```

## Usage

```bash
modellock discover src/             # flag unpinned loads; exit 1 on any (CI gate)
modellock lock src/ --hub           # create models.lock, resolving each entry on the Hub
modellock pin src/                  # write revision="<locked sha>" into the source
modellock verify --lock models.lock # diff the lock against the live Hub; exit 1 on drift
modellock update                    # bump to latest; exit 1 if any bump was blocked
modellock scan ./model_dir          # static pickle + custom-code scan; exit 1 on high
modellock bom --lock models.lock    # emit a CycloneDX ML-BOM
```

Typical adoption: `lock --hub` → `pin` → commit both → run `discover` and
`verify` in CI, and `update` on a schedule (open the PR with your usual
tooling). `discover`, `pin`, `scan` and `bom` never touch the network.

Recognised loaders: `from_pretrained`, `hf_hub_download`, `snapshot_download`,
`pipeline(..., model=...)`, `load_dataset`. A revision counts as pinned only
when it is a full 40-hex commit SHA — branches and tags are mutable.

### `models.lock`

```json
{
  "version": 1,
  "models": {
    "google-bert/bert-base-uncased": {
      "repo": "google-bert/bert-base-uncased",
      "revision": "86b5e0934494bd15c9632b12f734a8a67f723594",
      "files": { "model.safetensors": "sha256:…" },
      "owner": { "id": "google-bert", "created": null, "type": null },
      "license": null,
      "kind": "model"
    }
  }
}
```

## Drift kinds (`verify`)

| Kind | Meaning |
|---|---|
| `repo_gone` | the id no longer resolves — the namespace may be free to re-register |
| `owner_changed` | the owning account differs from the lock — treat as a takeover |
| `renamed` | the id now redirects to another canonical repo |
| `commit_vanished` | the pinned commit no longer exists |
| `hash_changed` | a locked file's content differs at the pinned commit |

## CI

- [`action.yml`](action.yml) — composite Action running `discover` (and
  optionally `scan`) as a gate; sample in [`.github/workflows/modellock.yml`](.github/workflows/modellock.yml).
- [`.github/workflows/tests.yml`](.github/workflows/tests.yml) — test suite on
  Python 3.11–3.13.

## Limits

- Model ids must be string literals to be locked or pinned; dynamic ids are
  reported as warnings.
- Owner tracking is by account id; account creation dates are not fetched.
- Only the Hugging Face Hub. ModelScope, Ollama and `torch.hub` (GitHub repos,
  same takeover risk) are not covered.
- Signature verification (OpenSSF model signing / Sigstore) is not implemented.

## Responsible use

If you find a popular project still loading from an abandoned namespace,
report it to the maintainers. **Do not register the name yourself.**

## License

Apache-2.0.
