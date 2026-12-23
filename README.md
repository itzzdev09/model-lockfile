# modellock

A **lockfile and verifier for ML models** — `package-lock.json` plus Dependabot,
for Hugging Face models and datasets. Standard library only, no dependencies.

**[Try it in your browser](https://itzzdev09.github.io/model-lockfile/)** — the real package, running locally in the page.

![modellock listing unpinned Hugging Face downloads](docs/preview.png)

## The risk

When a Hugging Face account is deleted or renamed, someone else can register the
same name and publish their own files under `Author/ModelName` ("Model Namespace
Reuse", Unit 42). Code that loads `from_pretrained("Author/ModelName")` then
runs the attacker's model. Pinning an immutable commit fixes it; `modellock`
does the pinning, and tells you when the name has changed hands.

## Install

```bash
pip install git+https://github.com/itzzdev09/model-lockfile@v0.1.0
```

Python 3.11+. The command is `modellock`; the package is `model-lockfile`.
**`modellock` on PyPI is an unrelated project — do not install that one.**

## Use it

```bash
modellock discover src/       # find unpinned loads in .py files and notebooks
modellock lock src/ --hub     # resolve each one on the Hub, write models.lock
modellock pin src/            # write revision="<sha>" into your source
```

Commit `models.lock` and the pinned source, then keep them honest:

```bash
modellock verify              # has any locked repo been deleted, replaced or altered?
modellock update              # move to the latest commits; refuses replaced repos
modellock scan ./model_dir    # look for malicious pickles without loading them
modellock verify --local DIR --model org/name   # hash downloaded files, offline
modellock bom -o ml-bom.json  # CycloneDX 1.6 ML-BOM
```

Exit codes are the same everywhere: `0` clean, `1` findings, `2` could not run.
`discover` and `scan` also take `--format json` and `--format sarif`.

### What `discover` understands

`from_pretrained`, `hf_hub_download`, `snapshot_download`, `load_dataset` and
transformers' `pipeline(model=...)`. Ids stored in a constant
(`MODEL = "org/name"`) are resolved, across notebook cells too. Local paths and
built-in dataset loaders are ignored. Only a full 40-character commit SHA counts
as pinned, because branches and tags can move. Silence a line with
`# modellock: ignore`.

### What `verify` reports

| Kind | Meaning |
|---|---|
| `repo_gone` | the name no longer resolves, and may be free to register |
| `repo_replaced` | **same name, different repository** |
| `owner_changed` | the account behind the name is a different account |
| `renamed` | the name now redirects elsewhere |
| `commit_vanished` | the pinned commit no longer exists |
| `hash_changed` | a locked file's content differs |

A re-registered name looks identical, so comparing names proves nothing. The
lock also records the Hub's internal ids for the repository and the account; a new
registration under an old name gets different ones.

### What `scan` catches

It reads pickle opcodes with an emulated stack and memo, and never unpickles.
Imports that PyTorch and NumPy checkpoints normally need are ignored; ones that
can run commands, read files or open sockets are **high**; anything else is
**medium** for you to review (`--strict` fails on those too).

It covers zip, tar and legacy multi-pickle `torch.save` files, gzip/bz2/xz/zlib
(joblib), NumPy object arrays, Keras `Lambda` layers, `auto_map` remote code, and
common evasions: memoised names, dotted attribute walks, payloads before a
deliberate stream break, 7z archives posing as checkpoints, odd file names.

## CI

```yaml
- uses: itzzdev09/model-lockfile@v0.1.0
  with:
    paths: "src"
    lock: "models.lock"      # optional: check the live Hub too
```

pre-commit:

```yaml
- repo: https://github.com/itzzdev09/model-lockfile
  rev: v0.1.0
  hooks: [{ id: modellock-discover }]
```

For a weekly update pull request, copy
[`examples/update-models.yml`](examples/update-models.yml).

## Limits

- Ids built at runtime cannot be locked; they are reported as warnings.
- A clean `scan` is not proof of safety. Prefer `.safetensors` where you can.
- After the first array in a joblib file, the rest is pattern-matched, not parsed.
- Only the Hugging Face Hub. `torch.hub`, ModelScope and Ollama are not covered.
- The internal ids come from the Hub's public API, but Hugging Face does not
  document them as permanent. A change means "look into it", not proof of an attack.
- Signatures (OpenSSF model signing) are not checked.

If you find a popular project loading from an abandoned name, tell its
maintainers. **Do not register the name yourself.**

## Development

```bash
pip install -e ".[dev]"
python -m pytest -q
```

Apache-2.0.
