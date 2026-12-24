# modellock

[![tests](https://github.com/itzzdev09/model-lockfile/actions/workflows/tests.yml/badge.svg)](https://github.com/itzzdev09/model-lockfile/actions/workflows/tests.yml)

**A lockfile for Hugging Face models and datasets.** It pins each one to an exact
commit, tells you if the repository behind a name is replaced, and scans model
files for malicious pickles. Python 3.11+, no dependencies.

**[Try it in your browser](https://itzzdev09.github.io/model-lockfile/)**: it runs
the real package inside the page.

![modellock listing unpinned Hugging Face downloads](docs/preview.png)

## Quick start

```bash
pip install git+https://github.com/itzzdev09/model-lockfile@v0.1.0
modellock discover src/
```

> **Do not run `pip install modellock`.** That PyPI package is an unrelated
> project. This one is installed from GitHub; its command is `modellock`.

`discover` lists every model your code downloads and whether it can change under
you. From [`examples/`](examples/):

```text
!! examples/loads_sample.py:6 from_pretrained(google-bert/bert-base-uncased) - no revision pinned
!! examples/loads_sample.py:9 from_pretrained(some-org/model) - revision 'main' is mutable (not a commit sha)
OK examples/loads_sample.py:12 from_pretrained(google-bert/bert-base-uncased) - pinned to commit sha
!! examples/loads_sample.py:18 hf_hub_download(some-org/model) - no revision pinned
!! examples/loads_sample.py:20 pipeline(distilbert-base-uncased) - no revision pinned

5 load(s), 4 unpinned
```

Then lock and pin them:

```bash
modellock lock src/ --hub     # look each one up on the Hub, write models.lock
modellock pin src/            # write revision="<commit>" into your source
modellock verify              # later: has anything been deleted, replaced or altered?
```

Commit `models.lock` and the pinned source. `pin` edits your files; add
`--dry-run` to see how many loads it would change first.

## Why

When a Hugging Face account is deleted or renamed, someone else can register the
same name and publish their own files under `Author/ModelName`. Code that loads
that name then gets the attacker's model. Unit 42 describes this as
[Model Namespace Reuse](https://unit42.paloaltonetworks.com/model-namespace-reuse/).

Pinning to a commit fixes it, because a commit cannot be changed. `modellock` does
the pinning, and tells you when a name has changed hands.

## Commands

| Command | What it does |
|---|---|
| `modellock discover PATH...` | find unpinned loads in `.py` files and notebooks |
| `modellock lock PATH... --hub` | record the commit, file hashes and owner in `models.lock` |
| `modellock pin PATH...` | write the locked commit into your source |
| `modellock verify` | compare the lock with the live Hub |
| `modellock verify --local DIR --model org/name` | hash downloaded files instead, offline |
| `modellock update` | move to the latest commits; refuses replaced repositories |
| `modellock scan PATH` | look for malicious pickles without loading them |
| `modellock bom -o ml-bom.json` | write a [CycloneDX](https://cyclonedx.org/capabilities/mlbom/) 1.6 ML-BOM, an inventory of your models |

Exit codes: `0` clean, `1` findings, `2` could not run. `discover` and `scan`
take `--format text`, `json` or `sarif`; `verify` takes `text` or `json`.

Set `HF_TOKEN` for private repositories and `HF_ENDPOINT` to use a mirror.

### What `discover` understands

`from_pretrained`, `hf_hub_download`, `snapshot_download`, `load_dataset` and
transformers' `pipeline(model=...)`. Names stored in a constant
(`MODEL = "org/name"`) are resolved, across notebook cells too. Local paths and
built-in dataset loaders are ignored.

Only a full 40-character commit counts as pinned, because branches and tags can
move. Silence a line with `# modellock: ignore`.

### What `verify` reports

| Kind | Meaning |
|---|---|
| `repo_gone` | the name no longer resolves, and may be free to register |
| `repo_replaced` | **same name, different repository** |
| `owner_changed` | the account behind the name is a different account |
| `renamed` | the name now redirects elsewhere |
| `commit_vanished` | the pinned commit no longer exists |
| `hash_changed` | a locked file's content differs |

A re-registered name looks identical, so comparing names proves nothing. The lock
also records the Hub's internal ids for the repository and the account. A new
registration under an old name gets different ones.

### What `scan` catches

It reads the pickle instructions and never unpickles, so scanning a file does not
run it. Imports that PyTorch and NumPy checkpoints normally need are ignored.
Ones that can run commands, read files or open sockets are **high**. Anything else
is **medium**, for you to review; `--strict` fails on those too.

<details>
<summary>Formats and evasions covered</summary>

- zip, tar and legacy multi-pickle `torch.save` files
- gzip, bz2, xz and zlib (joblib)
- NumPy object arrays
- Keras `Lambda` layers
- `auto_map` remote code
- Evasions: memoised names, dotted attribute walks, payloads placed before a
  deliberate stream break, 7z archives posing as checkpoints, odd file names

</details>

## Run it in CI

```yaml
- uses: actions/checkout@v4
- uses: itzzdev09/model-lockfile@v0.1.0
  with:
    paths: "src"
    lock: "models.lock"
```

| Input | Default | Meaning |
|---|---|---|
| `paths` | `.` | source to check, separated by spaces |
| `fail-on-unpinned` | `true` | fail when an unpinned load is found |
| `lock` | none | lockfile to verify against the live Hub |
| `scan-dir` | none | model folder to scan for malicious pickles |
| `sarif` | none | also write SARIF here, for GitHub code scanning |
| `hf-token` | none | needed only to verify private repositories |
| `python-version` | `3.12` | Python to run it with |

As a pre-commit hook:

```yaml
- repo: https://github.com/itzzdev09/model-lockfile
  rev: v0.1.0
  hooks: [{ id: modellock-discover }]
```

For a weekly pull request with new model versions, copy
[`examples/update-models.yml`](examples/update-models.yml).

## Limits

- Names built at runtime cannot be locked. They are reported as warnings.
- A clean `scan` is not proof of safety. Prefer `.safetensors` where you can.
- After the first array in a joblib file, the rest is pattern-matched, not parsed.
- Hugging Face Hub only. `torch.hub`, ModelScope and Ollama are not covered.
- The internal ids come from the Hub's public API, but Hugging Face does not
  document them as permanent. A change means "look into it", not proof of an
  attack.
- Signatures (OpenSSF model signing) are not checked.

Found a popular project loading from an abandoned name? Tell its maintainers.
**Do not register the name yourself.**

## Development

```bash
git clone https://github.com/itzzdev09/model-lockfile && cd model-lockfile
pip install -e ".[dev]"
python -m pytest -q
```

## Related

[cryptomod](https://github.com/itzzdev09/crypto-codemod) finds crypto a quantum
computer will break. [mcpfuzz](https://github.com/itzzdev09/mcp-fuzzer) fuzzes MCP
servers.

## License

[Apache-2.0](LICENSE)
