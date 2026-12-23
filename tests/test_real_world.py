"""Source shapes seen in real projects, identity checks, and the CLI contract."""
import json

import pytest

from modellock import bom, build, discover, hub, verify
from modellock.cli import main
from modellock.lock import LockedModel, Lockfile, Owner
from modellock.verify import Snapshot

SHA_A, SHA_B = "a" * 40, "b" * 40


def one(src):
    return discover.scan_source(src)[0]


# -- discover ------------------------------------------------------------
def test_constant_ids_are_resolved():
    ld = one(f'MODEL = "org/m"\nREV = "{SHA_A}"\nA.from_pretrained(MODEL, revision=REV)\n')
    assert ld.model_id == "org/m" and ld.pinned


def test_reassigned_or_shadowed_names_are_not_guessed():
    assert one('M = "a/b"\nM = "c/d"\nA.from_pretrained(M)\n').model_id is None
    assert one('M = "a/b"\ndef f(M):\n    A.from_pretrained(M)\n').model_id is None


@pytest.mark.parametrize("call", [
    'A.from_pretrained("./out")', 'A.from_pretrained("/models/x")',
    'A.from_pretrained("C:\\\\m\\\\x")', 'load_dataset("csv", data_files="x.csv")',
    'A.from_pretrained("org/m")  # modellock: ignore',
    'from kfp.dsl import pipeline\npipeline(name="x")', '@dsl.pipeline(name="x")\ndef f(): ...'])
def test_not_a_hub_load(call):
    assert discover.scan_source(call + "\n") == []


def test_repo_type_and_remote_code():
    assert one('snapshot_download("o/d", repo_type="dataset")').kind == "dataset"
    ld = one('A.from_pretrained("o/m", trust_remote_code=True)')
    assert ld.remote_code and "trust_remote_code" in ld.reason


def test_virtualenvs_are_skipped_and_missing_paths_fail(tmp_path, capsys):
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "x.py").write_text('A.from_pretrained("o/m")')
    assert discover.scan_path(tmp_path) == []
    assert main(["discover", str(tmp_path / "nope")]) == 2   # a typo must not pass CI
    assert "no such file" in capsys.readouterr().err


# -- notebooks -----------------------------------------------------------
def notebook():
    cell = lambda *src: {"cell_type": "code", "source": list(src), "outputs": []}  # noqa: E731
    return json.dumps({"cells": [
        {"cell_type": "markdown", "source": ["# hi"]},
        cell("!pip install transformers\n", 'MODEL = "org/m"'),
        cell("%time m = 1\n", "A.from_pretrained(MODEL)")], "nbformat": 4})


def test_notebook_discover_and_pin():
    ld, = discover.scan_notebook(notebook(), "n.ipynb")
    assert (ld.model_id, ld.where) == ("org/m", "n.ipynb#cell3:2")
    lock = Lockfile(models={"org/m": LockedModel("org/m", SHA_A)})
    out, n = build.pin_notebook(notebook(), lock)
    assert n == 1 and discover.scan_notebook(out)[0].pinned
    assert "!pip install" in out and "%time" in out   # magics survive


# -- pin -----------------------------------------------------------------
@pytest.mark.parametrize("src", [
    'A.from_pretrained("org/m")\n',
    'A.from_pretrained(\n    "org/m",  # base (small)\n)\n',
    'A.from_pretrained("org/m", **kw)\n',
    'A.from_pretrained("org/m", dtype=("a"))\n',
    'x = "é"; A.from_pretrained("org/m", n=(1 + 2),)\n',
    'A.from_pretrained("org/m",\r\n    a=1)\r\n'])
def test_pin_keeps_source_valid(src):
    lock = Lockfile(models={"org/m": LockedModel("org/m", SHA_A)})
    out, n = build.pin_source(src, lock)
    compile(out, "x", "exec")
    assert n == 1 and discover.scan_source(out)[0].pinned
    assert out.replace(f', revision="{SHA_A}"', "") == src


# -- identity: a re-registered name looks the same but has new ids --------
def locked():
    return LockedModel("org/m", SHA_A, uid="repo1", owner=Owner(id="org", uid="acct1"))


def test_reregistered_name_is_a_takeover():
    live = Snapshot(canonical_repo="org/m", repo_uid="repo2", owner_id="org", owner_uid="acct2",
                    revision_exists=False)
    assert [d.kind for d in verify.diff(locked(), live)] == \
        ["repo_replaced", "owner_changed", "commit_vanished"]


def test_update_never_follows_a_reregistered_name():
    lock = Lockfile(models={"org/m": locked()})
    head = Snapshot(revision=SHA_B, repo_uid="repo2", owner_id="org", owner_uid="acct2")
    up, = build.update_lock(lock, lambda *a: head)
    assert "repo replaced" in up.blocked and lock.models["org/m"].revision == SHA_A


def test_legacy_alias_locks_to_its_canonical_repo():
    snap = Snapshot(revision=SHA_A, canonical_repo="google-bert/bert", owner_id="google-bert")
    lock, _ = build.build_lock(discover.scan_source('A.from_pretrained("bert")'), lambda *a: snap)
    assert lock.models["bert"].repo == "google-bert/bert"
    asked = []
    assert verify.verify_lockfile(lock, lambda r, *a: asked.append(r) or snap) == {}
    assert asked == ["bert"]   # verify what the code asks for, not where it led


def test_model_and_dataset_with_one_name_do_not_collide():
    lock, _ = build.build_lock(discover.scan_source(
        'A.from_pretrained("o/x")\nload_dataset("o/x")\n'))
    assert lock.keys() == ["datasets/o/x", "o/x"]
    assert Lockfile.loads(lock.to_json()).keys() == lock.keys()


# -- hub -----------------------------------------------------------------
INFO = {"_id": "r1", "id": "org/m", "author": "org", "sha": SHA_A,
        "cardData": {"license": "mit"}, "siblings": [
            {"rfilename": "w.bin", "blobId": "x", "lfs": {"sha256": "f" * 64}},
            {"rfilename": "config.json", "blobId": "c" * 40}]}


def test_snapshot_from_hub_json():
    s = hub.snapshot_from_info(INFO, {"_id": "a1", "type": "user", "createdAt": "2020-01-02T03"})
    assert (s.repo_uid, s.owner_uid, s.owner_type, s.owner_created, s.license) == \
        ("r1", "a1", "user", "2020-01-02", "mit")
    assert s.files == {"w.bin": "sha256:" + "f" * 64, "config.json": "git-sha1:" + "c" * 40}


@pytest.mark.parametrize("status,token,expect", [
    (401, None, "gone"), (404, None, "gone"), (404, "t", "gone"),
    (401, "t", "error"), (403, None, "error"), (500, None, "error")])
def test_an_unreachable_hub_is_never_mistaken_for_a_deleted_repo(monkeypatch, status, token, expect):
    monkeypatch.setattr(hub, "_get", lambda *a, **k: (status, None, {}))
    monkeypatch.setenv("HF_TOKEN", token) if token else monkeypatch.delenv("HF_TOKEN", False)
    if expect == "error":
        with pytest.raises(hub.HubError):
            hub.fetch_snapshot("o/m", None)
    else:
        assert hub.fetch_snapshot("o/m", None).exists is False


# -- local files, outputs ------------------------------------------------
def test_verify_local(tmp_path, capsys):
    (tmp_path / "config.json").write_bytes(b"{}")
    lock = tmp_path / "models.lock"
    Lockfile(models={"o/m": LockedModel("o/m", SHA_A, {
        "config.json": "git-sha1:9e26dfeeb6e641a33dae4961196235bdb965b21b"})}).dump(lock)
    argv = ["verify", "--lock", str(lock), "--local", str(tmp_path)]
    assert main(argv) == 0
    (tmp_path / "config.json").write_bytes(b"{ }")
    assert main(argv) == 1 and "hash_changed" in capsys.readouterr().out
    (tmp_path / "config.json").unlink()
    assert main(argv) == 2 and main([*argv, "--all-files"]) == 1


def test_sarif_has_locations(tmp_path, capsys):
    (tmp_path / "a.py").write_text('\nA.from_pretrained("o/m", trust_remote_code=True)\n')
    assert main(["discover", str(tmp_path), "--format", "sarif"]) == 1
    run = json.loads(capsys.readouterr().out)["runs"][0]
    r, = run["results"]
    assert (r["ruleId"], r["level"]) == ("unpinned-model", "error")
    assert r["locations"][0]["physicalLocation"]["region"]["startLine"] == 2


def test_bom_keeps_non_spdx_license_as_a_name():
    lock = Lockfile(models={"o/m": LockedModel("o/m", SHA_A, license="llama3")})
    assert bom.to_cyclonedx(lock)["components"][0]["licenses"] == [{"license": {"name": "llama3"}}]
