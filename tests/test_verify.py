from modellock.lock import LockedModel, Owner
from modellock.verify import Snapshot, diff


def _locked(**kw):
    base = dict(repo="org/m", revision="a" * 40,
                files={"model.safetensors": "sha256:aaa"},
                owner=Owner(id="org", created="2022-01-01", type="org"))
    base.update(kw)
    return LockedModel(**base)


def test_no_drift_when_identical():
    live = Snapshot(canonical_repo="org/m", owner_id="org", owner_created="2022-01-01",
                    files={"model.safetensors": "sha256:aaa"})
    assert diff(_locked(), live) == []


def test_repo_gone():
    d = diff(_locked(), Snapshot(exists=False))
    assert [x.kind for x in d] == ["repo_gone"]


def test_repo_gone_when_live_is_none():
    assert diff(_locked(), None)[0].kind == "repo_gone"


def test_owner_change_is_takeover_signal():
    live = Snapshot(owner_id="attacker", files={"model.safetensors": "sha256:aaa"})
    kinds = [x.kind for x in diff(_locked(), live)]
    assert "owner_changed" in kinds


def test_hash_change():
    live = Snapshot(owner_id="org", files={"model.safetensors": "sha256:EVIL"})
    d = diff(_locked(), live)
    assert [x.kind for x in d] == ["hash_changed"]
    assert "EVIL" in d[0].detail


def test_commit_vanished():
    live = Snapshot(owner_id="org", revision_exists=False,
                    files={"model.safetensors": "sha256:aaa"})
    assert any(x.kind == "commit_vanished" for x in diff(_locked(), live))


def test_rename_detected():
    live = Snapshot(canonical_repo="other/m", owner_id="org",
                    files={"model.safetensors": "sha256:aaa"})
    assert any(x.kind == "renamed" for x in diff(_locked(), live))


def test_drift_ordered_worst_first():
    live = Snapshot(canonical_repo="other/m", owner_id="attacker",
                    revision_exists=False,
                    files={"model.safetensors": "sha256:EVIL"})
    kinds = [x.kind for x in diff(_locked(), live)]
    assert kinds == ["owner_changed", "renamed", "commit_vanished", "hash_changed"]
