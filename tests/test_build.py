from modellock import build, discover
from modellock.lock import Lockfile, LockedModel, Owner
from modellock.verify import Snapshot

SHA_A = "a" * 40
SHA_B = "b" * 40


def _hub(state):
    """Fake fetch: state maps repo -> Snapshot (head)."""
    def fetch(repo, revision, kind):
        snap = state.get(repo)
        if snap is None:
            return Snapshot(exists=False)
        return snap
    return fetch


# -- discover fixes ------------------------------------------------------
def test_pipeline_uses_model_kw_not_task():
    loads = discover.scan_source('pipeline("text-classification", model="org/m")\n')
    assert loads[0].model_id == "org/m"


def test_pipeline_without_model_has_no_id():
    loads = discover.scan_source('pipeline("text-classification")\n')
    assert loads[0].model_id is None


def test_load_dataset_is_kind_dataset():
    loads = discover.scan_source('load_dataset("org/ds")\n')
    assert loads[0].kind == "dataset" and loads[0].model_id == "org/ds"


# -- build_lock ----------------------------------------------------------
def test_build_offline_keeps_pins_and_warns_unpinned():
    src = (f'f.from_pretrained("org/pinned", revision="{SHA_A}")\n'
           'f.from_pretrained("org/loose")\n')
    lock, warns = build.build_lock(discover.scan_source(src, "s.py"))
    assert lock.models["org/pinned"].revision == SHA_A
    assert lock.models["org/loose"].revision is None
    assert any("org/loose" in w and "unpinned" in w for w in warns)


def test_build_with_hub_resolves_commit_hashes_owner():
    hub = _hub({"org/loose": Snapshot(revision=SHA_B, owner_id="org",
                                      files={"model.safetensors": "sha256:x"})})
    lock, warns = build.build_lock(
        discover.scan_source('f.from_pretrained("org/loose")\n'), hub)
    e = lock.models["org/loose"]
    assert (e.revision, e.owner.id, e.files) == (SHA_B, "org", {"model.safetensors": "sha256:x"})
    assert warns == []


def test_build_warns_on_missing_repo_and_dynamic_id():
    src = 'f.from_pretrained("org/gone")\nf.from_pretrained(name)\n'
    _, warns = build.build_lock(discover.scan_source(src, "s.py"), _hub({}))
    assert any("not found" in w for w in warns)
    assert any("not a string literal" in w for w in warns)


def test_build_keeps_existing_entry_and_flags_conflict():
    existing = Lockfile()
    existing.upsert("org/m", LockedModel(repo="org/m", revision=SHA_A))
    src = f'f.from_pretrained("org/m", revision="{SHA_B}")\n'
    lock, warns = build.build_lock(discover.scan_source(src, "s.py"), None, existing)
    assert lock.models["org/m"].revision == SHA_A
    assert any("lock kept" in w for w in warns)


# -- update_lock ---------------------------------------------------------
def _locked(rev=SHA_A, owner="org"):
    lock = Lockfile()
    lock.upsert("org/m", LockedModel(repo="org/m", revision=rev, owner=Owner(id=owner)))
    return lock


def test_update_bumps_to_head():
    lock = _locked()
    ups = build.update_lock(lock, _hub({"org/m": Snapshot(revision=SHA_B, owner_id="org")}))
    assert [(u.old, u.new, u.blocked) for u in ups] == [(SHA_A, SHA_B, None)]
    assert lock.models["org/m"].revision == SHA_B


def test_update_refuses_owner_change():
    lock = _locked()
    ups = build.update_lock(lock, _hub({"org/m": Snapshot(revision=SHA_B, owner_id="evil")}))
    assert ups[0].blocked and "owner changed" in ups[0].blocked
    assert lock.models["org/m"].revision == SHA_A   # untouched


def test_update_reports_vanished_repo():
    ups = build.update_lock(_locked(), _hub({}))
    assert ups[0].blocked == "repo no longer resolves"


def test_update_noop_when_current():
    assert build.update_lock(_locked(), _hub({"org/m": Snapshot(revision=SHA_A, owner_id="org")})) == []


# -- pin_source ----------------------------------------------------------
def test_pin_adds_revision():
    out, n = build.pin_source('m = A.from_pretrained("org/m")\n', _locked())
    assert n == 1 and out == f'm = A.from_pretrained("org/m", revision="{SHA_A}")\n'


def test_pin_replaces_mutable_revision():
    out, n = build.pin_source('m = A.from_pretrained("org/m", revision="main")\n', _locked())
    assert n == 1 and f'revision="{SHA_A}"' in out and '"main"' not in out


def test_pin_multiline_trailing_comma_and_idempotent():
    src = 'm = A.from_pretrained(\n    "org/m",\n)\n'
    out, n = build.pin_source(src, _locked())
    assert n == 1
    compile(out, "x", "exec")  # still valid python
    again, n2 = build.pin_source(out, _locked())
    assert n2 == 0 and again == out
    assert discover.scan_source(out)[0].pinned


def test_pin_pipeline_model_kw():
    out, n = build.pin_source('p = pipeline("task", model="org/m")\n', _locked())
    assert n == 1 and discover.scan_source(out)[0].pinned


def test_pin_skips_unlocked_and_unresolved():
    lock = _locked(rev=None)
    _, n = build.pin_source('A.from_pretrained("org/m")\nA.from_pretrained("x/y")\n', lock)
    assert n == 0
