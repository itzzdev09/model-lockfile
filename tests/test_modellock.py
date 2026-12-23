import os
import pickle

from modellock import bom, discover, scan
from modellock.lock import Lockfile, LockedModel, Owner


# -- discover ------------------------------------------------------------
def test_discover_classifies_pins():
    src = '''
from transformers import AutoModel
from huggingface_hub import hf_hub_download
a = AutoModel.from_pretrained("org/m")
b = AutoModel.from_pretrained("org/m", revision="main")
c = AutoModel.from_pretrained("org/m", revision="86b5e0934494bd15c9632b12f734a8a67f723594")
d = hf_hub_download(repo_id="org/m", filename="x", revision="deadbeef")
'''
    loads = discover.scan_source(src, "t.py")
    by_rev = {l.revision: l for l in loads}
    assert by_rev[None].pinned is False
    assert by_rev["main"].pinned is False            # mutable branch
    assert by_rev["86b5e0934494bd15c9632b12f734a8a67f723594"].pinned is True
    assert by_rev["deadbeef"].pinned is False        # short, not a full sha
    assert len(discover.unpinned(loads)) == 3


def test_discover_reads_model_id_from_positional_and_kw():
    loads = discover.scan_source(
        'from x import f\n'
        'f("pos/id")\n'
        'f(repo_id="kw/id")\n'
    )
    # f is not a known loader name, so nothing matches — guards false positives
    assert loads == []


# -- scan (static pickle, never executed) --------------------------------
class _Evil:
    def __reduce__(self):
        return (os.system, ("echo pwned",))


def test_scan_flags_malicious_pickle(tmp_path):
    p = tmp_path / "pytorch_model.bin"
    p.write_bytes(pickle.dumps(_Evil()))   # dumps is safe; only loads executes
    findings = scan.scan_file(p)
    highs = [f for f in findings if f.severity == "high"]
    assert highs, "expected a high-severity finding"
    assert any("system" in f.target for f in highs)
    assert any(f.opcode == "REDUCE" for f in findings)


def test_scan_benign_pickle_is_clean(tmp_path):
    p = tmp_path / "ok.pkl"
    p.write_bytes(pickle.dumps({"weights": [1, 2, 3], "name": "fine"}))
    assert [f for f in scan.scan_file(p) if f.severity == "high"] == []


def test_scan_dir_flags_custom_code(tmp_path):
    (tmp_path / "modeling_custom.py").write_text("print('hi')")
    (tmp_path / "model.safetensors").write_bytes(b"not a pickle")
    findings = scan.scan_dir(tmp_path)
    assert any(f.opcode == "CUSTOM_CODE" for f in findings)


# -- lock round-trip -----------------------------------------------------
def test_lock_roundtrip(tmp_path):
    lock = Lockfile()
    lock.upsert("bert", LockedModel(
        repo="google-bert/bert-base-uncased", revision="86b5e09",
        files={"config.json": "sha256:abc"},
        owner=Owner(id="google-bert", created="2022-11-02", type="org"),
        license="apache-2.0",
    ))
    path = tmp_path / "models.lock"
    lock.dump(path)
    again = Lockfile.load(path)
    assert again.models["bert"].repo == "google-bert/bert-base-uncased"
    assert again.models["bert"].owner.type == "org"
    assert again.models["bert"].files["config.json"] == "sha256:abc"


# -- bom -----------------------------------------------------------------
def test_bom_is_valid_cyclonedx():
    lock = Lockfile()
    lock.upsert("bert", LockedModel(
        repo="google-bert/bert-base-uncased", revision="86b5e09",
        files={"model.safetensors": "sha256:deadbeef"},
        owner=Owner(id="google-bert", type="org"), license="apache-2.0",
    ))
    doc = bom.to_cyclonedx(lock)
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
    comp = doc["components"][0]
    assert comp["type"] == "machine-learning-model"
    assert comp["version"] == "86b5e09"
    assert comp["components"][0]["name"] == "model.safetensors"
    assert comp["components"][0]["hashes"] == [{"alg": "SHA-256", "content": "deadbeef"}]
    assert comp["licenses"] == [{"license": {"id": "Apache-2.0"}}]   # SPDX casing
    assert comp["purl"] == "pkg:huggingface/google-bert/bert-base-uncased@86b5e09"
