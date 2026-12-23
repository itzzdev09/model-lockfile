"""Ways a malicious checkpoint hides, and benign files that must stay quiet."""
import gzip
import io
import os
import pickle
import struct
import zipfile
import zlib

import pytest

from modellock import scan


class Evil:
    def __reduce__(self):
        return (os.system, ("echo pwned",))


EVIL = pickle.dumps(Evil())


def highs(findings):
    return [f for f in findings if f.severity == "high"]


def test_memoised_import_name_is_resolved():
    # push "os"/"system", memoise, bury under other strings, then fetch back
    s = lambda t: b"\x8c" + bytes([len(t)]) + t  # noqa: E731  SHORT_BINUNICODE
    data = (b"\x80\x04" + s(b"os") + b"\x94" + b"0" + s(b"system") + b"\x94" + b"0"
            + s(b"a") + b"0" + s(b"b") + b"0" + s(b"c") + b"0" + s(b"d") + b"0"
            + b"h\x00h\x01\x93" + s(b"id") + b"\x85R.")
    f = highs(scan.scan_pickle(data))
    assert {x.opcode for x in f} == {"STACK_GLOBAL", "REDUCE"}
    assert all(x.target == "os.system" for x in f)


def test_dotted_name_walk_is_caught():
    data = b"\x80\x04\x8c\x05torch\x8c\x09os.system\x93."
    assert highs(scan.scan_pickle(data))


def test_inst_opcode_is_caught():
    assert highs(scan.scan_pickle(b"(S'id'\nios\nsystem\n."))


def test_payload_behind_a_benign_first_pickle():
    # legacy torch.save writes magic, protocol and sys_info pickles first
    data = pickle.dumps(0x1950A86A20F9469CFC6C) + pickle.dumps(1001) + pickle.dumps({}) + EVIL
    assert highs(scan.scan_pickle(data))


def test_payload_before_a_broken_stream():
    f = scan.scan_pickle(EVIL[:-1] + b"\xff\xff\xff")
    assert highs(f) and any(x.opcode == "ERROR" for x in f)


def test_zip_member_with_an_odd_name(tmp_path):
    p = tmp_path / "model.pt"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("archive/weights.dat", EVIL)
    assert highs(scan.scan_file(p))


@pytest.mark.parametrize("pack", [gzip.compress, zlib.compress])
def test_compressed_joblib_style(tmp_path, pack):
    p = tmp_path / "m.joblib"
    p.write_bytes(pack(EVIL))
    assert highs(scan.scan_file(p))


def test_seven_zip_and_corrupt_zip_are_not_cleared(tmp_path):
    a, b = tmp_path / "a.bin", tmp_path / "b.pt"
    a.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\0" * 40)
    b.write_bytes(b"PK\x03\x04" + b"\0" * 40)
    assert highs(scan.scan_file(a)) and highs(scan.scan_file(b))


def test_numpy_object_array(tmp_path):
    head = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }\n"
    p = tmp_path / "x.npy"
    p.write_bytes(b"\x93NUMPY\x01\x00" + struct.pack("<H", len(head)) + head + EVIL)
    assert highs(scan.scan_file(p))


def test_keras_lambda_layer(tmp_path):
    p = tmp_path / "m.keras"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("config.json", '{"class_name": "Lambda", "config": {}}')
    assert [f.opcode for f in highs(scan.scan_file(p))] == ["LAMBDA_LAYER"]


def test_pickle_under_an_unlisted_extension(tmp_path):
    (tmp_path / "weights.dat").write_bytes(EVIL)
    assert highs(scan.scan_dir(tmp_path))


def test_auto_map_pointing_at_another_repo(tmp_path):
    (tmp_path / "config.json").write_text(
        '{"auto_map": {"AutoModel": "someone/else--modeling.Net"}}')
    f = scan.scan_dir(tmp_path)
    assert f[0].opcode == "AUTO_MAP" and "another repo (someone/else)" in f[0].detail


def test_payload_after_a_joblib_array():
    # joblib writes raw array bytes into the stream, which stops any opcode walk
    head = b"\x80\x04\x8c\x13joblib.numpy_pickle\x94\x8c\x11NumpyArrayWrapper\x94\x93)\x81"
    assert not highs(scan.scan_pickle(head + b"\xff" * 64 + b"."))
    assert highs(scan.scan_pickle(head + b"\xff" * 64 + EVIL[2:]))


# -- must stay quiet -----------------------------------------------------
TORCH_LIKE = (b"\x80\x02ccollections\nOrderedDict\nq\x00)Rq\x01X\x01\x00\x00\x00wq\x02"
              b"ctorch._utils\n_rebuild_tensor_v2\nq\x03(ctorch\nFloatStorage\nq\x04"
              b"tq\x05Rq\x06s.")


def test_ordinary_state_dict_is_clean(tmp_path):
    assert scan.scan_pickle(TORCH_LIKE) == []
    p = tmp_path / "ok.pt"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("ok/data.pkl", TORCH_LIKE)
        z.writestr("ok/data/0", os.urandom(4096))
    assert scan.scan_file(p) == []


def test_legacy_tensor_tail_is_not_reported():
    data = pickle.dumps(1) + TORCH_LIKE + os.urandom(50_000)
    assert highs(scan.scan_pickle(data)) == []


def test_raw_weights_that_are_not_a_pickle(tmp_path):
    p = tmp_path / "weights.bin"
    p.write_bytes(b"\x00\x01\x02\x03" * 1000)
    assert scan.scan_file(p) == []


def test_unknown_class_is_medium_not_high():
    f = scan.scan_pickle(b"\x80\x02cmy_pkg.config\nTrainArgs\n)\x81.")
    assert [x.severity for x in f] == ["medium"]


def test_scanning_never_executes(tmp_path):
    marker = tmp_path / "ran"

    class Touch:
        def __reduce__(self):
            return (open, (str(marker), "w"))
    assert highs(scan.scan_stream(io.BytesIO(pickle.dumps(Touch()))))
    assert not marker.exists()
