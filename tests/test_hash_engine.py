import hashlib
from core.hash_engine import hash_file, hash_bytes, compare_digests, folder_manifest

def test_known_sha256(tmp_path):
    p=tmp_path/"a.txt"; p.write_bytes(b"hello world")
    out=hash_file(p, ("sha256","md5","sha1"))
    assert out.ok
    assert out.digest("sha256")==hashlib.sha256(b"hello world").hexdigest()
    assert out.digest("md5")==hashlib.md5(b"hello world").hexdigest()

def test_empty_file(tmp_path):
    p=tmp_path/"empty.bin"; p.write_bytes(b"")
    out=hash_file(p)
    assert out.ok and out.digest("sha256")==hashlib.sha256(b"").hexdigest()

def test_missing():
    out=hash_file("Z:/definitely/not/here.bin")
    assert out.status=="missing" and not out.ok

def test_compare():
    assert compare_digests("AB12","ab12")=="match"
    assert compare_digests("ab12","ab13")=="mismatch"
    assert compare_digests("","ab")=="invalid"

def test_folder_manifest(tmp_path):
    (tmp_path/"x.txt").write_text("x"); (tmp_path/"sub").mkdir(); (tmp_path/"sub"/"y.txt").write_text("y")
    res=folder_manifest(tmp_path)
    assert len(res)==2 and all(r.ok for r in res)

def test_hash_bytes_rejects_bad_algo():
    import pytest
    with pytest.raises(ValueError): hash_bytes(b"x", ("nope",))
