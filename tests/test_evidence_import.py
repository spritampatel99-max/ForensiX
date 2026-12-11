import hashlib
from core.evidence_manager import import_files, preview_import
from core.integrity_checker import verify_evidence
from pathlib import Path

def test_import_single_and_source_unchanged(session, case, sample_text):
    before=hashlib.sha256(sample_text.read_bytes()).hexdigest()
    result=import_files(session, case_id=case.id, paths=[sample_text], operator="tester")
    assert result.imported_count==1
    assert hashlib.sha256(sample_text.read_bytes()).hexdigest()==before
    ev=result.evidence[0]
    assert ev.sha256==before and ev.verification_status=="Verified"
    assert Path(ev.stored_path).exists()

def test_import_folder_and_duplicates(session, case, tmp_path):
    (tmp_path/"a.txt").write_text("same"); (tmp_path/"b.txt").write_text("same"); (tmp_path/"c.log").write_text("diff")
    result=import_files(session, case_id=case.id, paths=[tmp_path], operator="tester")
    assert result.imported_count==3
    hashes=[e.sha256 for e in result.evidence]
    assert hashes[0]==hashes[1]

def test_verify_detects_tamper(session, case, sample_text):
    result=import_files(session, case_id=case.id, paths=[sample_text], operator="tester")
    ev=result.evidence[0]
    Path(ev.stored_path).write_bytes(b"tampered")
    v=verify_evidence(session, ev.id, operator="tester")
    assert v.status=="Mismatch"

def test_preview(session, tmp_path):
    (tmp_path/"x.txt").write_text("hi")
    p=preview_import([tmp_path/"x.txt"])
    assert p["count"]==1
