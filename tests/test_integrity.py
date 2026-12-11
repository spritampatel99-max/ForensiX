from core.integrity_checker import verify_evidence
from core.evidence_manager import import_files

def test_integrity_ok(session, case, sample_text):
    r=import_files(session, case_id=case.id, paths=[sample_text], operator="tester")
    v=verify_evidence(session, r.evidence[0].id, operator="tester")
    assert v.ok and v.status=="Verified"

def test_missing_file(session, case, sample_text):
    r=import_files(session, case_id=case.id, paths=[sample_text], operator="tester")
    ev=r.evidence[0]
    import os; os.remove(ev.stored_path)
    v=verify_evidence(session, ev.id, operator="tester")
    assert v.status=="Failed"
