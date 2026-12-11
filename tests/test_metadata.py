from core.file_identifier import identify_file
from core.metadata_engine import analyze_evidence
from core.evidence_manager import import_files

def test_signature_mismatch(tmp_path):
    p=tmp_path/"fake.jpg"; p.write_text("%PDF-1.4 fake")
    ident=identify_file(p)
    assert ident.detected_format.startswith("PDF")
    assert ident.mismatch

def test_text_identification(tmp_path):
    p=tmp_path/"note.txt"; p.write_text("plain text\n")
    ident=identify_file(p)
    assert "text" in ident.detected_format.lower()

def test_metadata_pipeline(session, case, sample_text):
    result=import_files(session, case_id=case.id, paths=[sample_text], operator="tester")
    ev=result.evidence[0]
    summary=analyze_evidence(session, ev.id, operator="tester")
    assert summary["ok"]
    assert summary["fields"]>0

def test_malformed_image_no_crash(tmp_path):
    from analyzers.image_analyzer import analyze_image
    p=tmp_path/"bad.jpg"; p.write_bytes(b"not an image")
    out=analyze_image(p)
    assert out.errors
