import json, zipfile
from core.evidence_manager import import_files
from reports.export_service import generate_report

def test_reports_all_formats(session, case, sample_text, tmp_path):
    r=import_files(session, case_id=case.id, paths=[sample_text], operator="tester")
    for fmt in ("pdf","html","json","csv"):
        result=generate_report(session, case.id, file_format=fmt, report_type="full_case", output_dir=tmp_path, generated_by="tester")
        assert result["size_bytes"]>0
        assert result["sha256"]
        if fmt=="json":
            data=json.loads(result["path"].read_text(encoding="utf-8"))
            assert data["case"]["case_number"]==case.case_number
            assert data["evidence"][0]["sha256"]==r.evidence[0].sha256
        if fmt=="html":
            text=result["path"].read_text(encoding="utf-8")
            assert r.evidence[0].sha256 in text
            assert "<script" not in text.lower()
        if fmt=="pdf":
            assert result["path"].read_bytes()[:5]==b"%PDF-"
        if fmt=="csv":
            with zipfile.ZipFile(result["path"]) as z:
                assert "evidence_inventory.csv" in z.namelist()
                assert "sha256_manifest.txt" in z.namelist()
