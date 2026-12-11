import zipfile
from core.evidence_manager import safe_storage_path, EvidenceError
import pytest
from analyzers.archive_analyzer import analyze_archive
from analyzers.sqlite_analyzer import table_preview

def test_path_traversal_blocked(tmp_path):
    with pytest.raises(EvidenceError):
        safe_storage_path(tmp_path, "../evil.txt")

def test_zip_traversal_detected(tmp_path):
    p=tmp_path/"evil.zip"
    with zipfile.ZipFile(p,"w") as z: z.writestr("../evil.txt","x"); z.writestr("ok.txt","y")
    out=analyze_archive(p)
    assert out.errors  # unsafe paths reported, not extracted

def test_sqlite_readonly_preview_rejects_sql(tmp_path):
    import sqlite3
    dbp=tmp_path/"t.db"
    c=sqlite3.connect(dbp); c.execute("CREATE TABLE t (id INTEGER, name TEXT)"); c.execute("INSERT INTO t VALUES (1,'a')"); c.commit(); c.close()
    prev=table_preview(dbp,"t")
    assert prev["rows"]==[["1","a"]]
    with pytest.raises(ValueError):
        table_preview(dbp,"t; DROP TABLE t")

def test_csv_formula_injection_escaped():
    from core.timeline_engine import _csv_safe
    assert _csv_safe("=2+5").startswith("'=")
    assert _csv_safe("normal")=="normal"
