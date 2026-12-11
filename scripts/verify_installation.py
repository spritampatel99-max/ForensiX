"""Verify a ForensiX installation: imports, DB, storage dirs."""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

def main() -> int:
    checks = []
    def check(name, fn):
        try:
            fn(); checks.append((name, "OK", "")); return True
        except Exception as exc:
            checks.append((name, "FAIL", str(exc))); return False
    def imports():
        import streamlit, sqlalchemy, pandas, plotly  # noqa
        from PIL import Image  # noqa
        import fitz, reportlab, jinja2  # noqa
    def database():
        from database import db
        db.init_db()
        assert db.config.DB_PATH.exists()
    def dirs():
        import config
        for d in (config.CASES_DIR, config.EVIDENCE_DIR, config.REPORTS_DIR, config.EXPORTS_DIR, config.LOGS_DIR):
            assert d.exists(), str(d)
    ok = True
    ok &= check("Core imports (streamlit/sqlalchemy/pandas/plotly/Pillow/PyMuPDF/ReportLab/Jinja2)", imports)
    ok &= check("Database initialisation", database)
    ok &= check("Storage directories", dirs)
    for name, status, detail in checks:
        print(f"[{status}] {name}" + (f" — {detail}" if detail else ""))
    print("\nForensiX installation check:", "PASSED" if ok else "FAILED")
    return 0 if ok else 1

if __name__ == "__main__":
    raise SystemExit(main())
