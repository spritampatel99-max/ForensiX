import os, sys, tempfile
from pathlib import Path
# Isolate storage BEFORE importing config/database
_tmp = Path(tempfile.mkdtemp(prefix="forensix_test_"))
os.environ["FORENSIX_STORAGE"] = str(_tmp / "storage")
os.environ["FORENSIX_DB"] = str(_tmp / "storage" / "test.db")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from database import db

@pytest.fixture(scope="session", autouse=True)
def init_test_db():
    db.init_db()
    yield

@pytest.fixture()
def session():
    with db.session_scope() as s:
        yield s

@pytest.fixture()
def case(session):
    from core.case_manager import create_case
    c = create_case(session, title="Test Case", investigator="Tester", operator="tester")
    session.flush()
    return c

@pytest.fixture()
def sample_text(tmp_path):
    p = tmp_path / "hello.txt"
    p.write_text("hello forensix\n", encoding="utf-8")
    return p
