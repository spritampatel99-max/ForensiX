"""CLI end-to-end tests: local files -> DB/vault -> reports -> localhost viewer."""
from __future__ import annotations

import hashlib
import json
import threading
import urllib.error
import urllib.request

import pytest

from cli.main import main
from cli.server import build_server, validate_host
from core import case_manager


def _run(capsys, argv):
    code = main(argv)
    out = capsys.readouterr().out
    return code, out


def test_cli_full_workflow(capsys, tmp_path):
    code, out = _run(capsys, ["--json", "case", "create", "CLI Workflow Case",
                              "--case-number", "FX-CLI-0001", "--investigator", "Tester"])
    assert code == 0
    assert json.loads(out)["case_number"] == "FX-CLI-0001"

    src = tmp_path / "evidence note.txt"
    src.write_text("forensix cli evidence\nsecond line\n", encoding="utf-8")
    expected_sha = hashlib.sha256(src.read_bytes()).hexdigest()

    code, out = _run(capsys, ["--json", "evidence", "import", "FX-CLI-0001", str(src),
                              "--operator", "tester"])
    assert code == 0, out
    payload = json.loads(out)
    assert payload["imported"][0]["sha256"] == expected_sha

    code, out = _run(capsys, ["--json", "evidence", "list", "FX-CLI-0001"])
    assert code == 0 and "evidence note.txt" in out

    code, _ = _run(capsys, ["evidence", "analyze", "--case", "FX-CLI-0001", "--operator", "tester"])
    assert code == 0

    code, out = _run(capsys, ["--json", "evidence", "verify", "--case", "FX-CLI-0001"])
    assert code == 0 and json.loads(out)[0]["status"] == "Verified"

    code, out = _run(capsys, ["--json", "search", "evidence note"])
    assert code == 0 and "evidence note.txt" in out

    timeline_out = tmp_path / "timeline.csv"
    code, _ = _run(capsys, ["timeline", "FX-CLI-0001", "--format", "csv", "--out", str(timeline_out)])
    assert code == 0 and timeline_out.is_file() and "evidence note.txt" in timeline_out.read_text()

    code, out = _run(capsys, ["--json", "custody", "FX-CLI-0001"])
    assert code == 0 and json.loads(out)["valid"] is True

    code, out = _run(capsys, ["--json", "report", "FX-CLI-0001", "--format", "json",
                              "--out-dir", str(tmp_path / "reports")])
    assert code == 0
    report_path = json.loads(out)["path"]
    with open(report_path, encoding="utf-8") as fh:
        assert "FX-CLI-0001" in fh.read()


def test_cli_hash_standalone(capsys, tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"abc")
    code, out = _run(capsys, ["--json", "hash", str(f)])
    assert code == 0
    assert json.loads(out)[0]["sha256"] == hashlib.sha256(b"abc").hexdigest()


def test_localhost_viewer_readonly(session):
    case = case_manager.get_case_by_number(session, "FX-CLI-0001")
    assert case is not None, "run test_cli_full_workflow first (same session DB)"
    server = build_server("127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
            assert r.status == 200 and "Dashboard" in r.read().decode()
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/case/{case.id}", timeout=5) as r:
            body = r.read().decode()
            assert "evidence note.txt" in body and "FX-CLI-0001" in body
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/search?q=evidence", timeout=5) as r:
            assert "evidence" in r.read().decode()
        with pytest.raises(urllib.error.HTTPError) as ei:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/nope", timeout=5)
        assert ei.value.code == 404
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_serve_refuses_non_loopback_without_flag():
    with pytest.raises(SystemExit):
        validate_host("0.0.0.0", allow_network=False)
    assert validate_host("0.0.0.0", allow_network=True) == "0.0.0.0"
    assert validate_host("127.0.0.1", allow_network=False) == "127.0.0.1"


def test_search_percent_is_literal_not_wildcard(session):
    case_manager.create_case(session, title="100% Coverage", case_number="FX-CLI-0002",
                             operator="tester")
    session.flush()
    hits = {c.case_number for c in case_manager.list_cases(session, search="%")}
    assert "FX-CLI-0002" in hits
    assert "FX-CLI-0001" not in hits  # '%' must not match every row


def test_console_spa_and_api(tmp_path, session):
    """The /console SPA + JSON API: feature parity without deleting anything."""
    import urllib.request as _url

    from core import case_manager as _cm
    from core import evidence_manager as _em

    case = _cm.create_case(session, title="Console API Case", case_number="FX-CONSOLE-1",
                           operator="tester")
    session.flush()
    src = tmp_path / "console-evidence.txt"
    src.write_text("console api evidence\n", encoding="utf-8")
    _em.import_files(session, case_id=case.id, paths=[src], operator="tester")
    session.commit()  # server thread reads through its own sessions
    ev = _em.list_evidence(session, case_id=case.id)[0]

    server = build_server("127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with _url.urlopen(f"{base}/console", timeout=5) as r:
            body = r.read().decode()
            assert r.status == 200 and "FORENSIX" in body and "Hashing Lab" in body and 'id="app"' in body
        with _url.urlopen(f"{base}/api/stats", timeout=5) as r:
            stats = json.loads(r.read())
            assert stats["totals"]["evidence_total"] >= 1
        with _url.urlopen(f"{base}/api/cases/{case.id}", timeout=5) as r:
            detail = json.loads(r.read())
            assert detail["case"]["case_number"] == "FX-CONSOLE-1"
            assert detail["evidence"][0]["filename"] == "console-evidence.txt"
            assert detail["custody_valid"] is True
        # write action: verify through the API
        req = _url.Request(f"{base}/api/evidence/verify", method="POST",
                           data=json.dumps({"evidence_id": ev.id}).encode(),
                           headers={"Content-Type": "application/json"})
        with _url.urlopen(req, timeout=10) as r:
            result = json.loads(r.read())
            assert result[0]["status"] == "Verified"
        # standalone hash through the API
        req = _url.Request(f"{base}/api/hash", method="POST",
                           data=json.dumps({"path": str(src)}).encode(),
                           headers={"Content-Type": "application/json"})
        with _url.urlopen(req, timeout=10) as r:
            hashed = json.loads(r.read())
            assert hashed[0]["sha256"] == hashlib.sha256(src.read_bytes()).hexdigest()
        with _url.urlopen(f"{base}/api/search?q=console-evidence", timeout=5) as r:
            assert json.loads(r.read())
    finally:
        server.shutdown()
        thread.join(timeout=5)
