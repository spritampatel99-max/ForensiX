"""Ten-round difficulty ladder for the ForensiX CLI (increasing difficulty).

R1 basics -> R2 import/hash -> R3 analyze/verify -> R4 duplicates ->
R5 tamper detection -> R6 exports/reports -> R7 search & case isolation ->
R8 hostile inputs -> R9 localhost viewer -> R10 scale + full pipeline.
Each round is a self-contained test with its own case (FX-LADDER-NN).
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import urllib.error
import urllib.request

import pytest

from cli.main import main
from cli.server import build_server
from core import case_manager, evidence_manager


# Every round runs 5 times (rep 0-4) => 10 rounds x 5 reps = 50 executions.
_REP = [0]


@pytest.fixture(params=range(5), autouse=True)
def _rep(request):
    _REP[0] = request.param
    yield request.param


def run(capsys, argv, expect=0):
    code = main(argv)
    out = capsys.readouterr().out
    assert code == expect, f"{argv} -> exit {code}\n{out}"
    return out


def run_json(capsys, argv, expect=0):
    return json.loads(run(capsys, ["--json", *argv], expect=expect))


def make_case(capsys, num: int, title: str = "Ladder Case"):
    n = f"FX-LADDER-{num:02d}-{_REP[0]}"
    payload = run_json(capsys, ["case", "create", title, "--case-number", n,
                                "--investigator", "Ladder", "--operator", "ladder"])
    assert payload["case_number"] == n
    return n


def import_files(capsys, case_number: str, paths):
    payload = run_json(capsys, ["evidence", "import", case_number, *[str(p) for p in paths],
                                "--operator", "ladder"], expect=0)
    return payload


def test_round01_basics_empty_system(capsys):
    assert main(["init"]) == 0
    capsys.readouterr()
    stats = run_json(capsys, ["stats"])
    assert "totals" in stats and stats["database"].endswith(".db")
    number = make_case(capsys, 1, "Round 1 Basics")
    cases = run_json(capsys, ["case", "list"])
    assert any(c["case_number"] == number for c in cases)
    assert run_json(capsys, ["evidence", "list", number]) == []


def test_round02_import_and_hash_crosscheck(capsys, tmp_path):
    number = make_case(capsys, 2)
    src = tmp_path / "note.txt"
    src.write_text("round two evidence\n", encoding="utf-8")
    payload = import_files(capsys, number, [src])
    assert payload["imported"][0]["sha256"] == hashlib.sha256(src.read_bytes()).hexdigest()
    # Standalone hash (no DB) must agree with the vault record.
    standalone = run_json(capsys, ["hash", str(src)])
    assert standalone[0]["sha256"] == payload["imported"][0]["sha256"]


def test_round03_analyze_and_verify(capsys, tmp_path):
    number = make_case(capsys, 3)
    (tmp_path / "log.txt").write_text("2026-01-01 INFO start\n2026-01-02 ERROR boom\n", encoding="utf-8")
    import_files(capsys, number, [tmp_path / "log.txt"])
    run(capsys, ["evidence", "analyze", "--case", number, "--operator", "ladder"])
    rows = run_json(capsys, ["evidence", "verify", "--case", number])
    assert rows and rows[0]["status"] == "Verified"


def test_round04_duplicates_detected_not_deleted(capsys, tmp_path):
    number = make_case(capsys, 4)
    for name in ("a.txt", "b.txt"):
        (tmp_path / name).write_text("identical content\n", encoding="utf-8")
    (tmp_path / "unique.txt").write_text("different\n", encoding="utf-8")
    import_files(capsys, number, [tmp_path / "a.txt", tmp_path / "b.txt", tmp_path / "unique.txt"])
    out = tmp_path / "dups.json"
    run(capsys, ["duplicates", number, "--format", "json", "--out", str(out)])
    groups = json.loads(out.read_text(encoding="utf-8"))
    flat = groups if isinstance(groups, list) else groups.get("groups", [])
    assert flat, "expected at least one duplicate group"
    # Nothing auto-deleted: all 3 evidence records still listed.
    assert len(run_json(capsys, ["evidence", "list", number])) == 3


def test_round05_tampered_vault_copy_is_caught(capsys, tmp_path, session):
    number = make_case(capsys, 5)
    src = tmp_path / "original.txt"
    src.write_text("do not touch\n", encoding="utf-8")
    import_files(capsys, number, [src])
    case = case_manager.get_case_by_number(session, number)
    ev = evidence_manager.list_evidence(session, case_id=case.id)[0]
    stored = ev.stored_path
    original_bytes = open(stored, "rb").read()
    with open(stored, "wb") as fh:  # simulate tampering with the vault copy
        fh.write(b"tampered!\n")
    rows = run_json(capsys, ["evidence", "verify", "--case", number], expect=1)
    assert rows[0]["status"] == "Mismatch"
    with open(stored, "wb") as fh:  # restore -> clean again
        fh.write(original_bytes)
    rows = run_json(capsys, ["evidence", "verify", "--case", number])
    assert rows[0]["status"] == "Verified"


def test_round06_exports_and_reports(capsys, tmp_path):
    number = make_case(capsys, 6)
    (tmp_path / "r.txt").write_text("report me\n", encoding="utf-8")
    import_files(capsys, number, [tmp_path / "r.txt"])
    run(capsys, ["evidence", "analyze", "--case", number])
    for fmt, suffix in (("csv", ".csv"), ("json", ".json")):
        out = tmp_path / f"timeline.{fmt}"
        run(capsys, ["timeline", number, "--format", fmt, "--out", str(out)])
        assert out.is_file() and out.stat().st_size > 0
    custody = run_json(capsys, ["custody", number])
    assert custody["valid"] is True
    for fmt in ("html", "json", "pdf", "csv"):
        payload = run_json(capsys, ["report", number, "--format", fmt,
                                    "--out-dir", str(tmp_path / "reports")])
        p = payload["path"]
        assert os.path.isfile(p) and os.path.getsize(p) > 0, fmt
        assert hashlib.sha256(open(p, "rb").read()).hexdigest() == payload["sha256"]


def test_round07_search_isolation_and_wildcards(capsys, tmp_path):
    n7 = make_case(capsys, 7, "100% Coverage <Case>")
    (tmp_path / "needle.txt").write_text("findme-ladder\n", encoding="utf-8")
    import_files(capsys, n7, [tmp_path / "needle.txt"])
    # Search indexes filenames/metadata (not raw file contents) by design.
    hits = run_json(capsys, ["search", "needle"])
    assert any(h["identifier"] == "EVD-0001" or "needle" in h["title"] for h in hits)
    # '%' is literal now (single-char queries are ignored by design, hence
    # "100%"): finds the %-titled case; "100_" must NOT wildcard-match it.
    hits = run_json(capsys, ["search", "100%"])
    numbers = {h["identifier"] for h in hits if h["category"] == "Case"}
    assert n7 in numbers
    assert not any(x.startswith("FX-LADDER-01") for x in numbers)
    hits = run_json(capsys, ["search", "100_"])
    numbers = {h["identifier"] for h in hits if h["category"] == "Case"}
    assert n7 not in numbers
    # Evidence of case 7 must not leak into another case's listing.
    other = make_case(capsys, 71, "Isolation Case")
    assert run_json(capsys, ["evidence", "list", other]) == []


def test_round08_hostile_inputs(capsys, tmp_path):
    number = make_case(capsys, 8)
    # empty file, unicode/space name, 2 MiB random binary
    (tmp_path / "empty.txt").write_bytes(b"")
    (tmp_path / "my résumé (final).txt").write_text("unicode name\n", encoding="utf-8")
    (tmp_path / "blob.bin").write_bytes(os.urandom(2 * 1024 * 1024))
    # deep nesting + symlink + unreadable file inside a folder import
    deep = tmp_path / "a" / "b" / "c" / "d" / "e"
    deep.mkdir(parents=True)
    (deep / "nested.txt").write_text("deep\n", encoding="utf-8")
    secret = tmp_path / "secret.txt"
    secret.write_text("no read\n", encoding="utf-8")
    secret.chmod(0)
    link = tmp_path / "a" / "link.txt"
    try:
        link.symlink_to(deep / "nested.txt")
    except OSError:
        link = None
    try:
        payload = run_json(capsys, ["evidence", "import", number, str(tmp_path)], expect=1)  # issues expected
    finally:
        secret.chmod(0o644)
    names = {r["filename"] for r in payload["imported"]}
    assert "empty.txt" in names and "blob.bin" in names and "nested.txt" in names
    assert "my résumé (final).txt" in names
    assert "secret.txt" not in names  # unreadable -> issue, not a crash
    issues = " ".join(i["error"] for i in payload["issues"])
    assert "not readable" in issues
    if link is not None:
        assert "link.txt" not in names  # symlinks skipped, never followed into the vault
    run(capsys, ["evidence", "analyze", "--case", number])
    rows = run_json(capsys, ["evidence", "verify", "--case", number])
    assert rows and all(r["status"] == "Verified" for r in rows)


def test_round09_localhost_viewer(capsys, tmp_path, session):
    number = make_case(capsys, 9, "Viewer <script>alert(1)</script> Case")
    (tmp_path / "viewme.txt").write_text("viewer evidence\n", encoding="utf-8")
    import_files(capsys, number, [tmp_path / "viewme.txt"])
    run(capsys, ["evidence", "analyze", "--case", number])
    case = case_manager.get_case_by_number(session, number)
    ev = evidence_manager.list_evidence(session, case_id=case.id)[0]

    server = build_server("127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        def get(path):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
                return r.status, r.read().decode()
        status, body = get("/")
        assert status == 200 and "Dashboard" in body
        # Website-grade shell: responsive viewport, skip-link, sidebar nav, KPI cards.
        assert "width=device-width" in body and "skip-link" in body
        assert "aria-current=\"page\"" in body and "class='kpi" in body.replace('"', "'")
        status, body = get(f"/case/{case.id}")
        assert "viewme.txt" in body
        assert "<script>alert(1)</script>" not in body  # escaped, never raw
        assert "&lt;script&gt;" in body
        status, body = get(f"/evidence/{ev.id}")
        assert ev.sha256[:16] in body
        status, body = get("/timeline/" + case.id)
        assert status == 200
        status, body = get("/search?q=viewme")
        assert "viewme.txt" in body
        with pytest.raises(urllib.error.HTTPError) as ei:
            get("/definitely-not-a-route")
        assert ei.value.code == 404
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_round10_scale_full_pipeline(capsys, tmp_path):
    import time
    number = make_case(capsys, 10)
    folder = tmp_path / "bulk"
    folder.mkdir()
    for i in range(60):  # 10 of these are byte-identical duplicates
        content = "duplicate-body\n" if i < 10 else f"unique-{i}\n"
        (folder / f"file-{i:02d}.txt").write_text(content, encoding="utf-8")
    started = time.monotonic()
    payload = import_files(capsys, number, [folder])
    assert len(payload["imported"]) == 60
    run(capsys, ["evidence", "analyze", "--case", number])
    rows = run_json(capsys, ["evidence", "verify", "--case", number])
    assert len(rows) == 60 and all(r["status"] == "Verified" for r in rows)
    assert run_json(capsys, ["custody", number])["valid"] is True
    dup_out = tmp_path / "dups.csv"
    run(capsys, ["duplicates", number, "--format", "csv", "--out", str(dup_out)])
    assert dup_out.is_file() and dup_out.stat().st_size > 0
    report = run_json(capsys, ["report", number, "--format", "pdf",
                               "--out-dir", str(tmp_path / "reports")])
    assert os.path.getsize(report["path"]) > 0
    stats = run_json(capsys, ["stats"])
    assert stats["totals"]["evidence_total"] >= 60
    elapsed = time.monotonic() - started
    assert elapsed < 120, f"round 10 too slow: {elapsed:.1f}s"
