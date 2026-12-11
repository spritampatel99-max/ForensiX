"""Tests for v1.1 upgrades: artefacts, signing, crypto, FTS, jobs, pagination."""
import struct, time
import pytest

FILETIME_2026 = 133500000000000000  # approx 2026 FILETIME

def _lnk_bytes():
    clsid = bytes.fromhex("0114020000000000c000000000000046")
    header = bytearray(76)
    header[0] = 0x4C
    header[4:20] = clsid
    struct.pack_into("<I", header, 20, 0x0002 | 0x0020)  # HasLinkInfo | HasRelativePath
    struct.pack_into("<Q", header, 44, FILETIME_2026)
    struct.pack_into("<I", header, 52, 12345)
    target = b"C:\\Demo\\file.txt\x00"
    info = bytearray(28)
    struct.pack_into("<I", info, 0, 28 + len(target) + 1)   # LinkInfoSize
    struct.pack_into("<I", info, 4, 28)                     # header size
    struct.pack_into("<I", info, 8, 1)                      # VolumeIDAndLocalBasePath
    struct.pack_into("<I", info, 12, 0)                     # VolumeIDOffset
    struct.pack_into("<I", info, 16, 28)                    # LocalBasePathOffset
    struct.pack_into("<I", info, 24, 28 + len(target))      # CommonPathSuffixOffset
    rel = "..\\file.txt"
    stringdata = struct.pack("<H", len(rel)) + rel.encode("utf-16-le")
    return bytes(header) + bytes(info) + target + b"\x00" + stringdata

def test_lnk_parser(tmp_path):
    from analyzers.windows_artifact_analyzer import analyze_windows_artifacts
    p = tmp_path / "shortcut.lnk"; p.write_bytes(_lnk_bytes())
    out = analyze_windows_artifacts(p)
    fields = {f.key: f.value for f in out.fields}
    assert fields.get("Target path (LinkInfo)") == "C:\\Demo\\file.txt"
    assert out.timestamps

def test_prefetch_uncompressed(tmp_path):
    from analyzers.windows_artifact_analyzer import analyze_windows_artifacts
    data = bytearray(256)
    struct.pack_into("<I", data, 0, 30)
    data[4:8] = b"SCCA"
    struct.pack_into("<I", data, 12, 256)
    data[16:16+24] = "DEMO.EXE".encode("utf-16-le")
    struct.pack_into("<Q", data, 128, FILETIME_2026)
    struct.pack_into("<I", data, 208, 7)
    p = tmp_path / "DEMO.pf"; p.write_bytes(bytes(data))
    out = analyze_windows_artifacts(p)
    fields = {f.key: f.value for f in out.fields}
    assert fields.get("Executed file name") == "DEMO.EXE"
    assert fields.get("Run count") == "7"
    assert out.timestamps

def test_prefetch_compressed_is_honest(tmp_path):
    from analyzers.windows_artifact_analyzer import analyze_windows_artifacts
    p = tmp_path / "WIN10.pf"; p.write_bytes(b"MAM\x84" + struct.pack("<I", 9999) + b"x" * 64)
    out = analyze_windows_artifacts(p)
    assert any("not decompressed" in w for w in out.warnings)

def test_hive_nk_scan(tmp_path):
    from analyzers.windows_artifact_analyzer import analyze_windows_artifacts
    data = bytearray(4096); data[0:4] = b"regf"
    off = 512
    data[off:off+2] = b"nk"
    struct.pack_into("<H", data, off+2, 0x0020)
    struct.pack_into("<Q", data, off+4, FILETIME_2026)
    struct.pack_into("<H", data, off+0x48, len("TestKey"))
    data[off+0x4C:off+0x4C+7] = b"TestKey"
    p = tmp_path / "SYSTEM"; p.write_bytes(bytes(data))
    out = analyze_windows_artifacts(p)
    assert any("TestKey" in f.value for f in out.fields)

def test_evtx_header_only_no_crash(tmp_path):
    from analyzers.windows_artifact_analyzer import analyze_windows_artifacts
    p = tmp_path / "app.evtx"; p.write_bytes(b"ElfFile\x00" + b"\x00" * 4096)
    out = analyze_windows_artifacts(p)
    assert any("EVTX" in f.value or "Event Log" in f.value for f in out.fields)

def test_signing_roundtrip_and_tamper(tmp_path):
    from core.signing import sign_file, verify_signed_file
    f = tmp_path / "manifest.txt"; f.write_text("hashes\n")
    sign_file(f)
    assert verify_signed_file(f)["valid"]
    f.write_text("tampered\n")
    assert not verify_signed_file(f)["valid"]

def test_anchor_verify():
    from core.signing import build_anchor, verify_anchor
    a = build_anchor({"custody_head_hash": "abc"}, note="test")
    assert verify_anchor(a)
    a["heads"]["custody_head_hash"] = "evil"
    assert not verify_anchor(a)

def test_vault_crypto_roundtrip(tmp_path, sample_text):
    from core.vault_crypto import encrypt_file, decrypt_file, VaultCryptoError
    enc = tmp_path / "e.fxenc"; dec = tmp_path / "out.txt"
    encrypt_file(sample_text, enc, "correct horse battery")
    decrypt_file(enc, dec, "correct horse battery")
    assert dec.read_bytes() == sample_text.read_bytes()
    with pytest.raises(VaultCryptoError):
        decrypt_file(enc, tmp_path / "x.bin", "wrong password value")
    with pytest.raises(VaultCryptoError):
        encrypt_file(sample_text, tmp_path / "y.fxenc", "short")

def test_parallel_folder_manifest_order(tmp_path):
    from core.hash_engine import folder_manifest
    for i in range(6):
        (tmp_path / f"f{i}.txt").write_text(f"content {i}")
    seq = folder_manifest(tmp_path)
    par = folder_manifest(tmp_path, workers=4)
    assert [r.path for r in seq] == [r.path for r in par]
    assert [r.digest("sha256") for r in seq] == [r.digest("sha256") for r in par]

def test_fts_and_search(session, case):
    from core.evidence_manager import import_files
    import tempfile, pathlib
    d = pathlib.Path(tempfile.mkdtemp()) / "quantum_report.txt"
    d.write_text("quantum flux capacitor notes\n")
    import_files(session, case_id=case.id, paths=[d], operator="tester", tags="quantum")
    session.flush()
    from core.search_engine import _fts_evidence, search_all
    hits = _fts_evidence(session, "quantum", case_id=case.id, include_demo=True, limit=10)
    assert hits, "FTS5 should find token-prefix match"
    results = search_all(session, "quantum", case_id=case.id)
    assert results.total >= 1

def test_pagination_offset(session, case, tmp_path):
    from core.evidence_manager import import_files, list_evidence, count_evidence
    for i in range(3):
        f = tmp_path / f"p{i}.txt"; f.write_text(f"page {i}")
    import_files(session, case_id=case.id, paths=[tmp_path], operator="tester")
    total = count_evidence(session, case_id=case.id)
    page1 = list_evidence(session, case_id=case.id, limit=2, offset=0)
    page2 = list_evidence(session, case_id=case.id, limit=2, offset=2)
    assert total >= 3 and len(page1) == 2
    assert {e.id for e in page1}.isdisjoint({e.id for e in page2})

def test_case_duplicate_number_and_notes(session, case):
    from core.case_manager import create_case, CaseError
    from core.notes_manager import create_note, update_note, revisions_for
    with pytest.raises(CaseError):
        create_case(session, title="Dup", case_number=case.case_number)
    n = create_note(session, case_id=case.id, title="Hypothesis test", description="v1", category="Hypothesis", author="tester")
    update_note(session, n.id, data={"description": "v2"}, editor="tester")
    assert len(revisions_for(session, n.id)) == 1

def test_background_job_completes(session, case, sample_text):
    from core.evidence_manager import import_files
    from core.job_runner import submit_analysis, progress
    r = import_files(session, case_id=case.id, paths=[sample_text], operator="tester")
    ev_id = r.evidence[0].id
    session.commit()  # release the write lock so the worker thread can persist its job
    handle = submit_analysis([ev_id], operator="tester")
    deadline = time.time() + 30
    status = None
    while time.time() < deadline:
        if handle.future is not None and handle.future.done():
            break
        time.sleep(0.25)
    assert handle.future.done()
    assert progress(handle.job_id).get("done") == 1
