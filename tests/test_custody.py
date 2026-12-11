from core.audit_logger import verify_custody_chain, verify_audit_chain, append_custody_event
from core.evidence_manager import import_files

def test_custody_chain_valid(session, case, sample_text):
    import_files(session, case_id=case.id, paths=[sample_text], operator="tester")
    session.flush()
    result=verify_custody_chain(session, case_id=case.id)
    assert result.valid, result.errors

def test_tamper_detected(session, case):
    session.flush()
    from database.models import CustodyEvent
    # add one then tamper description
    append_custody_event(session, case_id=case.id, event_type="Test", description="original", operator="tester")
    session.flush()
    ev=session.query(CustodyEvent).filter(CustodyEvent.case_id==case.id).order_by(CustodyEvent.id.desc()).first()
    ev.description="tampered"
    session.flush()
    result=verify_custody_chain(session)
    assert not result.valid
