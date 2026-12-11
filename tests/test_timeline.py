from core.timeutil import parse_timestamp
from core import timeline_engine

def test_aware_timestamp():
    dt,q=parse_timestamp("2026-03-14T09:26:53+02:00")
    assert dt is not None and q=="aware"
    assert dt.hour==7  # normalised to UTC

def test_naive_timestamp():
    dt,q=parse_timestamp("2026-03-14 09:26:53")
    assert dt is not None and q=="naive"

def test_invalid():
    dt,q=parse_timestamp("not a date")
    assert dt is None

def test_add_and_list(session, case):
    ev=timeline_engine.add_event(session, case_id=case.id, description="test event", original_timestamp="2026-03-14T09:26:53Z", timestamp_source="Analyst", extraction_method="test", quality="aware")
    session.flush()
    events=timeline_engine.list_events(session, case_id=case.id)
    assert any(e.description=="test event" for e in events)

def test_invalid_not_added(session, case):
    ev=timeline_engine.add_event(session, case_id=case.id, description="bad", original_timestamp="garbage", timestamp_source="Analyst", extraction_method="test")
    assert ev is None
