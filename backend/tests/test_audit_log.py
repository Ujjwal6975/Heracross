import sqlite3
from contextlib import closing

import pytest

from app import audit_log, store


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "audit.db")
    monkeypatch.setattr(store, "_schema_ready_for", None)
    yield tmp_path / "audit.db"


def _seed():
    audit_log.record("recommendation_created", rec_id="r1", payload={"target": "hx-data/db"})
    audit_log.record("approved", actor="ujjwal", rec_id="r1", payload={"blocks": ["hx-dmz/web"]})
    audit_log.record("policy_enforced", actor="ujjwal", rec_id="r1", payload={"policy_sha256": "abc"})


def test_untouched_chain_verifies(temp_db):
    _seed()
    status = audit_log.verify()
    assert status.valid and status.events == 3 and status.first_bad_seq is None


def test_each_event_links_to_the_previous_hash(temp_db):
    _seed()
    events = audit_log.events()
    assert events[0].prev_hash == audit_log.GENESIS
    assert events[1].prev_hash == events[0].hash
    assert events[2].prev_hash == events[1].hash


def test_editing_an_event_is_detected_at_that_event(temp_db):
    _seed()
    with closing(sqlite3.connect(temp_db)) as conn, conn:
        conn.execute("UPDATE audit_events SET actor = 'someone-else' WHERE seq = 2")
    status = audit_log.verify()
    assert not status.valid
    assert status.first_bad_seq == 2
    assert "modified" in status.reason


def test_deleting_an_event_breaks_the_link_after_it(temp_db):
    _seed()
    with closing(sqlite3.connect(temp_db)) as conn, conn:
        conn.execute("DELETE FROM audit_events WHERE seq = 2")
    status = audit_log.verify()
    assert not status.valid
    assert status.first_bad_seq == 3
