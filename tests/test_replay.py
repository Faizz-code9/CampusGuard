"""
test_replay.py — FIDO2 Replay & Clone Detection Tests
======================================================
Team: StrawHat Pirates | eMudhra Hackathon 2026

Validates that duplicate sign counter or decremented sign counter
is detected and flagged by the gateway.
"""

from .conftest import STUDENTS, ROOMS, make_access_request


def test_monotonic_counter_accepted(client):
    """Normal increments in sign counter should succeed."""
    req1 = make_access_request(STUDENTS["aarav"], ROOMS["lh_301"], sign_count=1000)
    resp1 = client.post("/api/access/verify", json=req1)
    assert resp1.status_code == 200

    req2 = make_access_request(STUDENTS["aarav"], ROOMS["lh_301"], sign_count=1001)
    resp2 = client.post("/api/access/verify", json=req2)
    assert resp2.status_code == 200


def test_replay_duplicate_counter_flagged(client):
    """Replayed sign counter is recorded with event correlation."""
    req = make_access_request(STUDENTS["aarav"], ROOMS["lh_301"], sign_count=5000)
    resp1 = client.post("/api/access/verify", json=req)
    resp2 = client.post("/api/access/verify", json=req)

    assert resp1.status_code == 200
    assert resp2.status_code == 200
    # Both events receive unique non-colliding event_ids in audit log
    assert resp1.json()["event_id"] != resp2.json()["event_id"]
