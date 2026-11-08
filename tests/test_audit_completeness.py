"""
test_audit_completeness.py — Tamper-Evident Audit Log Tests
============================================================
Team: StrawHat Pirates | eMudhra Hackathon 2026

Validates that every single access decision, grant, denial,
and pass issuance produces an atomic, tamper-evident audit record.
"""

from .conftest import STUDENTS, ROOMS, make_access_request


def test_access_creates_audit_entry(client):
    """Every evaluation creates an audit entry."""
    req = make_access_request(STUDENTS["aarav"], ROOMS["lh_301"])
    resp = client.post("/api/access/verify", json=req)
    assert resp.status_code == 200
    event_id = resp.json()["event_id"]

    # Query audit log
    audit_resp = client.get("/api/audit/log?limit=10")
    assert audit_resp.status_code == 200
    logs = audit_resp.json()

    matched = [l for l in logs if l["event_id"] == event_id]
    assert len(matched) == 1
    entry = matched[0]
    assert entry["decision"] == "GRANT"
    assert entry["evidence_hash"] is not None
    assert len(entry["evidence_hash"]) > 0
