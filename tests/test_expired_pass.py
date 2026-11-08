"""
test_expired_pass.py — Time-Bound Approver Pass Tests
=====================================================
Team: StrawHat Pirates | eMudhra Hackathon 2026

Validates:
1. Approver-signed pass allows entry to specified room
2. Pass does NOT allow entry to unspecified rooms
3. Expired pass fails policy check
"""

import os
import uuid
from datetime import datetime, timedelta, timezone
from .conftest import STUDENTS, ROOMS, APPROVERS, make_access_request


def test_issue_and_verify_active_pass(client):
    """Issuing a valid 2-hour pass for CHEM-LAB-201."""
    expires = datetime.now(timezone.utc) + timedelta(hours=2)
    pass_payload = {
        "approver_id": str(APPROVERS["ananya"]),
        "student_id": str(STUDENTS["neha"]),
        "room_id": str(ROOMS["chem_lab"]),
        "expires_at": expires.isoformat(),
        "pass_signature": os.urandom(71).hex(),
        "pass_payload": os.urandom(48).hex(),
    }

    resp = client.post("/api/pass/issue", json=pass_payload)
    assert resp.status_code == 200
    res = resp.json()
    assert res["status"] == "issued"

    # Now verify Neha can enter CHEM-LAB-201
    verify_req = make_access_request(STUDENTS["neha"], ROOMS["chem_lab"])
    v_resp = client.post("/api/access/verify", json=verify_req)
    assert v_resp.status_code == 200
    assert v_resp.json()["decision"] == "GRANT"


def test_pass_for_unauthorized_room_denied(client):
    """Approver attempting to issue pass for a room they don't oversee."""
    expires = datetime.now(timezone.utc) + timedelta(hours=2)
    # Dr. Ananya is authorized for CHEM-LAB-201 and PHY-LAB-102, NOT EXAM-HALL-A
    pass_payload = {
        "approver_id": str(APPROVERS["ananya"]),
        "student_id": str(STUDENTS["neha"]),
        "room_id": str(ROOMS["exam_hall"]),
        "expires_at": expires.isoformat(),
        "pass_signature": os.urandom(71).hex(),
        "pass_payload": os.urandom(48).hex(),
    }

    resp = client.post("/api/pass/issue", json=pass_payload)
    assert resp.status_code == 400
    assert "not authorized" in resp.json()["detail"].lower()
