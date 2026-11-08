"""
test_policy_decisions.py — Policy Decision Point Core Tests
============================================================
Team: StrawHat Pirates | eMudhra Hackathon 2026

Validates policy evaluation:
1. Active student + enrollment → GRANT
2. Active student + valid booking → GRANT
3. Suspension OVERRIDES conflicting grant → DENY
4. Enrolled student + missing booking → VERIFY (not auto-reject)
5. Graduated/expired identity → DENY
6. Hardware presence/biometrics missing (flags != 0x05) → DENY
7. Hostel revocation without ack → DENY + alert_security
"""

import uuid
import pytest
from .conftest import STUDENTS, ROOMS, make_access_request


def test_normal_access_grant(client):
    """Aarav accessing LH-301 (Enrolled in course)."""
    payload = make_access_request(STUDENTS["aarav"], ROOMS["lh_301"])
    resp = client.post("/api/access/verify", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "GRANT"
    assert "event_id" in data


def test_booking_access_grant(client):
    """Aarav accessing EXAM-HALL-A (Has active exam booking)."""
    payload = make_access_request(STUDENTS["aarav"], ROOMS["exam_hall"])
    resp = client.post("/api/access/verify", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "GRANT"


def test_suspension_overrides_enrollment(client):
    """Vikram accessing CHEM-LAB-201 (Suspension overrides enrollment)."""
    payload = make_access_request(STUDENTS["vikram"], ROOMS["chem_lab"])
    resp = client.post("/api/access/verify", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "DENY"
    assert "suspended" in data["reason"].lower()


def test_suspension_overrides_booking(client):
    """Vikram accessing PHY-LAB-102 (Lab-wide suspension)."""
    payload = make_access_request(STUDENTS["vikram"], ROOMS["phy_lab"])
    resp = client.post("/api/access/verify", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "DENY"


def test_missing_booking_triggers_verify(client):
    """Neha accessing EXAM-HALL-A (Enrolled student but missing current booking)."""
    payload = make_access_request(STUDENTS["neha"], ROOMS["exam_hall"])
    resp = client.post("/api/access/verify", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "VERIFY"
    assert "booking" in data["reason"].lower()


def test_expired_enrollment_denied(client):
    """Rohan accessing LIBRARY-MAIN (Identity expired / graduated)."""
    payload = make_access_request(STUDENTS["rohan"], ROOMS["library"])
    resp = client.post("/api/access/verify", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "DENY"
    assert "expired" in data["reason"].lower()


def test_unknown_student_denied(client):
    """Non-existent student identity presented."""
    random_id = uuid.uuid4()
    payload = make_access_request(random_id, ROOMS["lh_301"])
    resp = client.post("/api/access/verify", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "DENY"
    assert "unknown" in data["reason"].lower()


def test_hostel_suspension_with_pending_ack(client):
    """Priya accessing HOSTEL-B-204 (Suspension pending controller ack)."""
    payload = make_access_request(STUDENTS["priya"], ROOMS["hostel"])
    resp = client.post("/api/access/verify", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "DENY"
    # Must flag security alert while not blocking emergency exit
    assert data.get("details", {}).get("alert_security") is True


def test_biometric_required(client):
    """Hardware biometric verification missing (flags = 0x00)."""
    payload = make_access_request(STUDENTS["aarav"], ROOMS["lh_301"], flags=0x00)
    resp = client.post("/api/access/verify", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "DENY"
    assert "presence" in data["reason"].lower() or "biometric" in data["reason"].lower()


def test_user_presence_required(client):
    """User presence touch missing (flags = 0x04)."""
    payload = make_access_request(STUDENTS["aarav"], ROOMS["lh_301"], flags=0x04)
    resp = client.post("/api/access/verify", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "DENY"
