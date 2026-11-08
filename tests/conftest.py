"""
conftest.py — Shared test fixtures for BharatKey CampusGuard
============================================================
Team: StrawHat Pirates | eMudhra Hackathon 2026
"""

import os
import uuid
import pytest
import httpx

GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://localhost:8000")

# Deterministic UUIDs matching seed_data.py
STUDENTS = {
    "aarav":  uuid.UUID("a1111111-1111-1111-1111-111111111111"),
    "priya":  uuid.UUID("a2222222-2222-2222-2222-222222222222"),
    "vikram": uuid.UUID("a3333333-3333-3333-3333-333333333333"),
    "neha":   uuid.UUID("a4444444-4444-4444-4444-444444444444"),
    "rohan":  uuid.UUID("a5555555-5555-5555-5555-555555555555"),
}

ROOMS = {
    "chem_lab":  uuid.UUID("b1111111-1111-1111-1111-111111111111"),
    "phy_lab":   uuid.UUID("b2222222-2222-2222-2222-222222222222"),
    "lh_301":    uuid.UUID("b3333333-3333-3333-3333-333333333333"),
    "exam_hall": uuid.UUID("b4444444-4444-4444-4444-444444444444"),
    "hostel":    uuid.UUID("b5555555-5555-5555-5555-555555555555"),
    "library":   uuid.UUID("b6666666-6666-6666-6666-666666666666"),
}

APPROVERS = {
    "ananya": uuid.UUID("c1111111-1111-1111-1111-111111111111"),
    "rajesh": uuid.UUID("c2222222-2222-2222-2222-222222222222"),
}


@pytest.fixture
def client():
    """Synchronous HTTP client for gateway API."""
    return httpx.Client(base_url=GATEWAY_URL, timeout=10.0)


def make_access_request(student_id, room_id, flags=0x05, sign_count=None):
    """Build access verification request payload."""
    import random
    return {
        "student_id": str(student_id),
        "room_id": str(room_id),
        "fido2_sign_count": sign_count or random.randint(100, 99999),
        "fido2_flags": flags,
        "reader_id": "reader-pytest",
    }
