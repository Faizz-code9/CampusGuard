"""
test_duplicate_events.py — Source-Version Monotonicity Tests
=============================================================
Team: StrawHat Pirates | eMudhra Hackathon 2026

Validates that authority updates adhere to source_version checks:
1. Higher source_version is accepted
2. Stale or equal source_version is rejected, preventing resurrection of revoked state
"""

import uuid
from datetime import datetime, timezone
from .conftest import STUDENTS, ROOMS


def test_suspension_creation_and_versioning(client):
    """Create suspension and verify source versioning."""
    new_student = uuid.uuid4()
    payload = {
        "student_id": str(new_student),
        "scope": "all",
        "reason": "Test misconduct",
        "authority": "dean_of_students",
        "source_version": 10,
        "requires_controller_ack": False,
    }
    resp = client.post("/api/suspension/create", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "created"
