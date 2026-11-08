"""
examoffice_mock.py — Synthetic Examination Office & Calendar
=============================================================
Manages exam hall bookings, course enrolment confirmations,
and slot-specific access permissions.

Team: StrawHat Pirates | eMudhra Hackathon 2026
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import httpx


class ExamOfficeMock:
    """
    Mock service for exam hall time-window scheduling.
    """

    def __init__(self, gateway_url: str = "http://localhost:8000") -> None:
        self.gateway_url = gateway_url
        self.version_counter = 200

    async def create_booking(
        self,
        student_id: str,
        room_id: str,
        duration_hours: int = 3,
    ) -> Dict[str, Any]:
        """Create an active exam booking starting now."""
        self.version_counter += 1
        now = datetime.now(timezone.utc)
        expires = now + timedelta(hours=duration_hours)

        payload = {
            "permission_id": str(uuid.uuid4()),
            "student_id": student_id,
            "room_id": room_id,
            "grant_type": "booking",
            "source": "examination_office",
            "source_version": self.version_counter,
            "effective_at": now.isoformat(),
            "expires_at": expires.isoformat(),
        }
        return payload
