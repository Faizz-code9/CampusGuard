"""
register_mock.py — Synthetic University Register
==================================================
Simulates the university's student registration database.
Pushes source-versioned enrollment updates to the gateway.

Team: StrawHat Pirates | eMudhra Hackathon 2026
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx


class UniversityRegisterMock:
    """
    Mock integration for the university student register.
    Maintains authoritative student identity records.
    """

    def __init__(self, gateway_url: str = "http://localhost:8000") -> None:
        self.gateway_url = gateway_url
        self.version_counter = 100

        # Known student roster
        self.roster: Dict[str, Dict[str, Any]] = {
            "PES1UG22CS001": {
                "student_id": "a1111111-1111-1111-1111-111111111111",
                "enrolment_no": "PES1UG22CS001",
                "display_name": "Aarav Sharma",
                "status": "active",
            },
            "PES1UG22CS042": {
                "student_id": "a2222222-2222-2222-2222-222222222222",
                "enrolment_no": "PES1UG22CS042",
                "display_name": "Priya Patel",
                "status": "active",
            },
            "PES1UG22EC015": {
                "student_id": "a3333333-3333-3333-3333-333333333333",
                "enrolment_no": "PES1UG22EC015",
                "display_name": "Vikram Singh",
                "status": "active",
            },
            "PES1UG22ME008": {
                "student_id": "a4444444-4444-4444-4444-444444444444",
                "enrolment_no": "PES1UG22ME008",
                "display_name": "Neha Gupta",
                "status": "active",
            },
            "PES1UG22CS099": {
                "student_id": "a5555555-5555-5555-5555-555555555555",
                "enrolment_no": "PES1UG22CS099",
                "display_name": "Rohan Das",
                "status": "graduated",
            },
        }

    def get_enrolled_students(self) -> List[Dict[str, Any]]:
        return [s for s in self.roster.values() if s["status"] == "active"]

    async def push_graduation(self, enrolment_no: str) -> bool:
        """Mark a student as graduated/expired and notify the gateway."""
        if enrolment_no not in self.roster:
            return False

        self.version_counter += 1
        student = self.roster[enrolment_no]
        student["status"] = "graduated"

        payload = {
            "student_id": student["student_id"],
            "enrolment_no": student["enrolment_no"],
            "display_name": student["display_name"],
            "source": "university_register",
            "source_version": self.version_counter,
            "expires_at": datetime.now(timezone.utc).isoformat(),
        }

        async with httpx.AsyncClient() as client:
            resp = await client.post(
                f"{self.gateway_url}/api/students/sync",
                json=payload,
                timeout=5.0,
            )
            return resp.status_code == 200
