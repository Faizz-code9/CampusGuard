"""
labcatalogue_mock.py — Synthetic Laboratory Safety Catalogue
============================================================
Tracks prerequisite completions (hazardous chemistry, laser safety,
cleanroom protocol) required for lab access.

Team: StrawHat Pirates | eMudhra Hackathon 2026
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

import httpx


class LabCatalogueMock:
    """
    Mock service for lab prerequisite management.
    """

    def __init__(self, gateway_url: str = "http://localhost:8000") -> None:
        self.gateway_url = gateway_url
        self.version_counter = 300

    def get_room_prerequisites(self, room_code: str) -> List[str]:
        reqs = {
            "CHEM-LAB-201": ["chemistry_safety_cert"],
            "PHY-LAB-102": ["physics_safety_cert"],
        }
        return reqs.get(room_code, [])

    async def certify_student(
        self, student_id: str, room_id: str, certification: str
    ) -> Dict[str, Any]:
        self.version_counter += 1
        now = datetime.now(timezone.utc)
        payload = {
            "permission_id": str(uuid.uuid4()),
            "student_id": student_id,
            "room_id": room_id,
            "grant_type": "prerequisite_met",
            "source": "lab_catalogue",
            "source_version": self.version_counter,
            "effective_at": now.isoformat(),
            "expires_at": None,
        }
        return payload
