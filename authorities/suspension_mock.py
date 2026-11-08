"""
suspension_mock.py — Synthetic Disciplinary Suspension Authority
================================================================
Issues scoped suspensions (campus-wide, lab-wide, hostel-specific).
Implements controller acknowledgement flags for hostel revocations.

Team: StrawHat Pirates | eMudhra Hackathon 2026
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import httpx


class SuspensionAuthorityMock:
    """
    Mock service for disciplinary suspension records.
    """

    def __init__(self, gateway_url: str = "http://localhost:8000") -> None:
        self.gateway_url = gateway_url
        self.version_counter = 400

    async def issue_suspension(
        self,
        student_id: str,
        scope: str,
        reason: str,
        authority: str = "dean_of_students",
        requires_ack: bool = False,
    ) -> Dict[str, Any]:
        self.version_counter += 1
        now = datetime.now(timezone.utc)
        payload = {
            "student_id": student_id,
            "scope": scope,
            "reason": reason,
            "authority": authority,
            "source_version": self.version_counter,
            "effective_at": now.isoformat(),
            "expires_at": None,
            "requires_controller_ack": requires_ack,
        }

        async with httpx.AsyncClient() as client:
            resp = await client.post(
                f"{self.gateway_url}/api/suspension/create",
                json=payload,
                timeout=5.0,
            )
            return resp.json()
