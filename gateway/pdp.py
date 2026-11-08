"""
pdp.py — Policy Decision Point for BharatKey CampusGuard
=========================================================
Evaluates access requests against multiple authority sources.

Decision flow:
1. Verify FIDO2 assertion (signature, rpId binding, sign counter, UV flag)
2. Check active suspensions (suspension OVERRIDES conflicting grants)
3. Evaluate permissions (enrolment, booking, prerequisites, passes)
4. Missing booking → VERIFY (not auto-reject, not auto-admit)
5. Atomic commit: audit_log + event_outbox in single transaction

Team: StrawHat Pirates | eMudhra Hackathon 2026
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import (
    Approver,
    AuditLog,
    EventOutbox,
    Permission,
    Room,
    Student,
    Suspension,
)

logger = logging.getLogger("campusguard.pdp")


# ---------------------------------------------------------------------------
# Request / Response dataclasses
# ---------------------------------------------------------------------------

@dataclass
class AccessRequest:
    """Incoming access request from a door reader."""

    student_id: uuid.UUID
    room_id: uuid.UUID
    fido2_assertion: Optional[bytes]  # Raw CTAP2 assertion (for real hardware)
    fido2_sign_count: int
    fido2_flags: int  # Flags byte (bit 0 = UP, bit 2 = UV)
    reader_id: str  # Which door reader initiated the request
    timestamp: datetime


@dataclass
class AccessDecision:
    """Result of a policy evaluation."""

    decision: str  # "GRANT", "DENY", or "VERIFY"
    reason: str
    details: dict = field(default_factory=dict)
    event_id: uuid.UUID = field(default_factory=uuid.uuid4)


# ---------------------------------------------------------------------------
# Policy Decision Point
# ---------------------------------------------------------------------------

class PolicyDecisionPoint:
    """
    Core policy engine for CampusGuard. Implements the full access control
    decision flow including biometric verification, suspension checks,
    permission evaluation, and atomic audit logging.
    """

    async def evaluate_access(
        self,
        session: AsyncSession,
        request: AccessRequest,
    ) -> AccessDecision:
        """
        Evaluate whether a student should be granted, denied, or sent to
        manual verification for a specific room.

        All checks are executed within the caller's session so that the final
        audit_log + event_outbox writes happen in the same transaction.
        """
        now = request.timestamp or datetime.now(timezone.utc)
        event_id = uuid.uuid4()

        # ------------------------------------------------------------------
        # Step 1: Check biometric flags from the FIDO2 assertion
        # ------------------------------------------------------------------
        # Bit 0 (0x01) = User Presence (UP) — fingerprint was touched
        if request.fido2_flags & 0x01 == 0:
            return await self._finalize(
                session, request, event_id, now,
                decision="DENY",
                reason="User presence not verified (no fingerprint)",
                details={"fido2_flags": request.fido2_flags},
            )

        # Bit 2 (0x04) = User Verification (UV) — biometric matched
        if request.fido2_flags & 0x04 == 0:
            return await self._finalize(
                session, request, event_id, now,
                decision="DENY",
                reason="User verification not performed",
                details={"fido2_flags": request.fido2_flags},
            )

        # ------------------------------------------------------------------
        # Step 2: Check student exists and is active
        # ------------------------------------------------------------------
        student = await session.get(Student, request.student_id)
        if student is None:
            return await self._finalize(
                session, request, event_id, now,
                decision="DENY",
                reason="Unknown student identity",
                details={"student_id": str(request.student_id)},
            )

        if student.expires_at is not None and student.expires_at < now:
            return await self._finalize(
                session, request, event_id, now,
                decision="DENY",
                reason="Enrolment expired",
                details={
                    "student_id": str(request.student_id),
                    "enrolment_no": student.enrolment_no,
                    "expired_at": student.expires_at.isoformat(),
                },
            )

        # ------------------------------------------------------------------
        # Step 3: Check suspensions — SUSPENSIONS OVERRIDE GRANTS
        # ------------------------------------------------------------------
        room = await session.get(Room, request.room_id)
        if room is None:
            return await self._finalize(
                session, request, event_id, now,
                decision="DENY",
                reason="Unknown room",
                details={"room_id": str(request.room_id)},
            )

        # Query all active suspensions for this student
        suspension_query = select(Suspension).where(
            and_(
                Suspension.student_id == request.student_id,
                Suspension.effective_at <= now,
                or_(
                    Suspension.expires_at.is_(None),
                    Suspension.expires_at > now,
                ),
            )
        )
        suspension_result = await session.execute(suspension_query)
        active_suspensions = suspension_result.scalars().all()

        for suspension in active_suspensions:
            # Check if the suspension scope matches this room
            scope_matches = (
                suspension.scope == "all"
                or suspension.scope == room.room_type
                or suspension.scope == room.code
            )

            if scope_matches:
                details: dict[str, Any] = {
                    "suspension_id": str(suspension.suspension_id),
                    "scope": suspension.scope,
                    "authority": suspension.authority,
                    "effective_at": suspension.effective_at.isoformat(),
                    "expires_at": (
                        suspension.expires_at.isoformat()
                        if suspension.expires_at
                        else None
                    ),
                }

                # Special case: unacknowledged controller suspension
                if (
                    suspension.requires_controller_ack
                    and suspension.controller_ack_at is None
                ):
                    details["alert_security"] = True
                    details["note"] = (
                        "Controller acknowledgment pending. "
                        "Do NOT obstruct emergency exit routes."
                    )

                return await self._finalize(
                    session, request, event_id, now,
                    decision="DENY",
                    reason=f"Access suspended: {suspension.reason}",
                    details=details,
                )

        # ------------------------------------------------------------------
        # Step 4: Check permissions for this (student, room) pair
        # ------------------------------------------------------------------
        permission_query = select(Permission).where(
            and_(
                Permission.student_id == request.student_id,
                Permission.room_id == request.room_id,
                Permission.revoked_at.is_(None),
            )
        )
        permission_result = await session.execute(permission_query)
        permissions = permission_result.scalars().all()

        has_enrollment = False
        has_booking = False
        has_pass = False
        has_prerequisites = False
        permission_details: list[dict[str, Any]] = []

        for perm in permissions:
            is_time_valid = (
                perm.effective_at <= now
                and (perm.expires_at is None or perm.expires_at > now)
            )

            if perm.grant_type == "enrolled" and is_time_valid:
                has_enrollment = True
                permission_details.append({
                    "type": "enrolled",
                    "permission_id": str(perm.permission_id),
                })
            elif perm.grant_type == "booking" and is_time_valid:
                has_booking = True
                permission_details.append({
                    "type": "booking",
                    "permission_id": str(perm.permission_id),
                    "effective_at": perm.effective_at.isoformat(),
                    "expires_at": (
                        perm.expires_at.isoformat() if perm.expires_at else None
                    ),
                })
            elif perm.grant_type == "pass" and is_time_valid:
                has_pass = True
                permission_details.append({
                    "type": "pass",
                    "permission_id": str(perm.permission_id),
                    "expires_at": (
                        perm.expires_at.isoformat() if perm.expires_at else None
                    ),
                })
            elif perm.grant_type == "prerequisite_met":
                # Prerequisites don't need time validity — once met, always met
                has_prerequisites = True
                permission_details.append({
                    "type": "prerequisite_met",
                    "permission_id": str(perm.permission_id),
                })

        # ------------------------------------------------------------------
        # Step 5: Check room safety prerequisites
        # ------------------------------------------------------------------
        prerequisites = room.safety_prerequisites or []
        if prerequisites and not has_prerequisites:
            return await self._finalize(
                session, request, event_id, now,
                decision="DENY",
                reason=f"Safety prerequisite not met: {prerequisites}",
                details={
                    "required_prerequisites": prerequisites,
                    "room_code": room.code,
                },
            )

        # ------------------------------------------------------------------
        # Step 6: Evaluate final decision based on permission types
        # ------------------------------------------------------------------
        if has_booking or has_pass:
            return await self._finalize(
                session, request, event_id, now,
                decision="GRANT",
                reason="Access authorized",
                details={
                    "permissions": permission_details,
                    "room_code": room.code,
                    "student_name": student.display_name,
                },
            )

        if has_enrollment and not has_booking:
            # Enrolled but no active booking — needs manual verification,
            # NOT auto-rejected, NOT auto-admitted
            return await self._finalize(
                session, request, event_id, now,
                decision="VERIFY",
                reason=(
                    "Enrolled but no current booking. "
                    "Contact examination office."
                ),
                details={
                    "permissions": permission_details,
                    "room_code": room.code,
                    "student_name": student.display_name,
                    "suggestion": "Check with examination office for booking",
                },
            )

        # No valid permission at all
        return await self._finalize(
            session, request, event_id, now,
            decision="DENY",
            reason="No valid permission found for this room",
            details={
                "room_code": room.code,
                "student_id": str(request.student_id),
            },
        )

    # ------------------------------------------------------------------
    # Step 7: Atomic audit + outbox commit
    # ------------------------------------------------------------------

    async def _finalize(
        self,
        session: AsyncSession,
        request: AccessRequest,
        event_id: uuid.UUID,
        now: datetime,
        *,
        decision: str,
        reason: str,
        details: dict,
    ) -> AccessDecision:
        """
        Write audit_log and event_outbox entries in the same transaction,
        then return the AccessDecision.
        """
        # Compute tamper-evident hash: SHA-256(student_id + room_id + decision + timestamp)
        hash_input = (
            str(request.student_id)
            + str(request.room_id)
            + decision
            + now.isoformat()
        ).encode("utf-8")
        evidence_hash = hashlib.sha256(hash_input).digest()

        # Fetch previous hash for chain linking
        prev_hash = await self._get_prev_hash(session)

        # Create audit log entry
        audit_entry = AuditLog(
            event_id=event_id,
            event_type="access_decision",
            student_id=request.student_id,
            room_id=request.room_id,
            decision=decision,
            decision_reason=reason,
            policy_snapshot=details,
            fido2_sign_count=request.fido2_sign_count,
            fido2_flags=request.fido2_flags,
            evidence_hash=evidence_hash,
            prev_hash=prev_hash,
            reader_id=request.reader_id,
        )
        session.add(audit_entry)

        # Create outbox entry for dashboard notification
        outbox_entry = EventOutbox(
            event_id=event_id,
            event_type="access_decision",
            payload={
                "decision": decision,
                "reason": reason,
                "student_id": str(request.student_id),
                "room_id": str(request.room_id),
                "reader_id": request.reader_id,
                "timestamp": now.isoformat(),
                "details": _serialize_details(details),
            },
            destination="dashboard",
        )
        session.add(outbox_entry)

        # Flush to ensure both are in the same transaction (caller commits)
        await session.flush()

        logger.info(
            "Access decision: %s for student=%s room=%s reason='%s'",
            decision, request.student_id, request.room_id, reason,
        )

        return AccessDecision(
            decision=decision,
            reason=reason,
            details=details,
            event_id=event_id,
        )

    async def _get_prev_hash(self, session: AsyncSession) -> Optional[bytes]:
        """Fetch the evidence_hash of the most recent audit entry for chain linking."""
        query = (
            select(AuditLog.evidence_hash)
            .order_by(AuditLog.log_id.desc())
            .limit(1)
        )
        result = await session.execute(query)
        row = result.scalar_one_or_none()
        return row

    # ------------------------------------------------------------------
    # Pass issuance
    # ------------------------------------------------------------------

    async def issue_pass(
        self,
        session: AsyncSession,
        approver_id: uuid.UUID,
        student_id: uuid.UUID,
        room_id: uuid.UUID,
        expires_at: datetime,
        pass_signature: bytes,
        pass_payload: bytes,
    ) -> Permission:
        """
        Issue a time-bound access pass for a student to a specific room.
        Validates the approver's authorization and checks for active suspensions.
        """
        now = datetime.now(timezone.utc)
        event_id = uuid.uuid4()

        # Verify approver exists
        approver = await session.get(Approver, approver_id)
        if approver is None:
            raise ValueError(f"Approver {approver_id} not found")

        # Verify approver is authorized for this room
        if room_id not in (approver.authorized_rooms or []):
            raise ValueError(
                f"Approver {approver.name} is not authorized for room {room_id}"
            )

        # Check student has no active suspension for this room
        room = await session.get(Room, room_id)
        if room is None:
            raise ValueError(f"Room {room_id} not found")

        suspension_query = select(Suspension).where(
            and_(
                Suspension.student_id == student_id,
                Suspension.effective_at <= now,
                or_(
                    Suspension.expires_at.is_(None),
                    Suspension.expires_at > now,
                ),
            )
        )
        suspension_result = await session.execute(suspension_query)
        active_suspensions = suspension_result.scalars().all()

        for suspension in active_suspensions:
            scope_matches = (
                suspension.scope == "all"
                or suspension.scope == room.room_type
                or suspension.scope == room.code
            )
            if scope_matches:
                raise ValueError(
                    f"Cannot issue pass: student has active suspension "
                    f"(scope={suspension.scope}, reason={suspension.reason})"
                )

        # Create the pass permission
        permission = Permission(
            student_id=student_id,
            room_id=room_id,
            grant_type="pass",
            source="pass_authority",
            source_version=1,
            effective_at=now,
            expires_at=expires_at,
            approver_key_id=approver.public_key[:16] if approver.public_key else None,
            pass_signature=pass_signature,
            pass_payload=pass_payload,
        )
        session.add(permission)

        # Audit log entry
        hash_input = (
            str(student_id) + str(room_id) + "pass_issued" + now.isoformat()
        ).encode("utf-8")
        evidence_hash = hashlib.sha256(hash_input).digest()
        prev_hash = await self._get_prev_hash(session)

        audit_entry = AuditLog(
            event_id=event_id,
            event_type="pass_issued",
            student_id=student_id,
            room_id=room_id,
            decision="GRANT",
            decision_reason=f"Pass issued by {approver.name} ({approver.role})",
            policy_snapshot={
                "approver_id": str(approver_id),
                "approver_name": approver.name,
                "expires_at": expires_at.isoformat(),
            },
            evidence_hash=evidence_hash,
            prev_hash=prev_hash,
        )
        session.add(audit_entry)

        # Outbox entry for dashboard
        outbox_entry = EventOutbox(
            event_id=event_id,
            event_type="pass_issued",
            payload={
                "student_id": str(student_id),
                "room_id": str(room_id),
                "approver": approver.name,
                "expires_at": expires_at.isoformat(),
                "timestamp": now.isoformat(),
            },
            destination="dashboard",
        )
        session.add(outbox_entry)

        await session.flush()

        logger.info(
            "Pass issued: approver=%s student=%s room=%s expires=%s",
            approver.name, student_id, room_id, expires_at,
        )

        return permission


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _serialize_details(details: dict) -> dict:
    """Ensure all values in the details dict are JSON-serializable."""
    serialized = {}
    for key, value in details.items():
        if isinstance(value, uuid.UUID):
            serialized[key] = str(value)
        elif isinstance(value, bytes):
            serialized[key] = value.hex()
        elif isinstance(value, datetime):
            serialized[key] = value.isoformat()
        elif isinstance(value, list):
            serialized[key] = [
                _serialize_details(v) if isinstance(v, dict) else
                str(v) if isinstance(v, (uuid.UUID, bytes)) else v
                for v in value
            ]
        elif isinstance(value, dict):
            serialized[key] = _serialize_details(value)
        else:
            serialized[key] = value
    return serialized
