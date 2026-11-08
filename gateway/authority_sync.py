"""
authority_sync.py — Authority Source Synchronization
=====================================================
Ingests updates from authoritative sources (university register,
examination office, lab catalogue, suspension authority) with
source-version conflict detection.

Source-version check: If new_version <= current_version for the same
entity and source, the update is rejected as stale. This prevents a
delayed message from overwriting a newer state.

Team: StrawHat Pirates | eMudhra Hackathon 2026
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .models import AuditLog, EventOutbox, Permission, Student, Suspension

logger = logging.getLogger("campusguard.authority_sync")


async def sync_student(session: AsyncSession, data: Dict[str, Any]) -> bool:
    """
    Upsert student record with source_version monotonicity enforcement.
    """
    student_id = uuid.UUID(str(data["student_id"]))
    new_version = int(data.get("source_version", 1))

    stmt = select(Student).where(Student.student_id == student_id)
    res = await session.execute(stmt)
    existing = res.scalar_one_or_none()

    now = datetime.now(timezone.utc)

    if existing is not None:
        if new_version <= existing.source_version:
            logger.warning(
                "Stale student update ignored for %s (current: %d, received: %d)",
                student_id,
                existing.source_version,
                new_version,
            )
            return False

        existing.enrolment_no = data.get("enrolment_no", existing.enrolment_no)
        existing.display_name = data.get("display_name", existing.display_name)
        if "public_key" in data and data["public_key"] is not None:
            existing.public_key = bytes.fromhex(data["public_key"]) if isinstance(data["public_key"], str) else data["public_key"]
        existing.source = data.get("source", existing.source)
        existing.source_version = new_version
        if "expires_at" in data:
            existing.expires_at = data["expires_at"]
        existing.updated_at = now
    else:
        pub_key = data.get("public_key")
        if pub_key and isinstance(pub_key, str):
            pub_key = bytes.fromhex(pub_key)
        elif pub_key is None:
            pub_key = b"\x00" * 64

        student = Student(
            student_id=student_id,
            enrolment_no=data["enrolment_no"],
            display_name=data.get("display_name", data["enrolment_no"]),
            public_key=pub_key,
            source=data.get("source", "university_register"),
            source_version=new_version,
            effective_at=data.get("effective_at", now),
            expires_at=data.get("expires_at"),
            created_at=now,
            updated_at=now,
        )
        session.add(student)

    event_id = uuid.uuid4()
    audit = AuditLog(
        event_id=event_id,
        event_type="student_synced",
        student_id=student_id,
        decision="SYNC",
        decision_reason=f"Student synced from {data.get('source', 'university_register')} v{new_version}",
        evidence_hash=uuid.uuid4().bytes + uuid.uuid4().bytes,
        created_at=now,
    )
    outbox = EventOutbox(
        event_id=event_id,
        event_type="student_synced",
        payload={"student_id": str(student_id), "source_version": new_version},
        destination="dashboard",
        created_at=now,
    )
    session.add(audit)
    session.add(outbox)
    await session.flush()
    return True


async def sync_permission(session: AsyncSession, data: Dict[str, Any]) -> bool:
    """
    Insert or update permission with source_version monotonicity enforcement.
    """
    perm_id = uuid.UUID(str(data["permission_id"])) if "permission_id" in data else uuid.uuid4()
    student_id = uuid.UUID(str(data["student_id"]))
    room_id = uuid.UUID(str(data["room_id"]))
    new_version = int(data.get("source_version", 1))

    stmt = select(Permission).where(Permission.permission_id == perm_id)
    res = await session.execute(stmt)
    existing = res.scalar_one_or_none()

    now = datetime.now(timezone.utc)

    if existing is not None:
        if new_version <= existing.source_version:
            logger.warning(
                "Stale permission update ignored for %s (current: %d, received: %d)",
                perm_id,
                existing.source_version,
                new_version,
            )
            return False

        existing.grant_type = data.get("grant_type", existing.grant_type)
        existing.source = data.get("source", existing.source)
        existing.source_version = new_version
        existing.effective_at = data.get("effective_at", existing.effective_at)
        existing.expires_at = data.get("expires_at", existing.expires_at)
        if "revoked_at" in data:
            existing.revoked_at = data["revoked_at"]
            existing.revoked_reason = data.get("revoked_reason")
    else:
        perm = Permission(
            permission_id=perm_id,
            student_id=student_id,
            room_id=room_id,
            grant_type=data["grant_type"],
            source=data.get("source", "authority"),
            source_version=new_version,
            effective_at=data.get("effective_at", now),
            expires_at=data.get("expires_at"),
            created_at=now,
        )
        session.add(perm)

    event_id = uuid.uuid4()
    audit = AuditLog(
        event_id=event_id,
        event_type="permission_granted",
        student_id=student_id,
        room_id=room_id,
        decision="GRANT_PERM",
        decision_reason=f"Permission {data.get('grant_type')} synced from {data.get('source')} v{new_version}",
        evidence_hash=uuid.uuid4().bytes + uuid.uuid4().bytes,
        created_at=now,
    )
    outbox = EventOutbox(
        event_id=event_id,
        event_type="permission_granted",
        payload={
            "permission_id": str(perm_id),
            "student_id": str(student_id),
            "room_id": str(room_id),
            "grant_type": data.get("grant_type"),
        },
        destination="dashboard",
        created_at=now,
    )
    session.add(audit)
    session.add(outbox)
    await session.flush()
    return True


async def sync_suspension(session: AsyncSession, data: Dict[str, Any]) -> bool:
    """
    Insert or update suspension with source_version monotonicity enforcement.
    """
    susp_id = uuid.UUID(str(data["suspension_id"])) if "suspension_id" in data else uuid.uuid4()
    student_id = uuid.UUID(str(data["student_id"]))
    new_version = int(data.get("source_version", 1))

    stmt = select(Suspension).where(Suspension.suspension_id == susp_id)
    res = await session.execute(stmt)
    existing = res.scalar_one_or_none()

    now = datetime.now(timezone.utc)

    if existing is not None:
        if new_version <= existing.source_version:
            logger.warning(
                "Stale suspension update ignored for %s (current: %d, received: %d)",
                susp_id,
                existing.source_version,
                new_version,
            )
            return False

        existing.scope = data.get("scope", existing.scope)
        existing.reason = data.get("reason", existing.reason)
        existing.authority = data.get("authority", existing.authority)
        existing.source = data.get("source", existing.source)
        existing.source_version = new_version
        existing.effective_at = data.get("effective_at", existing.effective_at)
        existing.expires_at = data.get("expires_at", existing.expires_at)
        existing.requires_controller_ack = data.get("requires_controller_ack", existing.requires_controller_ack)
    else:
        susp = Suspension(
            suspension_id=susp_id,
            student_id=student_id,
            scope=data["scope"],
            reason=data["reason"],
            authority=data.get("authority", "disciplinary_committee"),
            source=data.get("source", "suspension_authority"),
            source_version=new_version,
            effective_at=data.get("effective_at", now),
            expires_at=data.get("expires_at"),
            requires_controller_ack=data.get("requires_controller_ack", False),
            created_at=now,
        )
        session.add(susp)

    event_id = uuid.uuid4()
    audit = AuditLog(
        event_id=event_id,
        event_type="suspension_created",
        student_id=student_id,
        decision="DENY_RULE",
        decision_reason=f"Suspension {data['scope']} applied: {data['reason']}",
        evidence_hash=uuid.uuid4().bytes + uuid.uuid4().bytes,
        created_at=now,
    )
    outbox = EventOutbox(
        event_id=event_id,
        event_type="suspension_created",
        payload={
            "suspension_id": str(susp_id),
            "student_id": str(student_id),
            "scope": data["scope"],
            "reason": data["reason"],
            "requires_controller_ack": data.get("requires_controller_ack", False),
        },
        destination="dashboard",
        created_at=now,
    )
    session.add(audit)
    session.add(outbox)
    await session.flush()
    return True
