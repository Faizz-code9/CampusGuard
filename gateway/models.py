"""
models.py — SQLAlchemy 2.0 ORM Models for BharatKey CampusGuard
=================================================================
Defines the complete database schema using modern SQLAlchemy 2.0 patterns
with DeclarativeBase, Mapped[], and mapped_column(). Designed for async
operation with asyncpg.

Tables:
  students     — Enrolled student identities + FIDO2 credentials
  rooms        — Physical rooms/labs with safety prerequisites
  permissions  — Access grants (booking, enrolled, pass, prerequisite_met)
  suspensions  — Overriding deny rules (scope-based)
  audit_log    — Tamper-evident chain of every access decision
  event_outbox — Transactional outbox for dashboard notifications
  approvers    — Authorized staff who can issue access passes
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import (
    ARRAY,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSON, UUID
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    relationship,
)


# ---------------------------------------------------------------------------
# Base class
# ---------------------------------------------------------------------------

class Base(DeclarativeBase):
    """Shared declarative base for all CampusGuard models."""
    pass


# ---------------------------------------------------------------------------
# Student — enrolled identities with optional FIDO2 credential binding
# ---------------------------------------------------------------------------

class Student(Base):
    __tablename__ = "students"

    student_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4,
    )
    enrolment_no: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False,
        comment="University-assigned enrolment number",
    )
    display_name: Mapped[str] = mapped_column(
        String(256), nullable=False,
    )

    # FIDO2 / CCID credential binding (nullable until token is registered)
    fido2_cred_id: Mapped[Optional[bytes]] = mapped_column(
        LargeBinary, nullable=True,
        comment="FIDO2 credential ID from BharatKey token registration",
    )
    public_key: Mapped[Optional[bytes]] = mapped_column(
        LargeBinary, nullable=True,
        comment="COSE public key (EC P-256) from FIDO2 registration",
    )

    # Source-version for conflict-free ingestion from the university register
    source: Mapped[str] = mapped_column(
        String(128), nullable=False,
        comment="Authority source (e.g. 'university_register')",
    )
    source_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1,
        comment="Monotonic version — reject updates with lower version",
    )

    effective_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        server_default=func.now(),
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
        comment="NULL means the enrolment does not expire",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        server_default=func.now(), onupdate=func.now(),
    )

    # Relationships
    permissions: Mapped[list["Permission"]] = relationship(
        back_populates="student", lazy="selectin",
    )
    suspensions: Mapped[list["Suspension"]] = relationship(
        back_populates="student", lazy="selectin",
    )

    def __repr__(self) -> str:
        return f"<Student {self.enrolment_no} ({self.display_name})>"


# ---------------------------------------------------------------------------
# Room — physical rooms with safety prerequisites and FIDO2 rpId binding
# ---------------------------------------------------------------------------

class Room(Base):
    __tablename__ = "rooms"

    room_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4,
    )
    code: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False,
        comment="Human-readable room code (e.g. 'CHEM-LAB-201')",
    )
    building: Mapped[str] = mapped_column(
        String(128), nullable=False,
    )
    floor_number: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True,
    )
    room_type: Mapped[str] = mapped_column(
        String(64), nullable=False,
        comment="Category: lecture_hall, laboratory, hostel, library, etc.",
    )

    # Each door reader is bound to a specific FIDO2 Relying Party ID
    fido2_rp_id: Mapped[str] = mapped_column(
        String(256), unique=True, nullable=False,
        comment="FIDO2 rpId that the reader uses for assertion verification",
    )

    # Safety prerequisites — list of prerequisite IDs the student must have
    safety_prerequisites: Mapped[Any] = mapped_column(
        JSON, nullable=False, server_default="[]",
        comment="JSON array of prerequisite identifiers (e.g. lab safety cert IDs)",
    )
    max_occupancy: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True,
    )

    source: Mapped[str] = mapped_column(
        String(128), nullable=False,
        comment="Authority source (e.g. 'lab_catalogue')",
    )
    source_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        server_default=func.now(),
    )

    # Relationships
    permissions: Mapped[list["Permission"]] = relationship(
        back_populates="room", lazy="selectin",
    )

    def __repr__(self) -> str:
        return f"<Room {self.code} ({self.room_type})>"


# ---------------------------------------------------------------------------
# Permission — access grants with multiple grant types
# ---------------------------------------------------------------------------

class Permission(Base):
    __tablename__ = "permissions"

    permission_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4,
    )
    student_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("students.student_id", ondelete="CASCADE"),
        nullable=False,
    )
    room_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("rooms.room_id", ondelete="CASCADE"),
        nullable=False,
    )

    grant_type: Mapped[str] = mapped_column(
        String(32), nullable=False,
        comment="One of: booking, enrolled, pass, prerequisite_met",
    )

    source: Mapped[str] = mapped_column(
        String(128), nullable=False,
    )
    source_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1,
    )

    effective_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        server_default=func.now(),
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    # For pass-type grants: approver signature and payload
    approver_key_id: Mapped[Optional[bytes]] = mapped_column(
        LargeBinary, nullable=True,
        comment="Key ID of the approver who signed the pass",
    )
    pass_signature: Mapped[Optional[bytes]] = mapped_column(
        LargeBinary, nullable=True,
    )
    pass_payload: Mapped[Optional[bytes]] = mapped_column(
        LargeBinary, nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        server_default=func.now(),
    )
    revoked_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    revoked_reason: Mapped[Optional[str]] = mapped_column(
        String(512), nullable=True,
    )

    # Relationships
    student: Mapped["Student"] = relationship(back_populates="permissions")
    room: Mapped["Room"] = relationship(back_populates="permissions")

    def __repr__(self) -> str:
        return (
            f"<Permission {self.grant_type} student={self.student_id} "
            f"room={self.room_id}>"
        )


# ---------------------------------------------------------------------------
# Suspension — overriding deny rules scoped by room, type, or all
# ---------------------------------------------------------------------------

class Suspension(Base):
    __tablename__ = "suspensions"

    suspension_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4,
    )
    student_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("students.student_id", ondelete="CASCADE"),
        nullable=False,
    )

    scope: Mapped[str] = mapped_column(
        String(128), nullable=False,
        comment="'all', a room_type (e.g. 'laboratory'), or a room code",
    )
    reason: Mapped[str] = mapped_column(
        Text, nullable=False,
    )
    authority: Mapped[str] = mapped_column(
        String(256), nullable=False,
        comment="Who issued the suspension (e.g. 'Dean of Students')",
    )

    source: Mapped[str] = mapped_column(
        String(128), nullable=False,
    )
    source_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1,
    )

    effective_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        server_default=func.now(),
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    # Hostel-specific: controller must acknowledge before full enforcement
    requires_controller_ack: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False,
    )
    controller_ack_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    controller_ack_by: Mapped[Optional[str]] = mapped_column(
        String(256), nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        server_default=func.now(),
    )

    # Relationships
    student: Mapped["Student"] = relationship(back_populates="suspensions")

    def __repr__(self) -> str:
        return f"<Suspension scope={self.scope} student={self.student_id}>"


# ---------------------------------------------------------------------------
# AuditLog — tamper-evident chain of every access decision
# ---------------------------------------------------------------------------

class AuditLog(Base):
    __tablename__ = "audit_log"

    log_id: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True,
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), unique=True, nullable=False, default=uuid.uuid4,
    )
    event_type: Mapped[str] = mapped_column(
        String(64), nullable=False,
        comment="access_decision, pass_issued, suspension_created, etc.",
    )

    student_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("students.student_id", ondelete="SET NULL"),
        nullable=True,
    )
    room_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("rooms.room_id", ondelete="SET NULL"),
        nullable=True,
    )

    decision: Mapped[Optional[str]] = mapped_column(
        String(16), nullable=True,
        comment="GRANT, DENY, or VERIFY",
    )
    decision_reason: Mapped[Optional[str]] = mapped_column(
        Text, nullable=True,
    )

    policy_snapshot: Mapped[Any] = mapped_column(
        JSON, nullable=True,
        comment="Snapshot of the policy state at decision time",
    )

    fido2_sign_count: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True,
    )
    fido2_flags: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True,
    )

    # Tamper-evident chain: SHA-256 hash of key fields
    evidence_hash: Mapped[bytes] = mapped_column(
        LargeBinary, nullable=False,
        comment="SHA-256 of (student_id + room_id + decision + timestamp)",
    )
    prev_hash: Mapped[Optional[bytes]] = mapped_column(
        LargeBinary, nullable=True,
        comment="Hash of the previous audit entry (chain link)",
    )

    reader_id: Mapped[Optional[str]] = mapped_column(
        String(128), nullable=True,
        comment="Physical door reader that initiated the request",
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        server_default=func.now(),
    )

    def __repr__(self) -> str:
        return f"<AuditLog {self.event_type} decision={self.decision}>"


# ---------------------------------------------------------------------------
# EventOutbox — transactional outbox for reliable dashboard notifications
# ---------------------------------------------------------------------------

class EventOutbox(Base):
    __tablename__ = "event_outbox"

    outbox_id: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True,
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), unique=True, nullable=False, default=uuid.uuid4,
    )
    event_type: Mapped[str] = mapped_column(
        String(64), nullable=False,
    )

    payload: Mapped[Any] = mapped_column(
        JSON, nullable=False,
        comment="Full event payload for delivery to the dashboard",
    )

    destination: Mapped[str] = mapped_column(
        String(64), nullable=False, default="dashboard",
    )

    delivered_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    retry_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0,
    )
    max_retries: Mapped[int] = mapped_column(
        Integer, nullable=False, default=5,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        server_default=func.now(),
    )

    def __repr__(self) -> str:
        return f"<EventOutbox {self.event_type} delivered={self.delivered_at is not None}>"


# ---------------------------------------------------------------------------
# Approver — authorized staff who can issue time-bound access passes
# ---------------------------------------------------------------------------

class Approver(Base):
    __tablename__ = "approvers"

    approver_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4,
    )
    name: Mapped[str] = mapped_column(
        String(256), nullable=False,
    )
    role: Mapped[str] = mapped_column(
        String(128), nullable=False,
        comment="e.g. 'lab_supervisor', 'warden', 'dean'",
    )
    public_key: Mapped[bytes] = mapped_column(
        LargeBinary, nullable=False,
        comment="Public key used to verify pass signatures",
    )

    # Which rooms this approver is authorized to issue passes for
    authorized_rooms: Mapped[Any] = mapped_column(
        ARRAY(UUID(as_uuid=True)), nullable=False,
        comment="Array of room_ids this approver can issue passes for",
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        server_default=func.now(),
    )

    def __repr__(self) -> str:
        return f"<Approver {self.name} ({self.role})>"


# ---------------------------------------------------------------------------
# Engine & Session Factory
# ---------------------------------------------------------------------------

_engine = None
_session_factory = None


def get_async_engine():
    """
    Returns a singleton async engine. Reads DATABASE_URL from environment.
    Falls back to a local PostgreSQL instance for development.
    """
    global _engine
    if _engine is None:
        database_url = os.environ.get(
            "DATABASE_URL",
            "postgresql+asyncpg://campusguard:campusguard@localhost:5432/campusguard",
        )
        _engine = create_async_engine(
            database_url,
            echo=False,
            pool_size=10,
            max_overflow=20,
            pool_pre_ping=True,
        )
    return _engine


def get_async_session() -> async_sessionmaker[AsyncSession]:
    """
    Returns a singleton async session factory bound to the async engine.
    Usage:
        async with get_async_session()() as session:
            ...
    """
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            bind=get_async_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
        )
    return _session_factory
