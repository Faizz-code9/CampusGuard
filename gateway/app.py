"""
app.py — BharatKey CampusGuard Gateway API
============================================
FastAPI application serving:
- Door reader access verification endpoints
- Pass issuance & suspension management
- Real-time audit logs & WebSocket event streaming
- Web dashboard static assets

Team: StrawHat Pirates | eMudhra Hackathon 2026
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Query,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import (
    Approver,
    AuditLog,
    EventOutbox,
    Permission,
    Room,
    Student,
    Suspension,
    get_async_engine,
    get_async_session,
)
from .outbox_worker import run_outbox_loop
from .pdp import AccessRequest, PolicyDecisionPoint

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("campusguard.app")


# ---------------------------------------------------------------------------
# WebSocket Connection Manager
# ---------------------------------------------------------------------------

class ConnectionManager:
    def __init__(self) -> None:
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info("WebSocket connected (%d total)", len(self.active_connections))

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info("WebSocket disconnected (%d remaining)", len(self.active_connections))

    async def broadcast(self, message: dict) -> None:
        disconnected = []
        for connection in self.active_connections:
            try:
                await connection.send_text(json.dumps(message))
            except Exception:
                disconnected.append(connection)
        for dead in disconnected:
            self.disconnect(dead)


ws_manager = ConnectionManager()
pdp = PolicyDecisionPoint()


# ---------------------------------------------------------------------------
# Application Lifespan
# ---------------------------------------------------------------------------

outbox_task: Optional[asyncio.Task] = None
stop_outbox = asyncio.Event()

@asynccontextmanager
async def lifespan(app: FastAPI):
    global outbox_task
    logger.info("Starting CampusGuard Gateway service...")
    session_factory = get_async_session()

    # Start outbox background worker
    outbox_task = asyncio.create_task(
        run_outbox_loop(
            session_factory=session_factory,
            broadcast_fn=ws_manager.broadcast,
            poll_interval=1.0,
            stop_event=stop_outbox,
        )
    )
    yield
    logger.info("Shutting down CampusGuard Gateway...")
    stop_outbox.set()
    if outbox_task:
        outbox_task.cancel()
        try:
            await outbox_task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="BharatKey CampusGuard Gateway",
    version="1.0.0",
    description="Policy-Driven Hardware-Anchored Access Control Gateway for India",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Request / Response Schemas
# ---------------------------------------------------------------------------

class VerifyAccessRequest(BaseModel):
    student_id: uuid.UUID
    room_id: uuid.UUID
    fido2_sign_count: int = 1
    fido2_flags: int = 0x05  # Bit 0: UP, Bit 2: UV
    fido2_assertion: Optional[str] = None  # Hex string if available
    reader_id: str = "reader-main-entrance"
    timestamp: Optional[datetime] = None


class VerifyAccessResponse(BaseModel):
    decision: str
    reason: str
    event_id: uuid.UUID
    timestamp: datetime
    details: Dict[str, Any] = Field(default_factory=dict)


class IssuePassRequest(BaseModel):
    approver_id: uuid.UUID
    student_id: uuid.UUID
    room_id: uuid.UUID
    expires_at: datetime
    pass_signature: str  # Hex string
    pass_payload: str  # Hex string


class CreateSuspensionRequest(BaseModel):
    student_id: uuid.UUID
    scope: str
    reason: str
    authority: str
    source_version: int = 1
    effective_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    requires_controller_ack: bool = False


class AcknowledgeSuspensionRequest(BaseModel):
    acknowledged_by: str


# ---------------------------------------------------------------------------
# DB Dependency
# ---------------------------------------------------------------------------

async def get_db():
    session_maker = get_async_session()
    async with session_maker() as session:
        try:
            yield session
        finally:
            await session.close()


# ---------------------------------------------------------------------------
# API Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "BharatKey CampusGuard Gateway",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/access/verify", response_model=VerifyAccessResponse)
async def verify_access(
    req: VerifyAccessRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Main access verification endpoint called by door readers upon token presentation.
    Evaluates:
      1. Hardware user presence / biometric verification
      2. Identity active state
      3. Overriding active suspensions
      4. Bookings, enrollments, passes, prerequisites
      5. Emits atomic audit log + transactional outbox event
    """
    now = req.timestamp or datetime.now(timezone.utc)
    raw_assertion = bytes.fromhex(req.fido2_assertion) if req.fido2_assertion else None

    pdp_req = AccessRequest(
        student_id=req.student_id,
        room_id=req.room_id,
        fido2_assertion=raw_assertion,
        fido2_sign_count=req.fido2_sign_count,
        fido2_flags=req.fido2_flags,
        reader_id=req.reader_id,
        timestamp=now,
    )

    try:
        decision = await pdp.evaluate_access(db, pdp_req)
        await db.commit()
    except Exception as e:
        await db.rollback()
        logger.exception("Error during PDP evaluation: %s", e)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"PDP error: {str(e)}",
        )

    return VerifyAccessResponse(
        decision=decision.decision,
        reason=decision.reason,
        event_id=decision.event_id,
        timestamp=now,
        details=decision.details,
    )


@app.post("/api/pass/issue")
async def issue_access_pass(
    req: IssuePassRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Issue an approver-signed, time-bound, room-specific access pass.
    """
    try:
        sig_bytes = bytes.fromhex(req.pass_signature)
        payload_bytes = bytes.fromhex(req.pass_payload)

        perm = await pdp.issue_pass(
            session=db,
            approver_id=req.approver_id,
            student_id=req.student_id,
            room_id=req.room_id,
            expires_at=req.expires_at,
            pass_signature=sig_bytes,
            pass_payload=payload_bytes,
        )
        await db.commit()
        return {
            "status": "issued",
            "permission_id": str(perm.permission_id),
            "student_id": str(perm.student_id),
            "room_id": str(perm.room_id),
            "expires_at": perm.expires_at.isoformat() if perm.expires_at else None,
        }
    except ValueError as ve:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))
    except Exception as e:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e))


@app.post("/api/suspension/create")
async def create_suspension(
    req: CreateSuspensionRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Create a scoped access denial rule.
    """
    now = datetime.now(timezone.utc)
    effective = req.effective_at or now

    susp = Suspension(
        suspension_id=uuid.uuid4(),
        student_id=req.student_id,
        scope=req.scope,
        reason=req.reason,
        authority=req.authority,
        source="suspension_authority",
        source_version=req.source_version,
        effective_at=effective,
        expires_at=req.expires_at,
        requires_controller_ack=req.requires_controller_ack,
        created_at=now,
    )
    db.add(susp)

    # Audit & outbox
    event_id = uuid.uuid4()
    audit = AuditLog(
        event_id=event_id,
        event_type="suspension_created",
        student_id=req.student_id,
        decision="DENY_RULE",
        decision_reason=f"Suspension created: {req.reason}",
        evidence_hash=uuid.uuid4().bytes + uuid.uuid4().bytes,
        created_at=now,
    )
    outbox = EventOutbox(
        event_id=event_id,
        event_type="suspension_created",
        payload={
            "suspension_id": str(susp.suspension_id),
            "student_id": str(susp.student_id),
            "scope": susp.scope,
            "reason": susp.reason,
            "requires_controller_ack": susp.requires_controller_ack,
        },
        destination="dashboard",
        created_at=now,
    )
    db.add(audit)
    db.add(outbox)

    await db.commit()
    return {
        "status": "created",
        "suspension_id": str(susp.suspension_id),
        "scope": susp.scope,
        "student_id": str(susp.student_id),
    }


@app.post("/api/suspension/{suspension_id}/acknowledge")
async def acknowledge_suspension(
    suspension_id: uuid.UUID,
    req: AcknowledgeSuspensionRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Hostel controller acknowledges revocation without obstructing emergency exit.
    """
    susp = await db.get(Suspension, suspension_id)
    if not susp:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Suspension not found")

    now = datetime.now(timezone.utc)
    susp.controller_ack_at = now
    susp.controller_ack_by = req.acknowledged_by

    event_id = uuid.uuid4()
    outbox = EventOutbox(
        event_id=event_id,
        event_type="suspension_acknowledged",
        payload={
            "suspension_id": str(suspension_id),
            "acknowledged_by": req.acknowledged_by,
            "acknowledged_at": now.isoformat(),
        },
        destination="dashboard",
        created_at=now,
    )
    db.add(outbox)
    await db.commit()
    return {
        "status": "acknowledged",
        "suspension_id": str(suspension_id),
        "acknowledged_by": req.acknowledged_by,
        "acknowledged_at": now.isoformat(),
    }


@app.get("/api/audit/log")
async def get_audit_log(
    limit: int = Query(50, ge=1, le=200),
    student_id: Optional[uuid.UUID] = None,
    room_id: Optional[uuid.UUID] = None,
    db: AsyncSession = Depends(get_db),
):
    stmt = select(AuditLog)
    if student_id:
        stmt = stmt.where(AuditLog.student_id == student_id)
    if room_id:
        stmt = stmt.where(AuditLog.room_id == room_id)
    stmt = stmt.order_by(AuditLog.created_at.desc()).limit(limit)

    res = await db.execute(stmt)
    logs = res.scalars().all()

    return [
        {
            "log_id": log.log_id,
            "event_id": str(log.event_id),
            "event_type": log.event_type,
            "student_id": str(log.student_id) if log.student_id else None,
            "room_id": str(log.room_id) if log.room_id else None,
            "decision": log.decision,
            "decision_reason": log.decision_reason,
            "evidence_hash": log.evidence_hash.hex() if log.evidence_hash else None,
            "reader_id": log.reader_id,
            "created_at": log.created_at.isoformat() if log.created_at else None,
        }
        for log in logs
    ]


@app.get("/api/dashboard/status")
async def get_dashboard_status(db: AsyncSession = Depends(get_db)):
    """
    Summary counts and metrics for the dashboard.
    """
    total_students = await db.scalar(select(func.count(Student.student_id)))
    active_students = await db.scalar(
        select(func.count(Student.student_id)).where(
            (Student.expires_at.is_(None)) | (Student.expires_at > func.now())
        )
    )
    total_rooms = await db.scalar(select(func.count(Room.room_id)))
    active_suspensions = await db.scalar(
        select(func.count(Suspension.suspension_id)).where(
            (Suspension.expires_at.is_(None)) | (Suspension.expires_at > func.now())
        )
    )
    total_grants = await db.scalar(
        select(func.count(AuditLog.log_id)).where(AuditLog.decision == "GRANT")
    )
    total_denials = await db.scalar(
        select(func.count(AuditLog.log_id)).where(AuditLog.decision == "DENY")
    )
    total_verifies = await db.scalar(
        select(func.count(AuditLog.log_id)).where(AuditLog.decision == "VERIFY")
    )

    return {
        "total_students": total_students or 0,
        "active_students": active_students or 0,
        "total_rooms": total_rooms or 0,
        "active_suspensions": active_suspensions or 0,
        "total_grants": total_grants or 0,
        "total_denials": total_denials or 0,
        "total_verifies": total_verifies or 0,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/students")
async def list_students(db: AsyncSession = Depends(get_db)):
    stmt = select(Student).order_by(Student.enrolment_no.asc())
    res = await db.execute(stmt)
    students = res.scalars().all()
    return [
        {
            "student_id": str(s.student_id),
            "enrolment_no": s.enrolment_no,
            "display_name": s.display_name,
            "source": s.source,
            "source_version": s.source_version,
            "is_active": s.expires_at is None or s.expires_at > datetime.now(timezone.utc),
        }
        for s in students
    ]


@app.get("/api/rooms")
async def list_rooms(db: AsyncSession = Depends(get_db)):
    stmt = select(Room).order_by(Room.code.asc())
    res = await db.execute(stmt)
    rooms = res.scalars().all()
    return [
        {
            "room_id": str(r.room_id),
            "code": r.code,
            "building": r.building,
            "room_type": r.room_type,
            "fido2_rp_id": r.fido2_rp_id,
            "safety_prerequisites": r.safety_prerequisites,
        }
        for r in rooms
    ]


@app.get("/api/permissions")
async def list_permissions(
    student_id: Optional[uuid.UUID] = None,
    room_id: Optional[uuid.UUID] = None,
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Permission).where(Permission.revoked_at.is_(None))
    if student_id:
        stmt = stmt.where(Permission.student_id == student_id)
    if room_id:
        stmt = stmt.where(Permission.room_id == room_id)
    res = await db.execute(stmt)
    perms = res.scalars().all()
    return [
        {
            "permission_id": str(p.permission_id),
            "student_id": str(p.student_id),
            "room_id": str(p.room_id),
            "grant_type": p.grant_type,
            "source": p.source,
            "effective_at": p.effective_at.isoformat(),
            "expires_at": p.expires_at.isoformat() if p.expires_at else None,
        }
        for p in perms
    ]


@app.get("/api/suspensions")
async def list_suspensions(db: AsyncSession = Depends(get_db)):
    stmt = (
        select(Suspension)
        .where((Suspension.expires_at.is_(None)) | (Suspension.expires_at > func.now()))
        .order_by(Suspension.created_at.desc())
    )
    res = await db.execute(stmt)
    susps = res.scalars().all()
    return [
        {
            "suspension_id": str(s.suspension_id),
            "student_id": str(s.student_id),
            "scope": s.scope,
            "reason": s.reason,
            "authority": s.authority,
            "effective_at": s.effective_at.isoformat(),
            "expires_at": s.expires_at.isoformat() if s.expires_at else None,
            "requires_controller_ack": s.requires_controller_ack,
            "controller_ack_at": s.controller_ack_at.isoformat() if s.controller_ack_at else None,
            "controller_ack_by": s.controller_ack_by,
        }
        for s in susps
    ]


# ---------------------------------------------------------------------------
# WebSocket Endpoint
# ---------------------------------------------------------------------------

@app.websocket("/ws/events")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        # Send initial ping/connection event
        await websocket.send_text(
            json.dumps(
                {
                    "event_type": "connected",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "message": "Connected to BharatKey CampusGuard event stream",
                }
            )
        )
        while True:
            # Keepalive listener
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text(json.dumps({"event_type": "pong"}))
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)


# ---------------------------------------------------------------------------
# Serve Dashboard Frontend
# ---------------------------------------------------------------------------

dashboard_dir = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "dashboard")
)

if os.path.isdir(dashboard_dir):
    app.mount("/static", StaticFiles(directory=dashboard_dir), name="static")

    @app.get("/")
    async def serve_dashboard():
        index_file = os.path.join(dashboard_dir, "index.html")
        if os.path.isfile(index_file):
            return FileResponse(index_file)
        return HTMLResponse("<h1>BharatKey CampusGuard API is running.</h1><p>Dashboard not found.</p>")
