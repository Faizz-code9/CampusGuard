#!/usr/bin/env python3
"""
seed_data.py — Populate CampusGuard with synthetic demo data.

Team: StrawHat Pirates | eMudhra Hackathon 2026

Connects to PostgreSQL and seeds realistic demo data for the BharatKey
CampusGuard policy-driven campus access gateway. Uses deterministic UUIDs
so that the gateway service and integration tests can reference entities
by known IDs.
"""

import os
import sys
import uuid
import json
from datetime import datetime, timedelta, timezone

import psycopg2
from psycopg2.extras import execute_values

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://campusguard:bharatkey2026@localhost:5432/campusguard",
)

# ---------------------------------------------------------------------------
# Deterministic UUIDs — hardcoded so gateway and tests can reference them
# ---------------------------------------------------------------------------

# Students
STUDENT_AARAV   = uuid.UUID("a0000001-0001-4000-8000-000000000001")
STUDENT_PRIYA   = uuid.UUID("a0000001-0002-4000-8000-000000000002")
STUDENT_VIKRAM  = uuid.UUID("a0000001-0003-4000-8000-000000000003")
STUDENT_NEHA    = uuid.UUID("a0000001-0004-4000-8000-000000000004")
STUDENT_ROHAN   = uuid.UUID("a0000001-0005-4000-8000-000000000005")

# Rooms
ROOM_CHEM_LAB   = uuid.UUID("b0000002-0001-4000-8000-000000000001")
ROOM_PHY_LAB    = uuid.UUID("b0000002-0002-4000-8000-000000000002")
ROOM_LH_301     = uuid.UUID("b0000002-0003-4000-8000-000000000003")
ROOM_EXAM_HALL  = uuid.UUID("b0000002-0004-4000-8000-000000000004")
ROOM_HOSTEL_B   = uuid.UUID("b0000002-0005-4000-8000-000000000005")
ROOM_LIBRARY    = uuid.UUID("b0000002-0006-4000-8000-000000000006")

# Approvers
APPROVER_ANANYA = uuid.UUID("c0000003-0001-4000-8000-000000000001")
APPROVER_RAJESH = uuid.UUID("c0000003-0002-4000-8000-000000000002")

# Permissions (deterministic for easy test references)
PERM_AARAV_LH      = uuid.UUID("d0000004-0001-4000-8000-000000000001")
PERM_AARAV_EXAM    = uuid.UUID("d0000004-0002-4000-8000-000000000002")
PERM_AARAV_CHEM    = uuid.UUID("d0000004-0003-4000-8000-000000000003")
PERM_PRIYA_LH      = uuid.UUID("d0000004-0004-4000-8000-000000000004")
PERM_PRIYA_HOSTEL  = uuid.UUID("d0000004-0005-4000-8000-000000000005")
PERM_PRIYA_PHY     = uuid.UUID("d0000004-0006-4000-8000-000000000006")
PERM_VIKRAM_LH     = uuid.UUID("d0000004-0007-4000-8000-000000000007")
PERM_NEHA_LH       = uuid.UUID("d0000004-0008-4000-8000-000000000008")
PERM_NEHA_CHEM     = uuid.UUID("d0000004-0009-4000-8000-000000000009")

# Suspensions
SUSP_VIKRAM_LAB    = uuid.UUID("e0000005-0001-4000-8000-000000000001")
SUSP_PRIYA_HOSTEL  = uuid.UUID("e0000005-0002-4000-8000-000000000002")


def _fake_pubkey() -> bytes:
    """Generate a deterministic-length 64-byte fake ECDSA P-256 public key.

    In production, this comes from BharatKey MakeCredential.
    For demo seeding we use random bytes.
    """
    return os.urandom(64)


def _fake_cred_id() -> bytes:
    """Generate a fake FIDO2 credential ID (variable length, typically 32-64 bytes)."""
    return os.urandom(32)


def seed_students(cur) -> None:
    """Seed five student records with varying lifecycle states."""
    print("  → Seeding students...", end=" ")

    now = datetime.now(timezone.utc)
    # Rohan graduated 6 months ago
    rohan_expired = now - timedelta(days=180)

    students = [
        (
            STUDENT_AARAV, "PES1UG22CS001", "Aarav Sharma",
            _fake_cred_id(), _fake_pubkey(),
            "university_register", 1, now, None, now, now,
        ),
        (
            STUDENT_PRIYA, "PES1UG22CS042", "Priya Patel",
            _fake_cred_id(), _fake_pubkey(),
            "university_register", 1, now, None, now, now,
        ),
        (
            STUDENT_VIKRAM, "PES1UG22EC015", "Vikram Singh",
            _fake_cred_id(), _fake_pubkey(),
            "university_register", 1, now, None, now, now,
        ),
        (
            STUDENT_NEHA, "PES1UG22ME008", "Neha Gupta",
            _fake_cred_id(), _fake_pubkey(),
            "university_register", 1, now, None, now, now,
        ),
        (
            STUDENT_ROHAN, "PES1UG22CS099", "Rohan Das",
            _fake_cred_id(), _fake_pubkey(),
            "university_register", 1,
            now - timedelta(days=365 * 4),  # enrolled 4 years ago
            rohan_expired,                  # expired (graduated)
            now - timedelta(days=365 * 4), now,
        ),
    ]

    cur.executemany(
        """
        INSERT INTO students (
            student_id, enrolment_no, display_name,
            fido2_cred_id, public_key,
            source, source_version, effective_at, expires_at,
            created_at, updated_at
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (student_id) DO NOTHING
        """,
        students,
    )
    print(f"{len(students)} rows")


def seed_rooms(cur) -> None:
    """Seed six campus rooms/resources with varying types and prerequisites."""
    print("  → Seeding rooms...", end=" ")

    rooms = [
        (
            ROOM_CHEM_LAB, "CHEM-LAB-201", "Science Block", 2,
            "laboratory", "chem-lab-201.campus.edu",
            json.dumps(["chemistry_safety_cert"]), 30,
            "facilities_catalogue", 1,
        ),
        (
            ROOM_PHY_LAB, "PHY-LAB-102", "Science Block", 1,
            "laboratory", "phy-lab-102.campus.edu",
            json.dumps(["physics_safety_cert"]), 25,
            "facilities_catalogue", 1,
        ),
        (
            ROOM_LH_301, "LH-301", "Academic Block", 3,
            "lecture_hall", "lh-301.campus.edu",
            json.dumps([]), 120,
            "facilities_catalogue", 1,
        ),
        (
            ROOM_EXAM_HALL, "EXAM-HALL-A", "Exam Block", 1,
            "exam_hall", "exam-hall-a.campus.edu",
            json.dumps([]), 200,
            "facilities_catalogue", 1,
        ),
        (
            ROOM_HOSTEL_B, "HOSTEL-B-204", "Hostel B", 2,
            "hostel", "hostel-b-204.campus.edu",
            json.dumps([]), 2,
            "facilities_catalogue", 1,
        ),
        (
            ROOM_LIBRARY, "LIBRARY-MAIN", "Library Block", 1,
            "library", "library-main.campus.edu",
            json.dumps([]), 300,
            "facilities_catalogue", 1,
        ),
    ]

    cur.executemany(
        """
        INSERT INTO rooms (
            room_id, code, building, floor_number,
            room_type, fido2_rp_id,
            safety_prerequisites, max_occupancy,
            source, source_version
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (room_id) DO NOTHING
        """,
        rooms,
    )
    print(f"{len(rooms)} rows")


def seed_permissions(cur) -> None:
    """Seed access permissions for students — various grant types."""
    print("  → Seeding permissions...", end=" ")

    now = datetime.now(timezone.utc)
    today_2pm = now.replace(hour=14, minute=0, second=0, microsecond=0)
    today_5pm = now.replace(hour=17, minute=0, second=0, microsecond=0)
    tomorrow_9am = (now + timedelta(days=1)).replace(
        hour=9, minute=0, second=0, microsecond=0
    )
    tomorrow_5pm = (now + timedelta(days=1)).replace(
        hour=17, minute=0, second=0, microsecond=0
    )

    permissions = [
        # Aarav: enrolled in LH-301
        (
            PERM_AARAV_LH, STUDENT_AARAV, ROOM_LH_301,
            "enrolled", "examination_office", 1,
            now - timedelta(days=30), None,  # effective since enrollment, no expiry
            None, None, None,                # no pass fields
            None, None,                      # not revoked
        ),
        # Aarav: booking for EXAM-HALL-A (today 2pm-5pm)
        (
            PERM_AARAV_EXAM, STUDENT_AARAV, ROOM_EXAM_HALL,
            "booking", "examination_office", 1,
            today_2pm, today_5pm,
            None, None, None,
            None, None,
        ),
        # Aarav: prerequisite_met for CHEM-LAB-201
        (
            PERM_AARAV_CHEM, STUDENT_AARAV, ROOM_CHEM_LAB,
            "prerequisite_met", "lab_catalogue", 1,
            now - timedelta(days=15), None,
            None, None, None,
            None, None,
        ),
        # Priya: enrolled in LH-301
        (
            PERM_PRIYA_LH, STUDENT_PRIYA, ROOM_LH_301,
            "enrolled", "examination_office", 1,
            now - timedelta(days=30), None,
            None, None, None,
            None, None,
        ),
        # Priya: enrolled in HOSTEL-B-204
        (
            PERM_PRIYA_HOSTEL, STUDENT_PRIYA, ROOM_HOSTEL_B,
            "enrolled", "hostel_office", 1,
            now - timedelta(days=60), None,
            None, None, None,
            None, None,
        ),
        # Priya: prerequisite_met for PHY-LAB-102
        (
            PERM_PRIYA_PHY, STUDENT_PRIYA, ROOM_PHY_LAB,
            "prerequisite_met", "lab_catalogue", 1,
            now - timedelta(days=10), None,
            None, None, None,
            None, None,
        ),
        # Vikram: enrolled in LH-301 (but will be suspended from labs)
        (
            PERM_VIKRAM_LH, STUDENT_VIKRAM, ROOM_LH_301,
            "enrolled", "examination_office", 1,
            now - timedelta(days=30), None,
            None, None, None,
            None, None,
        ),
        # Neha: enrolled in LH-301
        (
            PERM_NEHA_LH, STUDENT_NEHA, ROOM_LH_301,
            "enrolled", "examination_office", 1,
            now - timedelta(days=30), None,
            None, None, None,
            None, None,
        ),
        # Neha: booking for CHEM-LAB-201 (tomorrow)
        (
            PERM_NEHA_CHEM, STUDENT_NEHA, ROOM_CHEM_LAB,
            "booking", "lab_catalogue", 1,
            tomorrow_9am, tomorrow_5pm,
            None, None, None,
            None, None,
        ),
        # Rohan: no active permissions (graduated) — intentionally omitted
    ]

    cur.executemany(
        """
        INSERT INTO permissions (
            permission_id, student_id, room_id,
            grant_type, source, source_version,
            effective_at, expires_at,
            approver_key_id, pass_signature, pass_payload,
            revoked_at, revoked_reason
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (permission_id) DO NOTHING
        """,
        permissions,
    )
    print(f"{len(permissions)} rows")


def seed_suspensions(cur) -> None:
    """Seed suspensions — lab ban for Vikram, hostel pending-ack for Priya."""
    print("  → Seeding suspensions...", end=" ")

    now = datetime.now(timezone.utc)

    suspensions = [
        # Vikram: suspended from all laboratories
        (
            SUSP_VIKRAM_LAB, STUDENT_VIKRAM,
            "laboratory",  # scope
            "Safety violation during chemistry experiment",
            "lab_coordinator",
            "suspension_authority", 1,
            now - timedelta(days=2),  # effective 2 days ago
            None,                     # indefinite
            False, None, None,        # no controller ack needed
        ),
        # Priya: hostel suspension pending controller acknowledgement
        (
            SUSP_PRIYA_HOSTEL, STUDENT_PRIYA,
            "hostel",  # scope
            "Hostel fee pending - controller verification required",
            "hostel_warden",
            "suspension_authority", 1,
            now - timedelta(days=1),  # effective yesterday
            None,                     # indefinite until resolved
            True, None, None,         # requires_controller_ack, not yet acked
        ),
    ]

    cur.executemany(
        """
        INSERT INTO suspensions (
            suspension_id, student_id,
            scope, reason, authority,
            source, source_version,
            effective_at, expires_at,
            requires_controller_ack, controller_ack_at, controller_ack_by
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (suspension_id) DO NOTHING
        """,
        suspensions,
    )
    print(f"{len(suspensions)} rows")


def seed_approvers(cur) -> None:
    """Seed two approvers with their BharatKey public keys and authorized rooms."""
    print("  → Seeding approvers...", end=" ")

    approvers = [
        # Dr. Ananya Krishnan — can issue passes for both labs
        (
            APPROVER_ANANYA, "Dr. Ananya Krishnan", "faculty",
            _fake_pubkey(),
            [str(ROOM_CHEM_LAB), str(ROOM_PHY_LAB)],
        ),
        # Prof. Rajesh Kumar — exam controller
        (
            APPROVER_RAJESH, "Prof. Rajesh Kumar", "exam_controller",
            _fake_pubkey(),
            [str(ROOM_EXAM_HALL), str(ROOM_LH_301)],
        ),
    ]

    cur.executemany(
        """
        INSERT INTO approvers (
            approver_id, name, role,
            public_key, authorized_rooms
        ) VALUES (%s, %s, %s, %s, %s::uuid[])
        ON CONFLICT (approver_id) DO NOTHING
        """,
        approvers,
    )
    print(f"{len(approvers)} rows")


def main() -> None:
    """Connect to PostgreSQL and seed all CampusGuard demo data."""
    print("=" * 60)
    print("BharatKey CampusGuard — Seed Data")
    print("=" * 60)
    print(f"Connecting to: {DATABASE_URL.split('@')[1] if '@' in DATABASE_URL else DATABASE_URL}")

    try:
        conn = psycopg2.connect(DATABASE_URL)
        conn.autocommit = False
        cur = conn.cursor()

        print("\nSeeding tables:")
        seed_students(cur)
        seed_rooms(cur)
        seed_permissions(cur)
        seed_suspensions(cur)
        seed_approvers(cur)

        conn.commit()
        print("\n✅ All seed data committed successfully!")

        # Print summary counts
        print("\nVerification counts:")
        for table in ["students", "rooms", "permissions", "suspensions", "approvers"]:
            cur.execute(f"SELECT COUNT(*) FROM {table}")  # noqa: S608 — table name is hardcoded above
            count = cur.fetchone()[0]
            print(f"  {table}: {count}")

        cur.close()
        conn.close()

    except psycopg2.OperationalError as e:
        print(f"\n❌ Connection failed: {e}", file=sys.stderr)
        print("   Make sure PostgreSQL is running and the campusguard database exists.", file=sys.stderr)
        print("   Create it with:", file=sys.stderr)
        print('     CREATE DATABASE campusguard;', file=sys.stderr)
        print("     CREATE USER campusguard WITH PASSWORD 'bharatkey2026';", file=sys.stderr)
        print("     GRANT ALL PRIVILEGES ON DATABASE campusguard TO campusguard;", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Seeding failed: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
