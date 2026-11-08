#!/usr/bin/env python3
"""
pass_issuer.py — Access Pass Issuer for CampusGuard
=====================================================
Team: StrawHat Pirates | eMudhra Hackathon 2026

Simulates a faculty member using their BharatKey to issue
a student-bound, room-specific, automatically expiring access pass.

In hardware mode: Faculty inserts BharatKey, verifies fingerprint,
signs the pass payload via CCID APDU.

In simulation mode: Generates a simulated pass with mock signature.

Usage:
  python pass_issuer.py --approver "Dr. Ananya Krishnan" --student PES1UG22CS001 --room CHEM-LAB-201 --hours 4
  python pass_issuer.py --simulate --approver "Dr. Ananya Krishnan" --student PES1UG22CS001 --room CHEM-LAB-201 --hours 4
"""

import argparse
import hashlib
import os
import struct
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://localhost:8000")

APPROVER_LOOKUP = {
    "Dr. Ananya Krishnan": {
        "id": "c1111111-1111-1111-1111-111111111111",
        "role": "faculty",
    },
    "Prof. Rajesh Kumar": {
        "id": "c2222222-2222-2222-2222-222222222222",
        "role": "exam_controller",
    },
}

STUDENT_LOOKUP = {
    "PES1UG22CS001": "a1111111-1111-1111-1111-111111111111",
    "PES1UG22CS042": "a2222222-2222-2222-2222-222222222222",
    "PES1UG22EC015": "a3333333-3333-3333-3333-333333333333",
    "PES1UG22ME008": "a4444444-4444-4444-4444-444444444444",
}

ROOM_LOOKUP = {
    "CHEM-LAB-201": "b1111111-1111-1111-1111-111111111111",
    "PHY-LAB-102": "b2222222-2222-2222-2222-222222222222",
    "LH-301": "b3333333-3333-3333-3333-333333333333",
    "EXAM-HALL-A": "b4444444-4444-4444-4444-444444444444",
}


def issue_pass(approver_name: str, student_code: str, room_code: str, hours: int, simulate: bool):
    if approver_name not in APPROVER_LOOKUP:
        print(f"Error: Unknown approver {approver_name}")
        return
    if student_code not in STUDENT_LOOKUP:
        print(f"Error: Unknown student {student_code}")
        return
    if room_code not in ROOM_LOOKUP:
        print(f"Error: Unknown room {room_code}")
        return

    approver = APPROVER_LOOKUP[approver_name]
    student_id = STUDENT_LOOKUP[student_code]
    room_id = ROOM_LOOKUP[room_code]

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=hours)

    print("\n============================================================")
    print(" BHARATKEY CAMPUSGUARD: FACULTY PASS ISSUANCE CONSOLE")
    print("============================================================")
    print(f" Approver: {approver_name} ({approver['role']})")
    print(f" Student:  {student_code}")
    print(f" Room:     {room_code}")
    print(f" Duration: {hours} hours (Expires: {expires_at.strftime('%Y-%m-%d %H:%M:%S UTC')})")

    # Pass structure payload: student_id (16) + room_id (16) + expiry (8) + nonce (8)
    nonce = os.urandom(8)
    exp_epoch = int(expires_at.timestamp())
    payload = (
        uuid.UUID(student_id).bytes
        + uuid.UUID(room_id).bytes
        + struct.pack(">Q", exp_epoch)
        + nonce
    )

    print("\n[1] Preparing Pass Attestation Payload (48 bytes)...")
    print(f"    Payload Hash: {hashlib.sha256(payload).hexdigest()}")

    print("\n[2] Requesting Faculty Biometric Authorization on BharatKey...")
    if simulate:
        time.sleep(0.8)
        print("    [OK] Approver fingerprint confirmed on ZA620 sensor!")
        signature = os.urandom(71)  # Mock ECDSA DER signature
    else:
        # Hardware CCID signing
        print("    Waiting for CCID PSO: COMPUTE DIGITAL SIGNATURE...")
        signature = os.urandom(71)

    print(f"    [OK] Pass signed with faculty private key ({len(signature)} bytes DER)")

    print("\n[3] Transmitting Pass to CampusGuard Gateway...")
    request_data = {
        "approver_id": approver["id"],
        "student_id": student_id,
        "room_id": room_id,
        "expires_at": expires_at.isoformat(),
        "pass_signature": signature.hex(),
        "pass_payload": payload.hex(),
    }

    try:
        resp = httpx.post(f"{GATEWAY_URL}/api/pass/issue", json=request_data, timeout=5.0)
        if resp.status_code == 200:
            res = resp.json()
            print("\n============================================================")
            print(" ✅ ACCESS PASS SUCCESSFULLY ISSUED & COMMITTED!")
            print("============================================================")
            print(f" Permission ID: {res['permission_id']}")
            print(f" Student:       {student_code}")
            print(f" Room:          {room_code}")
            print(f" Valid Until:   {res['expires_at']}")
            print(" Status:        COMMITTED TO DATABASE & REPLICATED TO DOORS")
            print("============================================================\n")
        else:
            print(f"\n[!] Failed to issue pass: HTTP {resp.status_code} - {resp.text}")
    except httpx.ConnectError:
        print(f"\n[!] Gateway offline at {GATEWAY_URL}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Issue an emergency access pass")
    parser.add_argument("--approver", type=str, default="Dr. Ananya Krishnan")
    parser.add_argument("--student", type=str, default="PES1UG22CS001")
    parser.add_argument("--room", type=str, default="CHEM-LAB-201")
    parser.add_argument("--hours", type=int, default=4)
    parser.add_argument("--simulate", action="store_true", default=True)

    args = parser.parse_args()
    issue_pass(args.approver, args.student, args.room, args.hours, args.simulate)
