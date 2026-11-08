#!/usr/bin/env python3
"""
reader_sim.py — Simulated Door Reader for BharatKey CampusGuard
================================================================
Team: StrawHat Pirates | eMudhra Hackathon 2026

Simulates a physical door reader that:
1. Interacts with BharatKey hardware (via USB HID CTAP2) or runs in simulation
2. Transmits the assertion to the CampusGuard Policy Gateway
3. Displays status feedback (LCD-like terminal)
4. Displays lock state: [ UNLOCKED ] or [ LOCKED ]

Usage:
  python reader_sim.py --student PES1UG22CS001 --room LH-301
  python reader_sim.py --simulate --student PES1UG22CS001 --room LH-301
  python reader_sim.py --demo
"""

import argparse
import os
import sys
import time
import uuid
import httpx

# Fix Windows console utf-8
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://localhost:8000")

STUDENT_LOOKUP = {
    "PES1UG22CS001": {
        "id": "a1111111-1111-1111-1111-111111111111",
        "name": "Aarav Sharma",
    },
    "PES1UG22CS042": {
        "id": "a2222222-2222-2222-2222-222222222222",
        "name": "Priya Patel",
    },
    "PES1UG22EC015": {
        "id": "a3333333-3333-3333-3333-333333333333",
        "name": "Vikram Singh",
    },
    "PES1UG22ME008": {
        "id": "a4444444-4444-4444-4444-444444444444",
        "name": "Neha Gupta",
    },
    "PES1UG22CS099": {
        "id": "a5555555-5555-5555-5555-555555555555",
        "name": "Rohan Das",
    },
}

ROOM_LOOKUP = {
    "CHEM-LAB-201": {
        "id": "b1111111-1111-1111-1111-111111111111",
        "desc": "Chemistry Lab 201 (Science Block)",
    },
    "PHY-LAB-102": {
        "id": "b2222222-2222-2222-2222-222222222222",
        "desc": "Physics Lab 102 (Science Block)",
    },
    "LH-301": {
        "id": "b3333333-3333-3333-3333-333333333333",
        "desc": "Lecture Hall 301 (Academic Block)",
    },
    "EXAM-HALL-A": {
        "id": "b4444444-4444-4444-4444-444444444444",
        "desc": "Exam Hall A (Exam Block)",
    },
    "HOSTEL-B-204": {
        "id": "b5555555-5555-5555-5555-555555555555",
        "desc": "Hostel B Room 204",
    },
    "LIBRARY-MAIN": {
        "id": "b6666666-6666-6666-6666-666666666666",
        "desc": "Central University Library",
    },
}

# ANSI colors
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def print_lcd(line1: str, line2: str = ""):
    print(f"\n{CYAN}┌──────────────────────────────────────────────┐{RESET}")
    print(f"{CYAN}│  LCD: {BOLD}{line1:<38}{RESET}{CYAN}│{RESET}")
    print(f"{CYAN}│       {line2:<38}│{RESET}")
    print(f"{CYAN}└──────────────────────────────────────────────┘{RESET}")


def print_lock_state(state: str):
    if state == "UNLOCKED":
        print(f"\n{GREEN}{BOLD}  🔓 DOOR UNLOCKED  (Entry Permitted for 5s){RESET}\n")
    elif state == "LOCKED":
        print(f"\n{RED}{BOLD}  🔒 DOOR REMAINS LOCKED (Entry Denied){RESET}\n")
    else:
        print(f"\n{YELLOW}{BOLD}  ⏳ VERIFICATION REQUIRED (Door Locked){RESET}\n")


def execute_access_request(student_code: str, room_code: str, simulate: bool = True):
    if student_code not in STUDENT_LOOKUP:
        print(f"{RED}Error: Unknown student {student_code}{RESET}")
        return
    if room_code not in ROOM_LOOKUP:
        print(f"{RED}Error: Unknown room {room_code}{RESET}")
        return

    student = STUDENT_LOOKUP[student_code]
    room = ROOM_LOOKUP[room_code]

    print(f"\n{BOLD}============================================================{RESET}")
    print(f" {BOLD}BHARATKEY CAMPUSGUARD — DOOR ACCESS REQUEST{RESET}")
    print(f"============================================================")
    print(f" Student:  {student['name']} ({student_code})")
    print(f" Room:     {room_code} - {room['desc']}")
    print(f" Hardware: {'SIMULATED BHARATKEY' if simulate else 'PHYSICAL BHARATKEY (USB)'}")

    print_lcd(f"{room_code}", "Tap BharatKey...")

    # Hardware or simulated biometric prompt
    print("\n[1] BharatKey Token Detected")
    print("    >>> Biometric Fingerprint Required <<<")
    if simulate:
        time.sleep(0.6)
        print(f"    {GREEN}[OK] Fingerprint verified on ZA620 sensor! (UP=1, UV=1){RESET}")
    else:
        # Physical check
        try:
            from fido2.hid import CtapHidDevice
            devs = list(CtapHidDevice.list_devices())
            if devs:
                print(f"    {GREEN}[OK] Found hardware token: {devs[0].descriptor}{RESET}")
            else:
                print(f"    {YELLOW}[!] No USB token found, falling back to simulation{RESET}")
        except Exception:
            pass

    # Send to Gateway PDP
    payload = {
        "student_id": student["id"],
        "room_id": room["id"],
        "fido2_sign_count": int(time.time()) % 100000,
        "fido2_flags": 0x05,  # UP + UV
        "reader_id": f"reader-{room_code.lower()}",
    }

    print("\n[2] Evaluating Policy Decision Point (PDP)...")
    try:
        resp = httpx.post(f"{GATEWAY_URL}/api/access/verify", json=payload, timeout=5.0)
        if resp.status_code != 200:
            print(f"{RED}Gateway error: HTTP {resp.status_code} - {resp.text}{RESET}")
            return

        data = resp.json()
        decision = data["decision"]
        reason = data["reason"]

        print(f"\n[3] PDP Decision Result:")
        if decision == "GRANT":
            print(f"    Decision: {GREEN}{BOLD}GRANT{RESET}")
            print(f"    Reason:   {reason}")
            print_lcd(f"ACCESS GRANTED", student['name'][:16])
            print_lock_state("UNLOCKED")
        elif decision == "DENY":
            print(f"    Decision: {RED}{BOLD}DENY{RESET}")
            print(f"    Reason:   {reason}")
            print_lcd(f"ACCESS DENIED", reason[:20])
            print_lock_state("LOCKED")
            if data.get("details", {}).get("alert_security"):
                print(f"    {RED}{BOLD}[!] SECURITY ALERT: Security console notified!{RESET}")
        elif decision == "VERIFY":
            print(f"    Decision: {YELLOW}{BOLD}VERIFY{RESET}")
            print(f"    Reason:   {reason}")
            print_lcd("NEEDS VERIFY", "Exam Office Call")
            print_lock_state("VERIFY")

    except httpx.ConnectError:
        print(f"\n{RED}[!] Gateway offline at {GATEWAY_URL}. Please start the gateway first.{RESET}")


def run_demo():
    print(f"\n{BOLD}{CYAN}============================================================{RESET}")
    print(f" {BOLD}{CYAN}BHARATKEY CAMPUSGUARD: 5-SCENARIO DEMO SEQUENCE{RESET}")
    print(f" {CYAN}Demonstrating hardware-anchored policy-driven campus access{RESET}")
    print(f"{BOLD}{CYAN}============================================================{RESET}")

    scenarios = [
        ("Scenario 1: Normal Authorized Entry", "PES1UG22CS001", "LH-301", "Expected: GRANT"),
        ("Scenario 2: Disciplinary Suspension Override", "PES1UG22EC015", "CHEM-LAB-201", "Expected: DENY (Lab Suspension)"),
        ("Scenario 3: Missing Booking Verification Flow", "PES1UG22ME008", "EXAM-HALL-A", "Expected: VERIFY (Enrolled, no booking today)"),
        ("Scenario 4: Expired Student Identity", "PES1UG22CS099", "LIBRARY-MAIN", "Expected: DENY (Graduated/Expired)"),
        ("Scenario 5: Hostel Pending Controller Acknowledgement", "PES1UG22CS042", "HOSTEL-B-204", "Expected: DENY (Alert Security)"),
    ]

    for title, student, room, note in scenarios:
        print(f"\n\n{BOLD}▶ {title}{RESET} ({note})")
        execute_access_request(student, room, simulate=True)
        time.sleep(1.5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CampusGuard Door Reader Simulator")
    parser.add_argument("--student", type=str, default="PES1UG22CS001", help="Student Enrolment No")
    parser.add_argument("--room", type=str, default="LH-301", help="Room Code")
    parser.add_argument("--simulate", action="store_true", default=True, help="Simulate hardware token")
    parser.add_argument("--demo", action="store_true", help="Run full 5-scenario demo sequence")

    args = parser.parse_args()

    if args.demo:
        run_demo()
    else:
        execute_access_request(args.student, args.room, simulate=args.simulate)
