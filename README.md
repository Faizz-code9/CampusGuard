<div align="center">

# 🛡️ BharatKey CampusGuard

### Policy-Driven Smart Campus Physical Access Gateway with FIDO2/CCID Hardware Tokens

[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB.svg?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1.svg?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED.svg?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com)
[![FIDO2](https://img.shields.io/badge/Security-FIDO2%20%2F%20WebAuthn-brightgreen.svg?style=for-the-badge)](https://fidoalliance.org)
[![Hackathon](https://img.shields.io/badge/eMudhra%20Hackathon-2026-orange.svg?style=for-the-badge)](https://www.emudhra.com)

**Team: StrawHat Pirates** • _eMudhra Hackathon 2026_

</div>

---

## 📌 Executive Summary

> **BharatKey CampusGuard is a policy-driven campus access gateway leveraging FIDO2 hardware tokens. It features ECDSA cryptographic assertion checks, a dynamic Policy Decision Point where disciplinary suspensions override active bookings, a tamper-evident SHA-256 hash-chained audit log, and real-time WebSocket event streaming for campus security.**

---

## 🌟 Key Features

- 🔑 **Cryptographic Hardware Authentication**: Authenticates users at door readers via **BharatKey FIDO2 / WebAuthn tokens** (ECDSA P-256 assertions), enforcing User Presence (UP) and User Verification (UV) biometrics.
- ⚖️ **Dynamic Policy Decision Point (PDP)**:
  - **Deterministic Policy Precedence**: Disciplinary suspensions immediately supersede all active bookings and course enrolments.
  - **Prerequisite Validation**: Gate access mandates completed safety certifications before entering specialized facilities (e.g., Chemistry Labs).
  - **Soft-Conflict Handling**: Flags unscheduled arrivals for secondary supervisor approval (`VERIFY`) rather than cold rejection.
  - **Hostel Safety Safeguards**: Revocations flag immediate security alerts when pending controller acknowledgement.
- 🔗 **Tamper-Evident Audit Chain**: Every access decision creates an immutable audit entry linked to previous records via **SHA-256 cryptographic hash-chains** (`prev_hash` & `evidence_hash`).
- ⚡ **Transactional Outbox & Live Streaming**: Real-time event notifications delivered over WebSockets to monitoring consoles with at-least-once delivery guarantees.
- 🚪 **Door Reader Simulator**: Interactive command-line hardware simulator rendering an LCD terminal interface and electronic lock statuses (`[ UNLOCKED ]` / `[ LOCKED ]`).
- 📊 **Real-Time Web Dashboard**: Unified monitoring dashboard for live telemetry, access audits, system metrics, and authority synchronizations.

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    subgraph Edge ["Door Access & Hardware Layer"]
        Reader["🚪 Physical Door Reader / Simulator"]
        BharatKey["🔑 BharatKey Token (FIDO2 / CCID)"]
        BharatKey -->|CTAP2 Assertion| Reader
    end

    subgraph Gateway ["CampusGuard Policy Gateway (FastAPI)"]
        API["/api/access/verify"]
        FIDO2["FIDO2 Verifier (P-256 ECDSA)"]
        PDP["Policy Decision Point (PDP)"]
        Outbox["Transactional Event Outbox"]
    end

    subgraph Data ["Persistence & Integrity (PostgreSQL 16)"]
        DB[(CampusGuard DB)]
        AuditChain["⛓️ Tamper-Evident Audit Chain (SHA-256)"]
        DB --- AuditChain
    end

    subgraph Authorities ["External Campus Authorities"]
        Reg["🎓 University Register"]
        Exam["📝 Exam Office"]
        Lab["🔬 Lab Catalogue"]
        Disc["⚠️ Disciplinary Authority"]
    end

    subgraph Clients ["Supervision & Operations"]
        Dashboard["🖥️ Live Web Dashboard (WebSocket)"]
    end

    Reader -->|POST Assertion & Context| API
    API --> FIDO2
    FIDO2 --> PDP
    PDP -->|Query Policies & Suspensions| DB
    PDP -->|Append Log Entry| AuditChain
    PDP -->|Queue Event| Outbox
    Outbox -->|Broadcast Events| Dashboard
    Authorities -.->|Periodic Sync / Webhooks| Gateway
```

---

## 🗂️ Project Structure

```
campusguard/
├── authorities/             # Upstream mock campus authority integrations
│   ├── examoffice_mock.py   # Scheduled exam booking provider
│   ├── labcatalogue_mock.py # Safety prerequisite verification
│   ├── register_mock.py     # Student identity & course enrolment provider
│   └── suspension_mock.py   # Disciplinary actions & campus suspensions
├── dashboard/               # Frontend monitoring console
│   └── index.html           # Live WebSocket access dashboard
├── gateway/                 # Core Policy Gateway application
│   ├── app.py               # FastAPI entry point & WebSocket handlers
│   ├── authority_sync.py    # Upstream synchronization worker
│   ├── fido2_verifier.py    # ECDSA P-256 assertion verification
│   ├── models.py            # SQLAlchemy async relational ORM models
│   ├── outbox_worker.py     # Transactional outbox polling service
│   └── pdp.py               # Policy Decision Point engine
├── reader/                  # Edge reader emulation & hardware utilities
│   ├── pass_issuer.py       # Approver cryptographic pass issuance
│   └── reader_sim.py        # Terminal-based simulated door reader
├── tests/                   # End-to-end and unit test suite
│   ├── conftest.py          # Pytest fixtures and mock client setup
│   ├── test_audit_completeness.py
│   ├── test_duplicate_events.py
│   ├── test_expired_pass.py
│   ├── test_metrics.py
│   ├── test_policy_decisions.py
│   └── test_replay.py
├── docker-compose.yml       # Production/local Docker orchestration
├── Dockerfile               # Gateway container specification
├── requirements.txt         # Python project dependencies
├── schema.sql               # PostgreSQL DDL with cryptographic extensions
└── seed_data.py             # Demo mock data seeder
```

---

## 🚀 Quick Start

### 1. Prerequisites

- [Docker & Docker Compose](https://www.docker.com/) **OR**
- [Python 3.11+](https://www.python.org/) & [PostgreSQL 16](https://www.postgresql.org/)

### 2. Run with Docker (Recommended)

1. **Spin up Gateway & Database:**

   ```bash
   docker-compose up --build -d
   ```

2. **Seed Initial Demo Data:**

   ```bash
   docker-compose exec gateway python seed_data.py
   ```

3. **Access Services:**
   - 🌐 **Dashboard & API**: [http://localhost:8000](http://localhost:8000)
   - 📖 **Interactive Swagger Docs**: [http://localhost:8000/docs](http://localhost:8000/docs)
   - 🐘 **PostgreSQL**: `localhost:5432` (`user: campusguard`, `db: campusguard`)

---

### 3. Local Development Setup

If running without Docker:

```bash
# 1. Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate   # On Windows: .venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment variables
export DATABASE_URL="postgresql+asyncpg://campusguard:bharatkey2026@localhost:5432/campusguard"
export DATABASE_URL_SYNC="postgresql://campusguard:bharatkey2026@localhost:5432/campusguard"

# 4. Initialize Database Schema & Seed Data
psql -U campusguard -d campusguard -f schema.sql
python seed_data.py

# 5. Launch Gateway Server
uvicorn gateway.app:app --host 0.0.0.0 --port 8000 --reload
```

---

## 🧪 Door Reader Simulation

Test door access events in real time using the hardware reader simulator:

```bash
# Verify valid access (Aarav entering Lecture Hall 301)
python reader/reader_sim.py --simulate --student PES1UG22CS001 --room LH-301

# Test suspension override (Suspended student attempting Chemistry Lab access)
python reader/reader_sim.py --simulate --student PES1UG22EC015 --room CHEM-LAB-201

# Run interactive automated demo scenario
python reader/reader_sim.py --demo
```

---

## 🚦 Automated Test Suite

Run the full policy and integrity test suite using `pytest`:

```bash
pytest -v
```

### Verified Test Scenarios:

| Test Case                              | Description                                    | Expected Decision |
| :------------------------------------- | :--------------------------------------------- | :---------------: |
| `test_normal_access_grant`             | Active student with course enrolment           |      `GRANT`      |
| `test_booking_access_grant`            | Active student with reserved slot              |      `GRANT`      |
| `test_suspension_overrides_enrollment` | Active disciplinary ban on student             |      `DENY`       |
| `test_expired_pass`                    | Single-use or temporary pass past validity     |      `DENY`       |
| `test_replay`                          | Detection of replayed cryptographic assertions |      `DENY`       |
| `test_audit_completeness`              | Hash integrity across audit log ledger         |    `VERIFIED`     |

---

## 📡 API Overview

| Method | Endpoint                | Description                                             |
| :----- | :---------------------- | :------------------------------------------------------ |
| `POST` | `/api/access/verify`    | Verify door reader assertion and evaluate access policy |
| `GET`  | `/api/audit/logs`       | Fetch paginated tamper-evident access log history       |
| `GET`  | `/api/metrics/summary`  | Retrieve access statistics and health metrics           |
| `POST` | `/api/passes/issue`     | Issue cryptographically signed temporary access passes  |
| `POST` | `/api/sync/authorities` | Trigger upstream authority catalog synchronization      |
| `WS`   | `/ws/events`            | Real-time WebSocket stream for monitoring dashboards    |

---

## 👥 Contributors

**Team StrawHat Pirates** — _HID Hackathon 2026_

---

<div align="center">
<sub>Engineered with precision for campus security and sovereign hardware trust.</sub>
</div>
