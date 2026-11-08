-- =============================================================================
-- BharatKey CampusGuard — PostgreSQL Schema
-- Policy-driven campus access gateway with FIDO2/CCID hardware tokens
-- Team: StrawHat Pirates | eMudhra Hackathon 2026
-- =============================================================================

-- pgcrypto is required for digest() used in tamper-evident audit chain
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- =============================================================================
-- 1. STUDENTS — Student identity (source: university register)
-- =============================================================================
-- Each student record is tied to a BharatKey FIDO2 credential.
-- source_version enables idempotent, monotonic updates from upstream systems.
CREATE TABLE students (
    student_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    enrolment_no    VARCHAR(20) UNIQUE NOT NULL,
    display_name    VARCHAR(100) NOT NULL,              -- Dashboard display only
    fido2_cred_id   BYTEA,                              -- Credential ID from BharatKey MakeCredential
    public_key      BYTEA,                              -- ECDSA P-256 public key (64 bytes: X||Y)
    source          VARCHAR(50) NOT NULL DEFAULT 'university_register',
    source_version  BIGINT NOT NULL DEFAULT 1,          -- Monotonic version from source
    effective_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ,                        -- NULL = active until revoked
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================================
-- 2. ROOMS — Room/resource registry (source: facilities catalogue)
-- =============================================================================
-- Each room acts as a FIDO2 Relying Party with its own rp_id.
-- safety_prerequisites lists cert slugs a student must hold before entry.
CREATE TABLE rooms (
    room_id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code                  VARCHAR(30) UNIQUE NOT NULL,    -- e.g. "CHEM-LAB-201"
    building              VARCHAR(100) NOT NULL,
    floor_number          INT,
    room_type             VARCHAR(30) NOT NULL,           -- lecture_hall, laboratory, hostel, library, exam_hall
    fido2_rp_id           VARCHAR(253) UNIQUE NOT NULL,   -- e.g. "chem-lab-201.campus.edu"
    safety_prerequisites  JSONB DEFAULT '[]'::jsonb,      -- e.g. ["chemistry_safety_cert"]
    max_occupancy         INT,
    source                VARCHAR(50) NOT NULL DEFAULT 'facilities_catalogue',
    source_version        BIGINT NOT NULL DEFAULT 1,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================================
-- 3. PERMISSIONS — Access grants (source: exam office, lab catalogue, etc.)
-- =============================================================================
-- grant_type distinguishes how the permission was obtained:
--   booking          — time-slot reservation
--   enrolled         — semester-long enrolment
--   pass             — one-off signed pass from an approver's BharatKey
--   prerequisite_met — student completed a safety/prerequisite course
CREATE TABLE permissions (
    permission_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    student_id      UUID NOT NULL REFERENCES students(student_id),
    room_id         UUID NOT NULL REFERENCES rooms(room_id),
    grant_type      VARCHAR(20) NOT NULL CHECK (
                        grant_type IN ('booking', 'enrolled', 'pass', 'prerequisite_met')
                    ),
    source          VARCHAR(50) NOT NULL,               -- "examination_office", "lab_catalogue", "approver"
    source_version  BIGINT NOT NULL,
    effective_at    TIMESTAMPTZ NOT NULL,
    expires_at      TIMESTAMPTZ,                        -- NULL = until revoked
    -- Pass-specific fields: populated when grant_type = 'pass'
    approver_key_id BYTEA,                              -- Public key of BharatKey that signed the pass
    pass_signature  BYTEA,                              -- ECDSA signature from approver's BharatKey
    pass_payload    BYTEA,                              -- The raw payload that was signed
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at      TIMESTAMPTZ,
    revoked_reason  VARCHAR(200)
);

-- =============================================================================
-- 4. SUSPENSIONS — Scoped access denials (source: disciplinary authority)
-- =============================================================================
-- scope can be:
--   "all"           — campus-wide ban
--   "hostel"        — hostel access denied
--   "laboratory"    — all labs denied
--   "chem-lab-201"  — specific room code denied
-- requires_controller_ack: for hostel suspensions, the hostel controller
-- must acknowledge before the suspension takes full effect.
CREATE TABLE suspensions (
    suspension_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    student_id          UUID NOT NULL REFERENCES students(student_id),
    scope               VARCHAR(50) NOT NULL,
    reason              VARCHAR(500) NOT NULL,
    authority           VARCHAR(100) NOT NULL,           -- "dean_of_students", "lab_coordinator"
    source              VARCHAR(50) NOT NULL DEFAULT 'suspension_authority',
    source_version      BIGINT NOT NULL,
    effective_at        TIMESTAMPTZ NOT NULL,
    expires_at          TIMESTAMPTZ,                     -- NULL = indefinite
    requires_controller_ack  BOOLEAN NOT NULL DEFAULT false,
    controller_ack_at   TIMESTAMPTZ,
    controller_ack_by   VARCHAR(100),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================================
-- 5. AUDIT_LOG — Tamper-evident access decision log
-- =============================================================================
-- Forms a hash chain: each entry's prev_hash references the prior entry.
-- evidence_hash is SHA-256 of all evidence inputs used to reach the decision.
CREATE TABLE audit_log (
    log_id           BIGSERIAL PRIMARY KEY,
    event_id         UUID UNIQUE NOT NULL,               -- Deduplication key
    event_type       VARCHAR(30) NOT NULL,               -- access_attempt, pass_issued, etc.
    student_id       UUID REFERENCES students(student_id),
    room_id          UUID REFERENCES rooms(room_id),
    decision         VARCHAR(10),                        -- GRANT, DENY, VERIFY
    decision_reason  VARCHAR(200),
    policy_snapshot  JSONB,                               -- Snapshot of policies evaluated
    fido2_sign_count INT,                                -- Sign counter from assertion
    fido2_flags      INT,                                -- Flags byte (UP, UV, AT bits)
    evidence_hash    BYTEA NOT NULL,                     -- SHA-256 of all evidence inputs
    prev_hash        BYTEA,                              -- Chain to previous entry
    reader_id        VARCHAR(50),                        -- Which door reader
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================================
-- 6. EVENT_OUTBOX — Transactional outbox for reliable notifications
-- =============================================================================
-- Guarantees at-least-once delivery of events to the dashboard and other
-- downstream consumers. A background poller picks up rows where
-- delivered_at IS NULL and retry_count < max_retries.
CREATE TABLE event_outbox (
    outbox_id    BIGSERIAL PRIMARY KEY,
    event_id     UUID UNIQUE NOT NULL,                   -- Correlates with audit_log.event_id
    event_type   VARCHAR(30) NOT NULL,
    payload      JSONB NOT NULL,
    destination  VARCHAR(100) NOT NULL DEFAULT 'dashboard',
    delivered_at TIMESTAMPTZ,                            -- NULL = pending delivery
    retry_count  INT DEFAULT 0,
    max_retries  INT DEFAULT 5,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================================
-- 7. APPROVERS — Faculty/staff who can issue access passes
-- =============================================================================
-- Each approver has a BharatKey whose public key is stored here.
-- authorized_rooms restricts which rooms they can issue passes for.
CREATE TABLE approvers (
    approver_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name             VARCHAR(100) NOT NULL,
    role             VARCHAR(50) NOT NULL,                -- faculty, lab_coordinator, exam_controller
    public_key       BYTEA NOT NULL,                     -- ECDSA P-256 public key from BharatKey
    authorized_rooms UUID[],                             -- Array of room_ids they can issue passes for
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================================
-- INDEXES
-- =============================================================================

-- Fast lookup for active permissions when evaluating access policy
CREATE INDEX idx_perms_active
    ON permissions(student_id, room_id)
    WHERE revoked_at IS NULL;

-- Fast lookup for active suspensions when evaluating access policy
CREATE INDEX idx_suspensions_active
    ON suspensions(student_id, scope)
    WHERE expires_at IS NULL OR expires_at > now();

-- Outbox poller picks up undelivered events in creation order
CREATE INDEX idx_outbox_pending
    ON event_outbox(created_at)
    WHERE delivered_at IS NULL;

-- Dashboard queries: recent access events for a student
CREATE INDEX idx_audit_student
    ON audit_log(student_id, created_at DESC);

-- Dashboard queries: recent access events for a room
CREATE INDEX idx_audit_room
    ON audit_log(room_id, created_at DESC);

-- =============================================================================
-- FUNCTIONS & TRIGGERS
-- =============================================================================

-- ---------------------------------------------------------------------------
-- check_source_version() — Reject stale updates from upstream systems
-- ---------------------------------------------------------------------------
-- For permissions: checks (student_id, room_id, source) uniqueness group.
-- For suspensions: checks (student_id, scope, source) uniqueness group.
-- Raises an exception if new source_version <= existing source_version,
-- preventing out-of-order replays from overwriting newer data.
CREATE OR REPLACE FUNCTION check_source_version()
RETURNS TRIGGER AS $$
DECLARE
    existing_version BIGINT;
BEGIN
    IF TG_TABLE_NAME = 'permissions' THEN
        SELECT MAX(source_version) INTO existing_version
        FROM permissions
        WHERE student_id = NEW.student_id
          AND room_id = NEW.room_id
          AND source = NEW.source
          AND permission_id IS DISTINCT FROM NEW.permission_id;

    ELSIF TG_TABLE_NAME = 'suspensions' THEN
        SELECT MAX(source_version) INTO existing_version
        FROM suspensions
        WHERE student_id = NEW.student_id
          AND scope = NEW.scope
          AND source = NEW.source
          AND suspension_id IS DISTINCT FROM NEW.suspension_id;
    END IF;

    IF existing_version IS NOT NULL AND NEW.source_version <= existing_version THEN
        RAISE EXCEPTION 'Stale source_version: got %, existing % for table %',
            NEW.source_version, existing_version, TG_TABLE_NAME;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_permissions_source_version
    BEFORE INSERT OR UPDATE ON permissions
    FOR EACH ROW EXECUTE FUNCTION check_source_version();

CREATE TRIGGER trg_suspensions_source_version
    BEFORE INSERT OR UPDATE ON suspensions
    FOR EACH ROW EXECUTE FUNCTION check_source_version();

-- ---------------------------------------------------------------------------
-- compute_audit_chain_hash() — Tamper-evident hash chain for audit_log
-- ---------------------------------------------------------------------------
-- On each INSERT:
--   1. Fetches prev_hash from the most recent audit_log entry
--   2. Computes evidence_hash from the row's own data fields using SHA-256
-- This creates a blockchain-like integrity chain: altering any historical
-- entry breaks the chain, making tampering detectable.
CREATE OR REPLACE FUNCTION compute_audit_chain_hash()
RETURNS TRIGGER AS $$
DECLARE
    last_evidence_hash BYTEA;
BEGIN
    -- Fetch the evidence_hash of the most recent audit entry to form the chain
    SELECT evidence_hash INTO last_evidence_hash
    FROM audit_log
    ORDER BY log_id DESC
    LIMIT 1;

    NEW.prev_hash := last_evidence_hash;

    -- Compute evidence_hash from the row's own fields as a canonical digest.
    -- We concatenate key fields into a deterministic string, then SHA-256 it.
    NEW.evidence_hash := digest(
        COALESCE(NEW.event_id::text, '') || '|' ||
        COALESCE(NEW.event_type, '') || '|' ||
        COALESCE(NEW.student_id::text, '') || '|' ||
        COALESCE(NEW.room_id::text, '') || '|' ||
        COALESCE(NEW.decision, '') || '|' ||
        COALESCE(NEW.decision_reason, '') || '|' ||
        COALESCE(NEW.fido2_sign_count::text, '') || '|' ||
        COALESCE(NEW.fido2_flags::text, '') || '|' ||
        COALESCE(NEW.reader_id, '') || '|' ||
        COALESCE(NEW.prev_hash::text, ''),
        'sha256'
    );

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_chain_hash
    BEFORE INSERT ON audit_log
    FOR EACH ROW EXECUTE FUNCTION compute_audit_chain_hash();

-- =============================================================================
-- DATABASE ROLES
-- =============================================================================
-- reader_role: read-only access to core domain tables
-- gateway_role: what the door-reader gateway service uses at runtime
-- admin_role: full access for migrations and manual ops

-- Use DO blocks to create roles idempotently (avoid errors if they exist)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'reader_role') THEN
        CREATE ROLE reader_role NOLOGIN;
    END IF;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_role') THEN
        CREATE ROLE gateway_role NOLOGIN;
    END IF;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'admin_role') THEN
        CREATE ROLE admin_role NOLOGIN;
    END IF;
END $$;

-- reader_role: SELECT on core domain tables (no audit_log, no event_outbox)
GRANT SELECT ON students, rooms, permissions, suspensions, approvers
    TO reader_role;

-- gateway_role inherits reader privileges and adds write access
-- needed by the access-decision service at the door reader
GRANT reader_role TO gateway_role;

GRANT INSERT ON audit_log, event_outbox TO gateway_role;
GRANT UPDATE (revoked_at, revoked_reason) ON permissions TO gateway_role;
GRANT UPDATE (controller_ack_at, controller_ack_by) ON suspensions TO gateway_role;
-- Gateway needs USAGE on sequences to INSERT into BIGSERIAL columns
GRANT USAGE ON SEQUENCE audit_log_log_id_seq, event_outbox_outbox_id_seq
    TO gateway_role;

-- admin_role: full access for schema migrations and manual operations
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO admin_role;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO admin_role;

-- =============================================================================
-- END OF SCHEMA
-- =============================================================================
