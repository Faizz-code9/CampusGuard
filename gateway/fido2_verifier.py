"""
fido2_verifier.py — FIDO2 Assertion Verification for CampusGuard
=================================================================
Verifies CTAP2 assertions from BharatKey tokens against stored public keys.
Supports both real hardware verification (via cryptography library)
and simulated assertions for demonstration/testing.

Team: StrawHat Pirates | eMudhra Hackathon 2026
"""

from __future__ import annotations

import hashlib
import logging
import os
import struct
import uuid
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

logger = logging.getLogger("campusguard.fido2")


def verify_sign_counter(stored_count: int, received_count: int) -> bool:
    """
    Verify that the authenticator sign counter has incremented.
    Protects against cloned security keys (replay attacks).
    """
    if stored_count > 0 and received_count <= stored_count:
        logger.warning(
            "FIDO2 counter rollback or clone detected! Stored: %d, Received: %d",
            stored_count,
            received_count,
        )
        return False
    return True


def verify_assertion_signature(
    public_key_raw: bytes,
    auth_data: bytes,
    client_data_hash: bytes,
    signature_der: bytes,
) -> bool:
    """
    Verify ECDSA P-256 signature over (authData || clientDataHash).
    
    Args:
        public_key_raw: 64-byte uncompressed EC coordinates (X || Y) or 65-byte (0x04 || X || Y)
        auth_data: Raw authData from CTAP2 assertion (min 37 bytes)
        client_data_hash: 32-byte SHA-256 hash of clientDataJSON
        signature_der: DER-encoded ASN.1 ECDSA signature
    """
    try:
        # Normalize public key to 65-byte uncompressed format
        if len(public_key_raw) == 64:
            point_bytes = b"\x04" + public_key_raw
        elif len(public_key_raw) == 65 and public_key_raw[0] == 0x04:
            point_bytes = public_key_raw
        else:
            logger.error("Invalid public key length: %d", len(public_key_raw))
            return False

        ec_point = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), point_bytes
        )

        signed_data = auth_data + client_data_hash

        ec_point.verify(
            signature_der,
            signed_data,
            ec.ECDSA(hashes.SHA256()),
        )
        return True
    except InvalidSignature:
        logger.warning("FIDO2 assertion signature verification failed")
        return False
    except Exception as e:
        logger.error("Error verifying FIDO2 assertion: %s", e)
        return False


def verify_rp_id_hash(auth_data: bytes, expected_rp_id: str) -> bool:
    """Verify that the rpIdHash in authData matches SHA-256(expected_rp_id)."""
    if len(auth_data) < 32:
        return False
    expected_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    actual_hash = auth_data[:32]
    return actual_hash == expected_hash


def simulate_assertion(
    student_id: uuid.UUID,
    rp_id: str,
    sign_count: int = 1,
    up: bool = True,
    uv: bool = True,
) -> Dict[str, Any]:
    """
    Generate a simulated FIDO2 assertion dictionary for automated tests.
    """
    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    flags = (0x01 if up else 0x00) | (0x04 if uv else 0x00)
    auth_data = rp_hash + bytes([flags]) + struct.pack(">I", sign_count)
    client_data_hash = hashlib.sha256(os.urandom(32)).digest()

    return {
        "auth_data": auth_data.hex(),
        "client_data_hash": client_data_hash.hex(),
        "sign_count": sign_count,
        "flags": flags,
        "signature": os.urandom(71).hex(),
    }
