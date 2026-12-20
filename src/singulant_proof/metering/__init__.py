"""Signed, canonical metering records (Milestone 1, Task 1).

This subpackage is independent of the Proof application's own receipt code
in ``singulant_proof.proof.receipt`` and does not import from it.

Layout:

- ``record``    validation of a metering record against the data format rules
- ``canonical`` primary RFC 8785 canonicalization (library ``rfc8785``)
- ``jcs``       second, independent RFC 8785 implementation used only to
                cross-check the primary in tests
- ``signing``   Ed25519 signing and verification over the canonical bytes,
                PEM public-key loading and the key fingerprint

Scope note: a verified signature shows that the canonical bytes are intact
and were signed by the holder of the matching private key. It does not
show that the metered usage occurred or that any service was delivered.
"""

from singulant_proof.metering.canonical import canonical_bytes
from singulant_proof.metering.record import (
    MONEY_PATTERN,
    SAFE_INT_MAX,
    SAFE_INT_MIN,
    RecordValidationError,
    parse_record_json,
    validate_record,
)
from singulant_proof.metering.signing import (
    SIGNATURE_INVALID,
    VerificationResult,
    generate_private_key,
    key_fingerprint,
    load_public_key_pem,
    public_key_pem,
    sign_record,
    verify_canonical_bytes,
    verify_record,
)

__all__ = [
    "MONEY_PATTERN",
    "SAFE_INT_MAX",
    "SAFE_INT_MIN",
    "SIGNATURE_INVALID",
    "RecordValidationError",
    "VerificationResult",
    "canonical_bytes",
    "generate_private_key",
    "key_fingerprint",
    "load_public_key_pem",
    "parse_record_json",
    "public_key_pem",
    "sign_record",
    "validate_record",
    "verify_canonical_bytes",
    "verify_record",
]
