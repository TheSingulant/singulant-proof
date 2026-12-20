"""Metering receipts (Milestone 1, Task 2).

A receipt wraps a *stamped* metering record: the record as submitted plus
``issued_at`` and ``expires_at`` set by the metering service clock. The
Ed25519 signature (Task 1, :func:`sign_record`) is over the canonical bytes of
that stamped record, so both timestamps are under the signature.

Every wrapper field outside the signed record is either recomputed from the
record or checked against the signer's public key, so altering any of them is
detected without assuming the wrapper itself was signed:

===================  =====================================================
field                how a verifier checks it
===================  =====================================================
record               Task 1 ``validate_record``; both timestamps present;
                     ``expires_at`` later than ``issued_at``
record_sha256        recomputed: SHA-256 of ``canonical_bytes(record)``
submitted_sha256     recomputed: SHA-256 of ``canonical_bytes`` of the
                     record with the two service timestamps removed
signature_b64        strict Base64 of 64 bytes; verifies over
                     ``canonical_bytes(record)`` with the supplied key
signer_fingerprint   64 lowercase hex; equals ``key_fingerprint`` of the key
receipt_id           recomputed: SHA-256 of ``canonical_bytes`` of the
                     receipt with ``receipt_id`` absent
===================  =====================================================

Expiry *evaluation* (is this receipt expired now?) is a later task; this
module only guarantees the timestamps are present, well formed, ordered and
signed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from singulant_proof.metering.canonical import canonical_bytes
from singulant_proof.metering.record import validate_record
from singulant_proof.metering.signing import key_fingerprint, verify_canonical_bytes

SERVICE_TIME_FIELDS = ("issued_at", "expires_at")

RECEIPT_FIELDS = frozenset(
    {
        "record",
        "record_sha256",
        "submitted_sha256",
        "signature_b64",
        "signer_fingerprint",
        "receipt_id",
    }
)

_HEX64 = re.compile(r"[0-9a-f]{64}")
_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_RFC3339 = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?Z"
)
_SIGNATURE_LEN = 64


class ReceiptValidationError(ValueError):
    """A receipt is malformed, inconsistent, or fails signature checks."""

    def __init__(self, path: str, message: str) -> None:
        self.path = path
        super().__init__(f"{path}: {message}")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def strip_service_fields(record: dict[str, Any]) -> dict[str, Any]:
    """The record as the submitter supplied it: without the service timestamps."""
    return {k: v for k, v in record.items() if k not in SERVICE_TIME_FIELDS}


def submitted_digest(record: dict[str, Any]) -> str:
    """SHA-256 hex of the canonical bytes of the record minus service timestamps.

    This is the idempotency identity: a retry of the same submission has the
    same digest whatever the clock says when it is stamped.
    """
    return sha256_hex(canonical_bytes(strip_service_fields(record)))


def timestamp_key(value: str) -> tuple[int, int, int, int, int, int, str]:
    """Order key for two RFC 3339 UTC ``Z`` timestamps already validated by Task 1.

    Task 1 permits a fractional part of any length. The fraction is reduced
    to its canonical form by stripping trailing zeros; two such digit strings
    then compare lexicographically exactly as the decimal fractions compare
    numerically, at any precision: the empty string is zero, a proper prefix
    is smaller (its extension ends in a nonzero digit), and otherwise the
    first differing digit decides. So ``.1`` equals ``.1000…0`` however many
    zeros follow, and ``.05`` sorts below ``.1``. No padding width is assumed.
    """
    match = _RFC3339.fullmatch(value)
    if match is None:
        raise ReceiptValidationError("record", "timestamp is not RFC 3339 UTC")
    y, mo, d, h, mi, s, frac = match.groups()
    return (int(y), int(mo), int(d), int(h), int(mi), int(s), (frac or "").rstrip("0"))


def _receipt_without_id(receipt: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in receipt.items() if k != "receipt_id"}


def build_receipt(
    stamped_record: dict[str, Any], signature: bytes, public_key: Ed25519PublicKey
) -> dict[str, Any]:
    """Assemble a receipt for an already-validated, stamped and signed record."""
    if len(signature) != _SIGNATURE_LEN:
        raise ReceiptValidationError("signature_b64", "signature must be 64 bytes")
    receipt: dict[str, Any] = {
        "record": stamped_record,
        "record_sha256": sha256_hex(canonical_bytes(stamped_record)),
        "submitted_sha256": submitted_digest(stamped_record),
        "signature_b64": base64.b64encode(signature).decode("ascii"),
        "signer_fingerprint": key_fingerprint(public_key),
    }
    receipt["receipt_id"] = sha256_hex(canonical_bytes(receipt))
    return receipt


def receipt_bytes(receipt: dict[str, Any]) -> bytes:
    """The receipt's canonical bytes: what is stored and what a retry returns."""
    return canonical_bytes(receipt)


def decode_signature(signature_b64: Any) -> bytes:
    """Strict Base64 (RFC 4648 section 4, padded) decoding of a 64-byte signature."""
    if not isinstance(signature_b64, str) or not signature_b64.isascii():
        raise ReceiptValidationError("signature_b64", "must be an ASCII string")
    if _B64.fullmatch(signature_b64) is None or len(signature_b64) % 4 != 0:
        raise ReceiptValidationError("signature_b64", "not strict padded Base64")
    try:
        raw = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ReceiptValidationError("signature_b64", f"not strict Base64: {exc}") from exc
    if len(raw) != _SIGNATURE_LEN:
        raise ReceiptValidationError("signature_b64", "decoded signature is not 64 bytes")
    if base64.b64encode(raw).decode("ascii") != signature_b64:
        raise ReceiptValidationError("signature_b64", "not canonical Base64")
    return raw


def _check_hex64(value: Any, path: str) -> str:
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise ReceiptValidationError(path, "must be 64 lowercase hex characters")
    return value


def validate_receipt(
    obj: Any, public_key: Ed25519PublicKey | None = None
) -> dict[str, Any]:
    """Validate a receipt's structure and recompute every derived field.

    With ``public_key`` given, also verify the signature over the stamped
    record and match the fingerprint. Raises :class:`ReceiptValidationError`
    on the first failure; returns the receipt unchanged on success.
    """
    if not isinstance(obj, dict):
        raise ReceiptValidationError("$", "receipt must be a JSON object")
    keys = set(obj)
    if keys != RECEIPT_FIELDS:
        extra = sorted(keys - RECEIPT_FIELDS)
        missing = sorted(RECEIPT_FIELDS - keys)
        raise ReceiptValidationError(
            "$", f"field set mismatch (extra={extra}, missing={missing})"
        )

    record = obj["record"]
    validate_record(record)
    for field in SERVICE_TIME_FIELDS:
        if field not in record:
            raise ReceiptValidationError(f"record.{field}", "service timestamp missing")
    if timestamp_key(record["expires_at"]) <= timestamp_key(record["issued_at"]):
        raise ReceiptValidationError("record.expires_at", "must be later than issued_at")

    stamped_bytes = canonical_bytes(record)
    if _check_hex64(obj["record_sha256"], "record_sha256") != sha256_hex(stamped_bytes):
        raise ReceiptValidationError("record_sha256", "does not match the record")
    if _check_hex64(obj["submitted_sha256"], "submitted_sha256") != submitted_digest(record):
        raise ReceiptValidationError(
            "submitted_sha256", "does not match the record minus service timestamps"
        )
    signature = decode_signature(obj["signature_b64"])
    _check_hex64(obj["signer_fingerprint"], "signer_fingerprint")
    if _check_hex64(obj["receipt_id"], "receipt_id") != sha256_hex(
        canonical_bytes(_receipt_without_id(obj))
    ):
        raise ReceiptValidationError("receipt_id", "does not match the receipt body")

    if public_key is not None:
        if key_fingerprint(public_key) != obj["signer_fingerprint"]:
            raise ReceiptValidationError("signer_fingerprint", "does not match the supplied key")
        result = verify_canonical_bytes(stamped_bytes, signature, public_key)
        if not result.ok:
            raise ReceiptValidationError("signature_b64", result.reason or "invalid")
    return obj
