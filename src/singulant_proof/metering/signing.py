"""Ed25519 signing and verification of metering records.

Signing: validate the record, canonicalize it with the primary RFC 8785 path,
sign exactly those bytes with Ed25519 (RFC 8032) via ``cryptography``.

Verification: recompute the canonical bytes from the presented record and
verify the signature against a caller-supplied public key. Any failure,
whatever its cause (altered bytes, wrong key, malformed or truncated
signature), is reported with the single reason code ``SIGNATURE_INVALID``.
Reason codes for other conditions (expiry, replay, conflicts) belong to later
Milestone 1 tasks and are not defined here.

Keys: verification accepts a public key only as PEM SubjectPublicKeyInfo
bytes supplied by the caller. Nothing here fetches a key from anywhere. The
fingerprint is the lowercase hex SHA-256 of the raw 32-byte Ed25519 public
key, which equals::

    openssl pkey -pubin -in key.pem -outform DER | tail -c 32 | sha256sum

What a valid signature means: the canonical bytes are intact and were signed
by the holder of the matching private key. It does not mean the metered
service was delivered or that any external action occurred.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from singulant_proof.metering.canonical import CanonicalizationError, canonical_bytes
from singulant_proof.metering.record import RecordValidationError, validate_record

SIGNATURE_INVALID = "SIGNATURE_INVALID"

_ED25519_RAW_KEY_LEN = 32
_ED25519_SIGNATURE_LEN = 64


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of a verification. ``reason`` is ``None`` only when ``ok``."""

    ok: bool
    reason: str | None = None

    @staticmethod
    def valid() -> "VerificationResult":
        return VerificationResult(ok=True, reason=None)

    @staticmethod
    def invalid() -> "VerificationResult":
        return VerificationResult(ok=False, reason=SIGNATURE_INVALID)


# --- keys -------------------------------------------------------------------


def generate_private_key() -> Ed25519PrivateKey:
    """Generate a fresh Ed25519 private key (local, synthetic use only)."""
    return Ed25519PrivateKey.generate()


def public_key_pem(public_key: Ed25519PublicKey) -> bytes:
    """Encode a public key as PEM SubjectPublicKeyInfo."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_public_key_pem(pem: bytes) -> Ed25519PublicKey:
    """Load an Ed25519 public key from caller-supplied PEM SPKI bytes.

    Raises ``ValueError`` for anything that is not a single, well-formed
    Ed25519 SubjectPublicKeyInfo.
    """
    if not isinstance(pem, (bytes, bytearray)):
        raise ValueError("PEM must be bytes")
    _check_single_pem_block(bytes(pem))
    try:
        key = serialization.load_pem_public_key(bytes(pem))
    except (ValueError, UnsupportedAlgorithm, TypeError) as exc:
        raise ValueError(f"not a valid PEM public key: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("public key is not Ed25519")
    # The DER inside must be exactly the 44-byte Ed25519 SPKI the key re-encodes
    # to, so no unused or ambiguous content hides inside the single block.
    der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if _pem_block_der(bytes(pem)) != der:
        raise ValueError("PEM body does not re-encode to the loaded Ed25519 key")
    return key


_PEM_BEGIN = b"-----BEGIN PUBLIC KEY-----"
_PEM_END = b"-----END PUBLIC KEY-----"
_PEM_BASE64_CHARS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


def _pem_lines(pem: bytes) -> list[bytes]:
    """Split on LF or CRLF; reject any other control characters."""
    text = pem.replace(b"\r\n", b"\n")
    if b"\r" in text:
        raise ValueError("PEM contains a bare carriage return")
    if any(ch < 0x20 and ch not in (0x0A,) for ch in text):
        raise ValueError("PEM contains control characters")
    return text.split(b"\n")


def _check_single_pem_block(pem: bytes) -> None:
    """Require exactly one ``PUBLIC KEY`` block and nothing else.

    The underlying parser stops at the first block it understands and ignores
    whatever follows; a key file with a second block, trailing data, or a
    different block type is ambiguous and is refused here before parsing.
    """
    if not pem:
        raise ValueError("PEM is empty")
    lines = _pem_lines(pem)
    # Allow only trailing empty lines produced by a final newline.
    while lines and lines[-1] == b"":
        lines.pop()
    if not lines or lines[0] != _PEM_BEGIN:
        raise ValueError("PEM must start with the PUBLIC KEY BEGIN line")
    if lines[-1] != _PEM_END:
        raise ValueError("PEM must end with the PUBLIC KEY END line; no trailing content")
    body = lines[1:-1]
    if not body:
        raise ValueError("PEM block has no body")
    if any(b"-----" in line for line in body):
        raise ValueError("PEM contains more than one block")
    for line in body:
        if not line or len(line) > 64 or any(ch not in _PEM_BASE64_CHARS for ch in line):
            raise ValueError("PEM body line is not base64")
    if pem.count(_PEM_BEGIN) != 1 or pem.count(_PEM_END) != 1:
        raise ValueError("PEM contains more than one block")


def _pem_block_der(pem: bytes) -> bytes:
    lines = _pem_lines(pem)
    body = b"".join(line for line in lines[1:] if line != _PEM_END and line != b"")
    try:
        return base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"PEM body is not valid base64: {exc}") from exc


def key_fingerprint(public_key: Ed25519PublicKey) -> str:
    """Lowercase hex SHA-256 over the raw 32-byte Ed25519 public key."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    if len(raw) != _ED25519_RAW_KEY_LEN:
        raise ValueError("unexpected raw Ed25519 key length")
    return hashlib.sha256(raw).hexdigest()


# --- sign / verify ----------------------------------------------------------


def sign_record(record: dict[str, Any], private_key: Ed25519PrivateKey) -> bytes:
    """Validate ``record``, canonicalize it, and return the Ed25519 signature.

    The signature is over exactly ``canonical_bytes(record)``. Raises
    :class:`RecordValidationError` if the record breaks the data rules.
    """
    validate_record(record)
    return private_key.sign(canonical_bytes(record))


def verify_canonical_bytes(
    canonical: bytes, signature: bytes, public_key: Ed25519PublicKey
) -> VerificationResult:
    """Verify ``signature`` over already-canonical bytes."""
    if not isinstance(canonical, (bytes, bytearray)) or not isinstance(
        signature, (bytes, bytearray)
    ):
        return VerificationResult.invalid()
    if len(signature) != _ED25519_SIGNATURE_LEN:
        return VerificationResult.invalid()
    try:
        public_key.verify(bytes(signature), bytes(canonical))
    except InvalidSignature:
        return VerificationResult.invalid()
    except (ValueError, TypeError):
        return VerificationResult.invalid()
    return VerificationResult.valid()


def verify_record(
    record: Any, signature: bytes, public_key: Ed25519PublicKey
) -> VerificationResult:
    """Validate and canonicalize ``record``, then verify ``signature``.

    A record that fails validation or cannot be canonicalized cannot have been
    signed by this module, so it is reported as ``SIGNATURE_INVALID`` rather
    than raised; callers that want the validation detail should call
    :func:`validate_record` first.
    """
    try:
        validate_record(record)
        canonical = canonical_bytes(record)
    except (RecordValidationError, CanonicalizationError):
        return VerificationResult.invalid()
    return verify_canonical_bytes(canonical, signature, public_key)
