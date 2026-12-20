"""Tamper, replay and expiry refusals for presented receipts (Milestone 1, Task 5).

``admit(presented, public_key, now, reference)`` decides whether a receipt
*presented* by a caller may be relied on, and if not, says why with one
distinct reason code. It combines Task 1 signature verification, Task 2
receipt validation, Task 4's window evaluation, and a *reference store* of
receipts the metering service actually issued (normally the Task 2 ledger),
which is what makes altered-field attribution and replay detection possible.

Reason codes defined here (Task 5):

==================  ==========================================================
AMOUNT_ALTERED      the presented record is not authentically signed, and it
                    differs from the issued record for the same event only
                    in ``amount``
SUBJECT_ALTERED     same, differing only in ``subject``
RECORD_REPLAYED     the presented receipt *is* authentically signed, but the
                    same ``event_id`` was issued with different canonical
                    bytes: a second record is being passed off under an
                    event that already has a receipt
RECORD_EXPIRED      authentic, matches the issued record, but ``now`` is at
                    or past ``expires_at``
RECORD_NOT_YET_VALID authentic and matching, but ``now`` is before
                    ``issued_at``
RECORD_UNKNOWN      authentic (signed by the key) but issuance cannot be
                    confirmed: either the reference store has no receipt for
                    this ``event_id``, or no reference store was supplied at
                    all. Admission fails closed; a valid signature alone does
                    not show that this service recorded this event
==================  ==========================================================

Re-used, not redefined: ``SIGNATURE_INVALID`` (Task 1) for any inauthentic
receipt whose alteration cannot be attributed to exactly one of ``amount``
or ``subject`` (several fields changed, timestamps edited, signature bytes
damaged, structure broken, no reference available), and
``EVENT_ID_CONFLICT`` (Task 2), which is the *submission*-side refusal for
the same reuse that ``RECORD_REPLAYED`` catches on the *presentation* side.

The issuance reference is required. Task 4 is the signature-only verifier;
Task 5 is the stronger, issuance-backed decision, and it never degrades into
Task 4 when its reference is missing. ``reference=None`` therefore admits
nothing: an authentic receipt is refused ``RECORD_UNKNOWN`` and an
inauthentic one ``SIGNATURE_INVALID`` (no attribution is possible without
the issued record to compare against).

Precedence. Authenticity is decided first, because an attacker who alters a
field cannot also produce a valid signature. For an inauthentic receipt the
diff against the issued record is attributed in the order amount, subject,
otherwise ``SIGNATURE_INVALID``. For an authentic receipt the order is
replay, then expiry, then not-yet-valid. Presenting byte-identical receipt
bytes a second time is not a replay: that is a legitimate re-verification,
consistent with Task 2's idempotent retry.

Each check lives in its own function (``_check_amount``, ``_check_subject``,
``_check_replay``, ``_check_expiry``, ``_check_not_yet_valid``) so that the
test suite can disable exactly one and show the corresponding refusal
disappears, as acceptance item 5 requires. Nothing here writes to disk,
opens a network connection, or changes any earlier task's behaviour.

What an admission establishes: the presented bytes are the exact canonical
bytes of a receipt the key signed, they match what the service recorded for
that event, and the chosen time lies in the signed window. It does not
establish that the metered service was delivered or that any external
action occurred.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from singulant_proof.metering.canonical import CanonicalizationError, canonical_bytes
from singulant_proof.metering.receipt import (
    ReceiptValidationError,
    receipt_bytes,
    timestamp_key,
    validate_receipt,
)
from singulant_proof.metering.record import RecordValidationError
from singulant_proof.metering.signing import SIGNATURE_INVALID, key_fingerprint, verify_canonical_bytes

AMOUNT_ALTERED = "AMOUNT_ALTERED"
SUBJECT_ALTERED = "SUBJECT_ALTERED"
RECORD_REPLAYED = "RECORD_REPLAYED"
RECORD_EXPIRED = "RECORD_EXPIRED"
RECORD_NOT_YET_VALID = "RECORD_NOT_YET_VALID"
RECORD_UNKNOWN = "RECORD_UNKNOWN"

TASK5_REASONS = frozenset(
    {AMOUNT_ALTERED, SUBJECT_ALTERED, RECORD_REPLAYED, RECORD_EXPIRED, RECORD_NOT_YET_VALID, RECORD_UNKNOWN}
)

_MAX_NESTING = 64
_SERVICE_FIELDS = ("issued_at", "expires_at")


class ReferenceStore(Protocol):
    """Receipts the service actually issued, by event id."""

    def issued_receipt(self, event_id: str) -> bytes | None: ...


class LedgerReference:
    """Adapter from a Task 2 ``Ledger`` (or any object with ``entries()``)."""

    def __init__(self, ledger: Any) -> None:
        self._ledger = ledger

    def issued_receipt(self, event_id: str) -> bytes | None:
        return self._ledger.receipt_bytes(event_id)


class MappingReference:
    """Adapter from an in-memory mapping ``event_id -> receipt bytes``."""

    def __init__(self, items: dict[str, bytes] | Iterable[tuple[str, bytes]]) -> None:
        self._items = dict(items)

    def issued_receipt(self, event_id: str) -> bytes | None:
        return self._items.get(event_id)


@dataclass(frozen=True)
class Admission:
    ok: bool
    reason: str | None = None
    detail: str | None = None
    event_id: str | None = None
    receipt_id: str | None = None
    changed_fields: tuple[str, ...] = ()
    checks: tuple[str, ...] = field(default=())  # names of checks that ran, in order

    @staticmethod
    def admitted(event_id: str, receipt_id: str, checks: tuple[str, ...]) -> "Admission":
        return Admission(True, None, None, event_id, receipt_id, (), checks)


# --- individual checks (each independently disable-able by the tests) ----------

def _check_amount(presented: dict[str, Any], issued: dict[str, Any]) -> str | None:
    """AMOUNT_ALTERED when the records differ in amount and nothing else."""
    if _diff(presented, issued) == ("amount",):
        return AMOUNT_ALTERED
    return None


def _check_subject(presented: dict[str, Any], issued: dict[str, Any]) -> str | None:
    """SUBJECT_ALTERED when the records differ in subject and nothing else."""
    if _diff(presented, issued) == ("subject",):
        return SUBJECT_ALTERED
    return None


def _check_replay(presented_bytes: bytes, issued_bytes: bytes) -> str | None:
    """RECORD_REPLAYED when an authentic receipt reuses an event with different bytes."""
    if presented_bytes != issued_bytes:
        return RECORD_REPLAYED
    return None


def _check_expiry(record: dict[str, Any], now: str) -> str | None:
    """RECORD_EXPIRED when now is at or after expires_at (exclusive expiry)."""
    if timestamp_key(now) >= timestamp_key(record["expires_at"]):
        return RECORD_EXPIRED
    return None


def _check_not_yet_valid(record: dict[str, Any], now: str) -> str | None:
    """RECORD_NOT_YET_VALID when now is before issued_at."""
    if timestamp_key(now) < timestamp_key(record["issued_at"]):
        return RECORD_NOT_YET_VALID
    return None


CHECKS: dict[str, Callable[..., str | None]] = {
    "amount": _check_amount,
    "subject": _check_subject,
    "replay": _check_replay,
    "expiry": _check_expiry,
    "not_yet_valid": _check_not_yet_valid,
}


# --- helpers -------------------------------------------------------------------

def _diff(a: dict[str, Any], b: dict[str, Any]) -> tuple[str, ...]:
    """Record fields whose values differ, service timestamps ignored, sorted."""
    keys = (set(a) | set(b)) - set(_SERVICE_FIELDS)
    return tuple(sorted(k for k in keys if a.get(k) != b.get(k)))


def _nesting_depth(data: bytes) -> int:
    depth = max_depth = 0
    in_string = escaped = False
    for byte in data:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):
            depth += 1
            if depth > max_depth:
                max_depth = depth
                if max_depth > _MAX_NESTING:
                    return max_depth
        elif byte in (0x5D, 0x7D):
            depth -= 1
    return max_depth


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _parse_loose(data: bytes) -> dict[str, Any] | None:
    """Parse presented bytes as JSON without requiring canonical form or validity.

    Used only to recover the presented ``record`` for attribution when the
    receipt is inauthentic. Returns ``None`` when nothing usable is there.
    """
    if _nesting_depth(data) > _MAX_NESTING:
        return None
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def _parse_issued(issued_bytes: bytes) -> dict[str, Any] | None:
    try:
        obj = json.loads(issued_bytes.decode("utf-8"), object_pairs_hook=_no_duplicates)
        validate_receipt(obj)
        if receipt_bytes(obj) != issued_bytes:
            return None
        return obj
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError,
            ReceiptValidationError, RecordValidationError, CanonicalizationError):
        return None


def _authentic(data: bytes, public_key: Ed25519PublicKey) -> tuple[dict[str, Any] | None, str | None]:
    """Return (receipt, None) if the bytes are a canonical, valid receipt signed by the key, else (None, why)."""
    if _nesting_depth(data) > _MAX_NESTING:
        return None, "nesting too deep"
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        return None, f"not JSON: {_short(exc)}"
    try:
        if receipt_bytes(obj) != data:
            return None, "not canonical bytes"
    except (CanonicalizationError, ValueError, TypeError, RecursionError) as exc:
        return None, f"not canonicalizable: {_short(exc)}"
    try:
        validate_receipt(obj)
    except (ReceiptValidationError, RecordValidationError, RecursionError) as exc:
        return None, f"structure invalid: {_short(exc)}"
    if obj["signer_fingerprint"] != key_fingerprint(public_key):
        return None, "signer fingerprint differs from the supplied key"
    signature = base64.b64decode(obj["signature_b64"], validate=True)
    if not verify_canonical_bytes(canonical_bytes(obj["record"]), signature, public_key).ok:
        return None, "signature does not verify over the record"
    return obj, None


def _short(exc: BaseException) -> str:
    text = str(exc).replace("\n", " ")
    return text if len(text) <= 160 else text[:157] + "..."


# --- the decision ----------------------------------------------------------------

def admit(
    presented: bytes,
    public_key: Ed25519PublicKey,
    now: str,
    reference: ReferenceStore | None,
) -> Admission:
    """Decide whether ``presented`` receipt bytes may be relied on at time ``now``.

    ``now`` is an RFC 3339 UTC ``Z`` timestamp the caller chooses (Task 4
    semantics: the caller, not this code, is responsible for its source).
    ``reference`` supplies the receipt the service issued for each event and
    is required for any admission: with ``None`` the decision fails closed
    (``RECORD_UNKNOWN`` for an authentic receipt, ``SIGNATURE_INVALID`` for
    an inauthentic one) and never returns ``ok=True``.
    """
    if not isinstance(presented, (bytes, bytearray)):
        return Admission(False, SIGNATURE_INVALID, "presented receipt must be bytes")
    data = bytes(presented)
    checks: list[str] = ["authenticity"]
    receipt, why = _authentic(data, public_key)

    if receipt is None:
        # Inauthentic. Attribute the alteration against the issued record if we can.
        loose = _parse_loose(data)
        record = loose.get("record") if isinstance(loose, dict) else None
        event_id = record.get("event_id") if isinstance(record, dict) else None
        if reference is not None and isinstance(event_id, str) and isinstance(record, dict):
            issued_bytes = reference.issued_receipt(event_id)
            issued = _parse_issued(issued_bytes) if issued_bytes is not None else None
            if issued is not None:
                diff = _diff(record, issued["record"])
                checks.append("amount")
                reason = _check_amount(record, issued["record"])
                if reason is None:
                    checks.append("subject")
                    reason = _check_subject(record, issued["record"])
                if reason is not None:
                    return Admission(False, reason, f"{why}; differs from issued record in {diff}",
                                     event_id, None, diff, tuple(checks))
                return Admission(False, SIGNATURE_INVALID,
                                 f"{why}; differs from issued record in {diff or ('<non-record bytes>',)}",
                                 event_id, None, diff, tuple(checks))
        return Admission(False, SIGNATURE_INVALID, why, event_id if isinstance(event_id, str) else None,
                         None, (), tuple(checks))

    # Authentic: signed by the key, canonical, structurally valid.
    record = receipt["record"]
    event_id, receipt_id = record["event_id"], receipt["receipt_id"]
    checks.append("issuance")
    if reference is None:
        # Fail closed: a valid signature alone does not show this service
        # recorded this event, and replay cannot be ruled out.
        return Admission(False, RECORD_UNKNOWN,
                         "no issuance reference supplied; admission requires the issued receipt for this event",
                         event_id, receipt_id, (), tuple(checks))
    issued_bytes = reference.issued_receipt(event_id)
    if issued_bytes is None:
        return Admission(False, RECORD_UNKNOWN, "no issued receipt for this event in the reference store",
                         event_id, receipt_id, (), tuple(checks))
    checks.append("replay")
    reason = _check_replay(data, issued_bytes)
    if reason is not None:
        issued = _parse_issued(issued_bytes)
        diff = _diff(record, issued["record"]) if issued else ()
        return Admission(False, reason,
                         "authentically signed, but this event was issued with different bytes"
                         + (f"; differs in {diff}" if diff else "; differs only in service timestamps or signature"),
                         event_id, receipt_id, diff, tuple(checks))
    checks.append("expiry")
    reason = _check_expiry(record, now)
    if reason is not None:
        return Admission(False, reason, f"now {now} is at or after expires_at {record['expires_at']}",
                         event_id, receipt_id, (), tuple(checks))
    checks.append("not_yet_valid")
    reason = _check_not_yet_valid(record, now)
    if reason is not None:
        return Admission(False, reason, f"now {now} is before issued_at {record['issued_at']}",
                         event_id, receipt_id, (), tuple(checks))
    return Admission.admitted(event_id, receipt_id, tuple(checks))
