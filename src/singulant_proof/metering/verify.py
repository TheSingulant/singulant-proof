"""Independent offline receipt verifier (Milestone 1, Task 4).

Usage::

    python -m singulant_proof.metering.verify RECEIPT_FILE --key PUBLIC_KEY_PEM
        [--now RFC3339_UTC] [--expected-fingerprint HEX64] [--json]

Reads exactly two caller-supplied files, the receipt and an Ed25519 public
key in PEM SubjectPublicKeyInfo form, and nothing else. It never fetches a
key, never opens a network connection, and imports no networking module (a
test enforces the import list). It is meant to be run on a machine with
networking disabled by someone who did not write the code.

What it checks, in order, stopping at the first failure that makes later
checks meaningless:

1. the public key file is one well-formed Ed25519 PEM block (Task 1 rules);
2. the receipt file is canonical JSON (RFC 8785 bytes, byte-for-byte);
3. the receipt structure validates and every derived field recomputes
   (Task 2 ``validate_receipt``), the signer fingerprint in the receipt
   equals the fingerprint of the supplied key, and the Ed25519 signature
   over the signed record verifies (Task 1 ``verify_record``);
4. the validity window: ``issued_at`` and ``expires_at`` from the signed
   record are compared with the evaluation time.

The evaluation time is ``--now``, an RFC 3339 UTC timestamp with the
literal ``Z`` that the caller supplies and the output echoes. Without
``--now`` the local clock is used and the expiry line is labelled
"evaluated against local clock, untrusted". M1 has no trusted time source.

Exit codes:

====  ======================================================================
 0    signature valid, key fingerprint matches, within the validity window
 2    signature valid and key matches, but outside the validity window
      (expired, or evaluation time earlier than ``issued_at``)
 1    receipt invalid: malformed, non-canonical, structure or digest
      mismatch, fingerprint mismatch, or signature does not verify
 3    usage or input error: bad arguments, unreadable file, bad PEM,
      malformed ``--now`` or ``--expected-fingerprint``
====  ======================================================================

Every report, whatever the outcome, ends with the sentence required by the
acceptance specification:

    This verifies receipt integrity and signer identity only. It does not
    verify that the metered service was delivered or that any external
    action occurred.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from singulant_proof.metering.canonical import CanonicalizationError, canonical_bytes
from singulant_proof.metering.receipt import (
    ReceiptValidationError,
    receipt_bytes,
    timestamp_key,
    validate_receipt,
)
from singulant_proof.metering.record import RecordValidationError, validate_record
from singulant_proof.metering.signing import (
    SIGNATURE_INVALID,
    key_fingerprint,
    load_public_key_pem,
    verify_canonical_bytes,
)

DISCLAIMER = (
    "This verifies receipt integrity and signer identity only. "
    "It does not verify that the metered service was delivered or that any external action occurred."
)
LOCAL_CLOCK_LABEL = "evaluated against local clock, untrusted"

EXIT_VALID = 0
EXIT_INVALID = 1
EXIT_OUTSIDE_WINDOW = 2
EXIT_USAGE = 3

WINDOW_WITHIN = "WITHIN_VALIDITY"
WINDOW_EXPIRED = "EXPIRED"
WINDOW_NOT_YET_VALID = "NOT_YET_VALID"
WINDOW_NOT_EVALUATED = "NOT_EVALUATED"

_RFC3339_UTC = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z"
)
_HEX64 = re.compile(r"[0-9a-f]{64}")
_MAX_RECEIPT_BYTES = 1_048_576
_MAX_PEM_BYTES = 16_384
# A genuine receipt nests at most: receipt object > record > details (Task 1
# caps details at 32 levels), so about 35. Anything deeper is not a receipt
# and is refused before the JSON parser or canonicalizer ever recurses on it.
_MAX_NESTING = 64


class UsageError(Exception):
    """Bad arguments or unusable input files (exit code 3)."""


@dataclass
class Report:
    receipt_file: str
    key_file: str
    key_fingerprint: str | None = None
    receipt_signer_fingerprint: str | None = None
    fingerprint_match: bool | None = None
    expected_fingerprint: str | None = None
    expected_fingerprint_match: bool | None = None
    signature: str = "INVALID"
    signature_reason: str | None = None
    receipt_id: str | None = None
    event_id: str | None = None
    subject: str | None = None
    amount_cents: str | None = None
    issued_at: str | None = None
    expires_at: str | None = None
    evaluated_at: str | None = None
    time_source: str | None = None  # "--now" or LOCAL_CLOCK_LABEL
    validity: str = WINDOW_NOT_EVALUATED
    exit_code: int = EXIT_INVALID
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "receipt_file": self.receipt_file,
            "key_file": self.key_file,
            "key_fingerprint": self.key_fingerprint,
            "receipt_signer_fingerprint": self.receipt_signer_fingerprint,
            "fingerprint_match": self.fingerprint_match,
            "expected_fingerprint": self.expected_fingerprint,
            "expected_fingerprint_match": self.expected_fingerprint_match,
            "signature": self.signature,
            "signature_reason": self.signature_reason,
            "receipt_id": self.receipt_id,
            "event_id": self.event_id,
            "subject": self.subject,
            "amount_cents": self.amount_cents,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "evaluated_at": self.evaluated_at,
            "time_source": self.time_source,
            "validity": self.validity,
            "exit_code": self.exit_code,
            "notes": list(self.notes),
            "disclaimer": DISCLAIMER,
        }

    def render(self) -> str:
        lines = [
            "singulant-proof receipt verification (offline)",
            f"receipt file:        {self.receipt_file}",
            f"public key file:     {self.key_file}",
            f"key fingerprint:     {self.key_fingerprint or '(key not loaded)'}",
        ]
        if self.receipt_signer_fingerprint is not None:
            match = "match" if self.fingerprint_match else "MISMATCH"
            lines.append(f"receipt signer:      {self.receipt_signer_fingerprint} ({match})")
        if self.expected_fingerprint is not None:
            match = "match" if self.expected_fingerprint_match else "MISMATCH"
            lines.append(f"expected fingerprint: {self.expected_fingerprint} ({match})")
        sig = f"signature:           {self.signature}"
        if self.signature_reason:
            sig += f" ({self.signature_reason})"
        lines.append(sig)
        if self.receipt_id is not None:
            lines.append(f"receipt id:          {self.receipt_id}")
            lines.append(f"event id:            {self.event_id}")
            lines.append(f"subject:             {self.subject}")
            lines.append(f"amount (USD cents):  {self.amount_cents}")
            lines.append(f"issued at:           {self.issued_at}")
            lines.append(f"expires at:          {self.expires_at}")
        if self.evaluated_at is not None:
            lines.append(f"evaluated at:        {self.evaluated_at} ({self.time_source})")
        lines.append(f"validity:            {self.validity}")
        for note in self.notes:
            lines.append(f"note:                {note}")
        lines.append(f"result:              exit code {self.exit_code}")
        lines.append("")
        lines.append(DISCLAIMER)
        return "\n".join(lines) + "\n"


def _nesting_depth(data: bytes) -> int:
    """Maximum bracket nesting of a JSON text, counted without parsing it.

    Linear scan that ignores brackets inside string literals (tracking
    backslash escapes). An unterminated or malformed text simply yields
    whatever depth it reached; the real parser reports the syntax error
    afterwards. Used only as a pre-check so hostile depth can never reach a
    recursive parser.
    """
    depth = max_depth = 0
    in_string = escaped = False
    for byte in data:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # quote
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):  # [ {
            depth += 1
            if depth > max_depth:
                max_depth = depth
                if max_depth > _MAX_NESTING:
                    return max_depth  # deep enough to refuse; stop scanning
        elif byte in (0x5D, 0x7D):  # ] }
            depth -= 1
    return max_depth


def _now_utc() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S") + f".{now.microsecond:06d}Z"


def _check_now(value: str) -> str:
    if not isinstance(value, str) or not value.isascii() or _RFC3339_UTC.fullmatch(value) is None:
        raise UsageError("--now must be an RFC 3339 UTC timestamp ending in Z, e.g. 2026-10-20T12:00:00Z")
    # Calendar validity via Task 1's record rule, applied to a throwaway record.
    try:
        validate_record({"event_id": "x", "subject": "x", "amount": "1", "issued_at": value})
    except RecordValidationError as exc:
        raise UsageError(f"--now is not a valid timestamp: {exc}") from exc
    return value


def _read_file(path: str, limit: int, what: str) -> bytes:
    p = Path(path)
    try:
        if p.is_dir():
            raise UsageError(f"{what} path is a directory: {path}")
        size = p.stat().st_size
        if size > limit:
            raise UsageError(f"{what} file is larger than {limit} bytes: {path}")
        return p.read_bytes()
    except OSError as exc:
        raise UsageError(f"cannot read {what} file {path}: {exc.strerror or exc}") from exc


def evaluate_window(issued_at: str, expires_at: str, now: str) -> str:
    """Compare ``now`` with the signed window using precision-independent ordering."""
    k_now, k_issued, k_expires = timestamp_key(now), timestamp_key(issued_at), timestamp_key(expires_at)
    if k_now < k_issued:
        return WINDOW_NOT_YET_VALID
    if k_now >= k_expires:
        return WINDOW_EXPIRED
    return WINDOW_WITHIN


def verify_files(
    receipt_path: str,
    key_path: str,
    now: str | None = None,
    expected_fingerprint: str | None = None,
) -> Report:
    """Run the full offline verification and return a :class:`Report`.

    Raises :class:`UsageError` only for problems with the inputs themselves
    (unreadable files, bad PEM, malformed ``--now``); every judgement about
    the receipt is recorded in the report rather than raised.
    """
    report = Report(receipt_file=receipt_path, key_file=key_path)

    if expected_fingerprint is not None:
        if not isinstance(expected_fingerprint, str) or _HEX64.fullmatch(expected_fingerprint) is None:
            raise UsageError("--expected-fingerprint must be 64 lowercase hex characters")
        report.expected_fingerprint = expected_fingerprint

    if now is not None:
        report.evaluated_at = _check_now(now)
        report.time_source = "--now"
    else:
        report.evaluated_at = _now_utc()
        report.time_source = LOCAL_CLOCK_LABEL

    pem = _read_file(key_path, _MAX_PEM_BYTES, "public key")
    try:
        public_key = load_public_key_pem(pem)
    except ValueError as exc:
        raise UsageError(f"public key file is not a single Ed25519 PEM SubjectPublicKeyInfo: {exc}") from exc
    report.key_fingerprint = key_fingerprint(public_key)
    if expected_fingerprint is not None:
        report.expected_fingerprint_match = report.key_fingerprint == expected_fingerprint
        if not report.expected_fingerprint_match:
            report.notes.append(
                "the supplied key does not match --expected-fingerprint; the receipt is judged against the "
                "supplied key, but the key itself is not the one the caller expected"
            )

    data = _read_file(receipt_path, _MAX_RECEIPT_BYTES, "receipt")

    # --- structure and canonical form -------------------------------------
    # Hostile input is refused before anything recursive touches it, and
    # every recursive layer is additionally guarded: a RecursionError from
    # parsing, canonicalization or validation is an invalid receipt, never
    # a traceback.
    if _nesting_depth(data) > _MAX_NESTING:
        return _invalid(report, f"receipt nests deeper than {_MAX_NESTING} levels; not a receipt")
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        return _invalid(report, f"receipt is not valid JSON: {_short(exc)}")
    try:
        if receipt_bytes(obj) != data:
            return _invalid(report, "receipt bytes are not canonical (RFC 8785); file was altered or re-serialized")
    except (CanonicalizationError, ValueError, TypeError, RecursionError) as exc:
        return _invalid(report, f"receipt cannot be canonicalized: {_short(exc)}")
    try:
        validate_receipt(obj)  # structural checks and digest recomputation, no key yet
    except (ReceiptValidationError, RecordValidationError, RecursionError) as exc:
        return _invalid(report, f"receipt structure invalid: {_short(exc)}")

    record = obj["record"]
    report.receipt_id = obj["receipt_id"]
    report.event_id = record["event_id"]
    report.subject = record["subject"]
    report.amount_cents = record["amount"]
    report.issued_at = record["issued_at"]
    report.expires_at = record["expires_at"]
    report.receipt_signer_fingerprint = obj["signer_fingerprint"]
    report.fingerprint_match = obj["signer_fingerprint"] == report.key_fingerprint

    # --- signature ----------------------------------------------------------
    if not report.fingerprint_match:
        return _invalid(report, "receipt names a different signer than the supplied key", code=SIGNATURE_INVALID)
    signature = base64.b64decode(obj["signature_b64"], validate=True)
    result = verify_canonical_bytes(canonical_bytes(record), signature, public_key)
    if not result.ok:
        return _invalid(report, "Ed25519 signature does not verify over the signed record", code=result.reason)
    report.signature = "VALID"
    report.signature_reason = None

    # --- validity window ------------------------------------------------------
    report.validity = evaluate_window(report.issued_at, report.expires_at, report.evaluated_at)
    if report.validity == WINDOW_WITHIN:
        report.exit_code = EXIT_VALID
    else:
        report.exit_code = EXIT_OUTSIDE_WINDOW
    if report.time_source == LOCAL_CLOCK_LABEL:
        report.notes.append("no --now supplied; the validity judgement depends on this machine's clock")
    if report.expected_fingerprint_match is False:
        report.exit_code = EXIT_INVALID
    return report


def _invalid(report: Report, reason: str, code: str | None = None) -> Report:
    report.signature = "INVALID"
    report.signature_reason = f"{code}: {reason}" if code else reason
    report.validity = WINDOW_NOT_EVALUATED
    report.exit_code = EXIT_INVALID
    return report


def _short(exc: BaseException) -> str:
    text = str(exc).replace("\n", " ")
    return text if len(text) <= 200 else text[:197] + "..."


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m singulant_proof.metering.verify",
        description="Verify a singulant-proof metering receipt offline against a caller-supplied public key.",
        epilog=DISCLAIMER,
    )
    parser.add_argument("receipt", help="path to the receipt file (canonical JSON bytes)")
    parser.add_argument("--key", required=True, help="path to the signer's Ed25519 public key, PEM SubjectPublicKeyInfo")
    parser.add_argument("--now", help="evaluation time, RFC 3339 UTC with Z; default: local clock, labelled untrusted")
    parser.add_argument(
        "--expected-fingerprint",
        help="64 lowercase hex characters obtained out of band; the supplied key must have this fingerprint",
    )
    parser.add_argument("--json", action="store_true", help="emit the report as JSON instead of text")
    return parser


def main(argv: Sequence[str] | None = None, out=None, err=None) -> int:
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:  # argparse already printed usage
        return EXIT_USAGE if exc.code != 0 else 0
    try:
        report = verify_files(args.receipt, args.key, now=args.now, expected_fingerprint=args.expected_fingerprint)
    except UsageError as exc:
        err.write(f"error: {exc}\n\n{DISCLAIMER}\n")
        return EXIT_USAGE
    except RecursionError:
        # Last line of defence: whatever the path, deep input is an invalid
        # receipt reported in the normal form, never a traceback.
        report = _invalid(Report(receipt_file=args.receipt, key_file=args.key),
                          "receipt nesting exceeded the interpreter's recursion limit")
    if args.json:
        out.write(json.dumps(report.as_dict(), indent=2, sort_keys=True) + "\n")
    else:
        out.write(report.render())
    return report.exit_code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
