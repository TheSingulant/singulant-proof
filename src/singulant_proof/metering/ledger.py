"""Durable, idempotent usage ledger (Milestone 1, Task 2).

Storage, all under one caller-supplied directory:

- ``ledger.jsonl``: append-only, one canonical JSON line per recorded event:
  ``{"event_id", "submitted_sha256", "record_sha256", "receipt_id",
  "receipt_b64"}`` where ``receipt_b64`` is the strict Base64 of the exact
  receipt bytes. The fsynced line is the only committed state and alone
  reproduces the receipt byte-for-byte.
- ``receipts/<receipt_id>.json``: the receipt bytes, byte-identical to the
  decoded ``receipt_b64``. File names are the receipt's own SHA-256; a raw
  ``event_id`` never appears in any path.
- ``conflicts.jsonl``: append-only log of refused ``event_id`` reuse.

Write protocol and the five frozen crash checkpoints (acceptance item 6):

=====  ==============================  =======================================
 #     checkpoint                      on-disk state if the process dies here
=====  ==============================  =======================================
 C1    before write                    nothing changed; event absent
 C2    mid-write                       torn last line; truncated on recovery;
                                       event absent
 C3    after write, before ack         line fsynced; ``acknowledge`` not
                                       called; file absent. Committed: recovery
                                       re-creates the file: one entry, one
                                       receipt
 C4    after ack, before persist       ``acknowledge`` returned once; file
                                       absent; recovery re-creates it
 C5    after receipt persist           file written via temp + rename + dir
                                       fsync; ``submit`` returns
=====  ==============================  =======================================

The acknowledgement is the call ``acknowledge(receipt_bytes)``, made exactly
once per ``RECORDED`` event, after the fsynced line and before the receipt
file. It is the externally observable boundary. ``recover()`` never calls it.

Recovery validates everything before it mutates anything. Only two conditions
are treated as crash residue and repaired: a torn trailing line (truncated)
and a leftover ``receipts/.tmp-*`` file (removed), plus a missing receipt
file for a complete line (re-created from the line). Everything else that is
inconsistent is an integrity failure: ``recover()`` raises, changes nothing,
and the ledger does not open. Nothing that could be evidence is deleted.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from singulant_proof.metering.canonical import CanonicalizationError, canonical_bytes
from singulant_proof.metering.receipt import (
    SERVICE_TIME_FIELDS,
    ReceiptValidationError,
    build_receipt,
    receipt_bytes,
    submitted_digest,
    validate_receipt,
)
from singulant_proof.metering.record import RecordValidationError, validate_record
from singulant_proof.metering.signing import sign_record, verify_record

EVENT_ID_CONFLICT = "EVENT_ID_CONFLICT"

STATUS_RECORDED = "RECORDED"
STATUS_DUPLICATE = "DUPLICATE"
STATUS_REFUSED = "REFUSED"

LEDGER_FILE = "ledger.jsonl"
RECEIPTS_DIR = "receipts"
CONFLICTS_FILE = "conflicts.jsonl"
_TMP_PREFIX = ".tmp-"
_LINE_FIELDS = frozenset(
    {"event_id", "submitted_sha256", "record_sha256", "receipt_id", "receipt_b64"}
)
_HEX = frozenset("0123456789abcdef")

# Checkpoint hook names. Hooks are optional callables invoked at the named
# point; they exist so tests and the Task 6 kill harness can stop the process
# deterministically. All five are invoked inside ``submit`` for a new event:
#
#   C1  after the receipt is built and validated, before any byte is written
#   C2  mid-write: after the first ``len(line) // 2`` bytes of the ledger line
#       are written and flushed to the OS, before the remaining bytes and
#       before fsync. A hook that raises here leaves a torn line on disk.
#   C3  after the full line is written and fsynced, before ``acknowledge``
#   C4  after ``acknowledge`` returns, before the receipt file is persisted
#   C5  after the receipt file is persisted, before ``submit`` returns
#
# The durable-write guarantee is unchanged by C2: the line is committed only
# when fsync after the final byte returns (C3); a crash at C2 is exactly the
# torn-tail case ``recover()`` truncates. The split write happens only for
# ledger lines and on every write, hook or not, so behaviour under test is
# the behaviour in use.
CP1_BEFORE_WRITE = "C1_before_write"
CP2_MID_WRITE = "C2_mid_write"
CP3_AFTER_WRITE_BEFORE_ACK = "C3_after_write_before_ack"
CP4_AFTER_ACK_BEFORE_PERSIST = "C4_after_ack_before_persist"
CP5_AFTER_PERSIST = "C5_after_persist"

Clock = Callable[[], datetime]
Acknowledge = Callable[[bytes], None]


class LedgerIntegrityError(RuntimeError):
    """The ledger or receipt store is inconsistent; nothing was changed."""


def format_utc(moment: datetime) -> str:
    """RFC 3339 UTC with microseconds and the literal ``Z``."""
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("clock must return an aware datetime")
    utc = moment.astimezone(timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S") + f".{utc.microsecond:06d}Z"


@dataclass(frozen=True)
class LedgerEntry:
    event_id: str
    submitted_sha256: str
    record_sha256: str
    receipt_id: str
    receipt_bytes: bytes = field(repr=False)


@dataclass(frozen=True)
class SubmitResult:
    """Outcome of ``Ledger.submit``: ``RECORDED``, ``DUPLICATE`` or ``REFUSED``.

    For the first two, ``receipt_bytes`` are the exact committed receipt
    bytes. For ``REFUSED``, ``reason`` is ``EVENT_ID_CONFLICT``.
    """

    status: str
    event_id: str
    reason: str | None = None
    receipt_id: str | None = None
    receipt_bytes: bytes | None = None

    @property
    def ok(self) -> bool:
        return self.status != STATUS_REFUSED


class Ledger:
    """Single-writer, append-only metering ledger. Not safe for concurrent writers."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        private_key: Ed25519PrivateKey,
        validity: timedelta,
        acknowledge: Acknowledge,
        clock: Clock | None = None,
        hooks: dict[str, Callable[[], None]] | None = None,
    ) -> None:
        if not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError("private_key must be an Ed25519PrivateKey object")
        if not isinstance(validity, timedelta) or validity <= timedelta(0):
            raise ValueError("validity must be a positive timedelta")
        if not callable(acknowledge):
            raise TypeError("acknowledge must be a callable taking the receipt bytes")
        self._root = Path(path)
        self._private_key = private_key
        self._public_key = private_key.public_key()
        self._validity = validity
        self._acknowledge = acknowledge
        self._clock: Clock = clock or (lambda: datetime.now(timezone.utc))
        self._hooks = dict(hooks or {})
        self._index: dict[str, LedgerEntry] = {}
        self._order: list[str] = []
        self._root.mkdir(parents=True, exist_ok=True)
        (self._root / RECEIPTS_DIR).mkdir(exist_ok=True)
        self.recover()

    # --- paths -------------------------------------------------------------

    @property
    def root(self) -> Path:
        return self._root

    @property
    def ledger_path(self) -> Path:
        return self._root / LEDGER_FILE

    @property
    def receipts_dir(self) -> Path:
        return self._root / RECEIPTS_DIR

    @property
    def conflicts_path(self) -> Path:
        return self._root / CONFLICTS_FILE

    def _receipt_path(self, receipt_id: str) -> Path:
        if len(receipt_id) != 64 or any(c not in _HEX for c in receipt_id):
            raise ValueError("receipt_id must be 64 lowercase hex characters")
        return self.receipts_dir / f"{receipt_id}.json"

    def _checkpoint(self, name: str) -> None:
        hook = self._hooks.get(name)
        if hook is not None:
            hook()

    # --- public API ----------------------------------------------------------

    def submit(self, record: Any) -> SubmitResult:
        """Record a metering event once; see the module docstring."""
        if isinstance(record, dict):
            for fld in SERVICE_TIME_FIELDS:
                if fld in record:
                    raise RecordValidationError(fld, "set by the metering service, not the submitter")
        validate_record(record)
        event_id = record["event_id"]
        digest = submitted_digest(record)

        existing = self._index.get(event_id)
        if existing is not None:
            if existing.submitted_sha256 == digest:
                return SubmitResult(
                    status=STATUS_DUPLICATE,
                    event_id=event_id,
                    receipt_id=existing.receipt_id,
                    receipt_bytes=existing.receipt_bytes,
                )
            self._log_conflict(event_id, existing.submitted_sha256, digest)
            return SubmitResult(status=STATUS_REFUSED, event_id=event_id, reason=EVENT_ID_CONFLICT)

        # C1: everything built and validated in memory, nothing on disk changed.
        now = self._clock()
        signed = dict(record)
        signed["issued_at"] = format_utc(now)
        signed["expires_at"] = format_utc(now + self._validity)
        validate_record(signed)
        signature = sign_record(signed, self._private_key)
        receipt = build_receipt(signed, signature, self._public_key)
        validate_receipt(receipt, self._public_key)
        data = receipt_bytes(receipt)
        entry = LedgerEntry(
            event_id, digest, receipt["record_sha256"], receipt["receipt_id"], data
        )
        line = _encode_line(entry)
        self._checkpoint(CP1_BEFORE_WRITE)

        # C2 is invoked inside _append_line; C3 is reached when it returns.
        self._append_line(self.ledger_path, line, mid_write=CP2_MID_WRITE)
        self._index[event_id] = entry
        self._order.append(event_id)
        self._checkpoint(CP3_AFTER_WRITE_BEFORE_ACK)

        # The acknowledgement boundary: exactly once, after the fsynced line.
        self._acknowledge(data)
        self._checkpoint(CP4_AFTER_ACK_BEFORE_PERSIST)

        self._persist_receipt(entry.receipt_id, data)
        self._checkpoint(CP5_AFTER_PERSIST)
        return SubmitResult(
            status=STATUS_RECORDED,
            event_id=event_id,
            receipt_id=entry.receipt_id,
            receipt_bytes=data,
        )

    def entries(self) -> list[LedgerEntry]:
        return [self._index[e] for e in self._order]

    def receipt_bytes(self, event_id: str) -> bytes | None:
        entry = self._index.get(event_id)
        return None if entry is None else entry.receipt_bytes

    def recover(self) -> None:
        """Validate the whole store, then repair only crash residue.

        Phase 1 (read-only): parse and verify every complete ledger line;
        check every receipt file against its line; detect orphans. Any
        failure raises :class:`LedgerIntegrityError` before any mutation.
        Phase 2 (mutations): truncate a torn trailing line, delete
        ``.tmp-*`` files, re-create missing receipt files from their lines.
        Idempotent.
        """
        # ---- phase 1: validate, no writes ------------------------------------
        entries: list[LedgerEntry] = []
        index: dict[str, LedgerEntry] = {}
        data = self.ledger_path.read_bytes() if self.ledger_path.exists() else b""
        complete_len = data.rfind(b"\n") + 1
        complete, torn = data[:complete_len], data[complete_len:]
        for number, raw in enumerate(complete.split(b"\n")[:-1] if complete else [], start=1):
            try:
                entry = self._decode_line(number, raw)
            except LedgerIntegrityError:
                raise
            except (
                CanonicalizationError,
                ReceiptValidationError,
                RecordValidationError,
                UnicodeError,
                ValueError,
                TypeError,
                KeyError,
            ) as exc:
                # Any other failure decoding committed data is still an
                # integrity failure under the Task 2 contract; nothing has
                # been mutated yet because this is phase 1.
                raise LedgerIntegrityError(
                    f"ledger line {number}: malformed committed data: {type(exc).__name__}: {exc}"
                ) from exc
            if entry.event_id in index:
                raise LedgerIntegrityError(f"ledger line {number}: event_id recorded twice")
            index[entry.event_id] = entry
            entries.append(entry)

        missing: list[LedgerEntry] = []
        tmp_files: list[Path] = []
        by_receipt_id = {e.receipt_id: e for e in entries}
        for child in sorted(self.receipts_dir.iterdir()):
            if child.name.startswith(_TMP_PREFIX):
                tmp_files.append(child)
                continue
            if child.suffix != ".json" or child.stem not in by_receipt_id:
                raise LedgerIntegrityError(
                    f"receipt file {child.name} has no ledger line; nothing changed"
                )
            if child.read_bytes() != by_receipt_id[child.stem].receipt_bytes:
                raise LedgerIntegrityError(
                    f"receipt file {child.name} differs from its ledger line; nothing changed"
                )
        for entry in entries:
            if not self._receipt_path(entry.receipt_id).exists():
                missing.append(entry)

        # ---- phase 2: repair crash residue only ------------------------------
        if torn:
            with open(self.ledger_path, "r+b") as fh:
                fh.truncate(complete_len)
                fh.flush()
                os.fsync(fh.fileno())
            self._fsync_dir(self._root)
        for tmp in tmp_files:
            tmp.unlink()
        for entry in missing:
            self._persist_receipt(entry.receipt_id, entry.receipt_bytes)
        if tmp_files or missing:
            self._fsync_dir(self.receipts_dir)

        self._index = index
        self._order = [e.event_id for e in entries]

    # --- internals ---------------------------------------------------------

    def _decode_line(self, number: int, raw: bytes) -> LedgerEntry:
        where = f"ledger line {number}"
        try:
            outer = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)
        except (UnicodeDecodeError, ValueError) as exc:
            raise LedgerIntegrityError(f"{where}: not valid JSON: {exc}") from exc
        if not isinstance(outer, dict) or set(outer) != _LINE_FIELDS:
            raise LedgerIntegrityError(f"{where}: unexpected field set")
        if not all(isinstance(v, str) for v in outer.values()):
            raise LedgerIntegrityError(f"{where}: non-string field")
        if canonical_bytes(outer) != raw:
            raise LedgerIntegrityError(f"{where}: not in canonical form")
        try:
            data = base64.b64decode(outer["receipt_b64"], validate=True)
        except (binascii.Error, ValueError) as exc:
            raise LedgerIntegrityError(f"{where}: receipt_b64 is not strict Base64") from exc
        if base64.b64encode(data).decode("ascii") != outer["receipt_b64"]:
            raise LedgerIntegrityError(f"{where}: receipt_b64 is not canonical")
        try:
            receipt = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
        except (UnicodeDecodeError, ValueError) as exc:
            raise LedgerIntegrityError(f"{where}: receipt bytes are not valid JSON") from exc
        if receipt_bytes(receipt) != data:
            raise LedgerIntegrityError(f"{where}: receipt bytes are not canonical")
        try:
            validate_receipt(receipt, self._public_key)
        except (ReceiptValidationError, RecordValidationError) as exc:
            raise LedgerIntegrityError(f"{where}: receipt invalid: {exc}") from exc
        signature = base64.b64decode(receipt["signature_b64"], validate=True)
        if not verify_record(receipt["record"], signature, self._public_key).ok:
            raise LedgerIntegrityError(f"{where}: receipt signature does not verify")
        if outer["event_id"] != receipt["record"]["event_id"]:
            raise LedgerIntegrityError(f"{where}: outer event_id disagrees with receipt")
        recomputed = submitted_digest(receipt["record"])
        if not (outer["submitted_sha256"] == receipt["submitted_sha256"] == recomputed):
            raise LedgerIntegrityError(f"{where}: submitted_sha256 disagrees with receipt or recomputation")
        if outer["record_sha256"] != receipt["record_sha256"]:
            raise LedgerIntegrityError(f"{where}: outer record_sha256 disagrees with receipt")
        if outer["receipt_id"] != receipt["receipt_id"]:
            raise LedgerIntegrityError(f"{where}: outer receipt_id disagrees with receipt")
        return LedgerEntry(
            outer["event_id"], outer["submitted_sha256"], outer["record_sha256"],
            outer["receipt_id"], data,
        )

    def _append_line(self, path: Path, line: bytes, mid_write: str | None = None) -> None:
        """Append and fsync one complete line.

        With ``mid_write`` set (ledger lines), the line is written in two
        parts: the first ``len(line) // 2`` bytes, a flush, the named
        checkpoint hook, then the rest, a flush and fsync. The line is durable
        only after the final fsync, exactly as with a single write.
        """
        existed = path.exists()
        with open(path, "ab") as fh:
            if mid_write is None:
                fh.write(line)
            else:
                split = len(line) // 2
                fh.write(line[:split])
                fh.flush()
                self._checkpoint(mid_write)
                fh.write(line[split:])
            fh.flush()
            os.fsync(fh.fileno())
        if not existed:
            self._fsync_dir(path.parent)

    def _persist_receipt(self, receipt_id: str, data: bytes) -> Path:
        target = self._receipt_path(receipt_id)
        tmp = target.parent / f"{_TMP_PREFIX}{receipt_id}"
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
        self._fsync_dir(target.parent)
        return target

    def _log_conflict(self, event_id: str, stored: str, offending: str) -> None:
        line = canonical_bytes(
            {
                "logged_at": format_utc(self._clock()),
                "event_id": event_id,
                "stored_submitted_sha256": stored,
                "offending_submitted_sha256": offending,
            }
        ) + b"\n"
        self._append_line(self.conflicts_path, line)

    @staticmethod
    def _fsync_dir(directory: Path) -> None:
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _encode_line(entry: LedgerEntry) -> bytes:
    return canonical_bytes(
        {
            "event_id": entry.event_id,
            "submitted_sha256": entry.submitted_sha256,
            "record_sha256": entry.record_sha256,
            "receipt_id": entry.receipt_id,
            "receipt_b64": base64.b64encode(entry.receipt_bytes).decode("ascii"),
        }
    ) + b"\n"


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out
