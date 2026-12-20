"""Reconciled monthly usage export (Milestone 1, Task 7).

An export is a directory for one UTC calendar month, built offline from the
Task 2 metering ledger and the Task 3 credit journal (opened through the
Task 7 anchor), containing the records themselves, the receipts, exact
accounting totals, integrity evidence and the metadata needed to check all
of it later with nothing but the export and the signer's public key::

    export-YYYY-MM/
      manifest.json      canonical JSON: period, totals, digests, file list
      metering.jsonl     the exact ledger lines whose receipt was issued in the period
      receipts/<id>.json the exact receipt bytes for those lines
      credits.jsonl      the exact journal lines recorded in the period
      summary.txt        the same totals, for people

Everything is byte-exact and deterministic: the same stores and the same
``generated_at`` produce the same bytes. Record membership is decided by the
signed ``issued_at`` of a receipt and the ``recorded_at`` of a journal line,
compared with Task 2's precision-independent ordering; the period is
``[YYYY-MM-01T00:00:00Z, next month)``.

Totals equal the ledger to the unit (acceptance item 7): the metering total
is the sum of the exported receipts' ``amount`` in cents; the credit totals
are per kind over the exported journal lines; and the accounting identity
``purchases - debits - usage_debits + refunds == sum(end - start balances)``
is recomputed and must be zero residual. Every usage debit in the export is
matched to its receipt. The manifest also carries the journal head and the
anchor's head and file digest at generation, so the Principal's independent
record of the export (the manifest's SHA-256) binds the journal head.

``generate_export`` is read-only on the stores: it refuses to run on a store
with crash residue (a torn tail, a pending anchor) rather than repairing it,
so that an export never has side effects on evidence. It writes into a
temporary directory and renames it into place only after the manifest, the
last file written, is fsynced; an interrupted generation leaves no
``export-YYYY-MM`` directory, and a stale temporary directory from a previous
interruption is removed before the next attempt.

``verify_export`` checks an export with the public key alone: file digests
against the manifest, every receipt's signature and structure (Task 1 and
Task 2 rules), period membership, duplicates, the credit chain inside the
export, per-account balance continuity, and the totals. Optionally it also
checks the manifest's digest and the journal head against values the caller
retained independently. Every failure has a reason code.

Not established: that any purchase was paid for or any metered service
delivered; the export is an exact, verifiable account of synthetic records.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from singulant_proof.metering.anchor import (
    JOURNAL_HEAD_MISMATCH,
    AnchoredCreditLedger,
    AnchorError,
    AnchorStore,
    journal_head_from_bytes,
)
from singulant_proof.metering.canonical import CanonicalizationError, canonical_bytes
from singulant_proof.metering.credits import (
    JOURNAL_FILE,
    KIND_DEBIT,
    KIND_PURCHASE,
    KIND_REFUND,
    KIND_USAGE_DEBIT,
    METERING_PREFIX,
    CreditEntry,
    CreditIntegrityError,
)
from singulant_proof.metering.ledger import LEDGER_FILE, RECEIPTS_DIR
from singulant_proof.metering.receipt import (
    ReceiptValidationError,
    receipt_bytes,
    submitted_digest,
    timestamp_key,
    validate_receipt,
)
from singulant_proof.metering.record import RecordValidationError, is_money_string
from singulant_proof.metering.signing import (
    SIGNATURE_INVALID,
    key_fingerprint,
    load_public_key_pem,
    verify_record,
)

EXPORT_VERSION = 1
MANIFEST_FILE = "manifest.json"
METERING_FILE = "metering.jsonl"
CREDITS_FILE = "credits.jsonl"
SUMMARY_FILE = "summary.txt"
RECEIPTS_SUBDIR = "receipts"
_TMP_PREFIX = ".tmp-"

DISCLAIMER = (
    "This export is an exact account of synthetic metering records and synthetic credit movements. "
    "It does not show that any purchase was paid for or that any metered service was delivered."
)

# Reason codes (new unless noted).
STORE_UNRECOVERED = "STORE_UNRECOVERED"
EXPORT_EXISTS = "EXPORT_EXISTS"
EXPORT_FILE_MISSING = "EXPORT_FILE_MISSING"
EXPORT_MALFORMED = "EXPORT_MALFORMED"
EXPORT_MANIFEST_MISMATCH = "EXPORT_MANIFEST_MISMATCH"
EXPORT_DIGEST_MISMATCH = "EXPORT_DIGEST_MISMATCH"
EXPORT_UNLISTED_FILE = "EXPORT_UNLISTED_FILE"
EXPORT_RECORD_OUTSIDE_PERIOD = "EXPORT_RECORD_OUTSIDE_PERIOD"
EXPORT_DUPLICATE_ENTRY = "EXPORT_DUPLICATE_ENTRY"
EXPORT_CHAIN_BROKEN = "EXPORT_CHAIN_BROKEN"
EXPORT_TOTALS_MISMATCH = "EXPORT_TOTALS_MISMATCH"
EXPORT_ANCHOR_MISMATCH = "EXPORT_ANCHOR_MISMATCH"
# SIGNATURE_INVALID is re-used from Task 1 for any receipt that fails verification.

EX1_AFTER_RECORDS_BEFORE_MANIFEST = "EX1_after_records_before_manifest"
EX2_AFTER_MANIFEST_BEFORE_RENAME = "EX2_after_manifest_before_rename"

_HEX = frozenset("0123456789abcdef")
_MAX_NESTING = 64  # same bound as the Task 4 verifier; no legitimate export file nests deeper than 6
_RECEIPT_PATH = re.compile(r"receipts/[0-9a-f]{64}\.json")
_ROOT_FILES = frozenset({METERING_FILE, CREDITS_FILE, SUMMARY_FILE})
_LEDGER_LINE_FIELDS = frozenset({"event_id", "submitted_sha256", "record_sha256", "receipt_id", "receipt_b64"})
_JOURNAL_LINE_FIELDS = frozenset(
    {"seq", "op_id", "kind", "account", "amount", "refers_to", "event_id", "receipt_id", "balance_after", "recorded_at", "prev_sha256"}
)
_KINDS = (KIND_PURCHASE, KIND_DEBIT, KIND_USAGE_DEBIT, KIND_REFUND)
_MAX_FILE_BYTES = 64 * 1024 * 1024


class ExportError(RuntimeError):
    def __init__(self, reason: str, message: str) -> None:
        self.reason = reason
        super().__init__(f"{reason}: {message}")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _nesting_depth(data: bytes) -> int:
    """Maximum bracket nesting of a JSON text, counted without parsing it (as in the Task 4 verifier).

    Linear scan ignoring brackets inside string literals; stops as soon as the
    bound is exceeded so hostile depth never reaches the recursive parser.
    """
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


def _parse_json(data: bytes, where: str, reason: str = EXPORT_MALFORMED) -> Any:
    """Strict JSON parse of untrusted bytes: nesting bound first, then duplicate-key rejection.

    Every failure, including a ``RecursionError`` from a parser or
    canonicalizer that was reached anyway, is an :class:`ExportError`.
    """
    if _nesting_depth(data) > _MAX_NESTING:
        raise ExportError(reason, f"{where}: JSON nested deeper than {_MAX_NESTING} levels")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ExportError(reason, f"{where}: not valid JSON: {type(exc).__name__}") from exc


def listed_path_is_allowed(name: Any) -> bool:
    """A manifest file entry is exactly one of the three root files or ``receipts/<64 lowercase hex>.json``."""
    return isinstance(name, str) and (name in _ROOT_FILES or _RECEIPT_PATH.fullmatch(name) is not None)


def _confined_file(export_dir: Path, name: str) -> Path:
    """Resolve a validated listed name to a regular file inside the export directory, or refuse.

    ``name`` has already passed :func:`listed_path_is_allowed`, so it contains
    no ``..``, no absolute prefix and at most one fixed subdirectory. The
    resolved path is additionally required to stay under the resolved export
    root, and symbolic links anywhere on the way are refused, so a link planted
    inside the export cannot make the verifier read bytes from elsewhere.
    """
    root = export_dir.resolve(strict=True)
    path = export_dir / name
    for candidate in (path, *([path.parent] if "/" in name else [])):
        if candidate.is_symlink():
            raise ExportError(EXPORT_MALFORMED, f"{name}: symbolic links are not permitted inside an export")
    resolved = path.resolve(strict=False)
    if not resolved.is_relative_to(root) or resolved.relative_to(root).as_posix() != name:
        raise ExportError(EXPORT_MALFORMED, f"{name}: resolves outside the export directory")
    return path


# --- period ------------------------------------------------------------------------


def month_bounds(year: int, month: int) -> tuple[str, str]:
    """``(start, end)`` RFC 3339 UTC strings; ``end`` is the first instant of the next month."""
    if not isinstance(year, int) or not isinstance(month, int) or not 1 <= month <= 12 or not 1 <= year <= 9999:
        raise ValueError("year must be 1..9999 and month 1..12")
    ny, nm = (year + 1, 1) if month == 12 else (year, month + 1)
    return f"{year:04d}-{month:02d}-01T00:00:00Z", f"{ny:04d}-{nm:02d}-01T00:00:00Z"


def in_period(timestamp: str, start: str, end: str) -> bool:
    key = timestamp_key(timestamp)
    return timestamp_key(start) <= key < timestamp_key(end)


# --- strict read-only decoding of store lines -------------------------------------------


@dataclass(frozen=True)
class MeteringLine:
    event_id: str
    receipt_id: str
    amount: int
    subject: str
    issued_at: str
    receipt: dict[str, Any] = field(repr=False)
    receipt_bytes: bytes = field(repr=False)
    line_bytes: bytes = field(repr=False)


def decode_ledger_line(raw: bytes, public_key: Ed25519PublicKey, where: str) -> MeteringLine:
    """Decode one Task 2 ledger line with the Task 2 rules, verifying the receipt against ``public_key``.

    Any failure is :class:`ExportError`; signature or receipt failures carry ``SIGNATURE_INVALID``.
    """
    outer = _parse_json(raw, where)
    try:
        if not isinstance(outer, dict) or set(outer) != _LEDGER_LINE_FIELDS or not all(isinstance(v, str) for v in outer.values()):
            raise ExportError(EXPORT_MALFORMED, f"{where}: unexpected ledger line fields")
        if canonical_bytes(outer) != raw:
            raise ExportError(EXPORT_MALFORMED, f"{where}: ledger line is not canonical")
        data = base64.b64decode(outer["receipt_b64"], validate=True)
        if base64.b64encode(data).decode("ascii") != outer["receipt_b64"]:
            raise ExportError(EXPORT_MALFORMED, f"{where}: receipt_b64 is not canonical")
        receipt = _parse_json(data, f"{where}: receipt", SIGNATURE_INVALID)
        if receipt_bytes(receipt) != data:
            raise ExportError(SIGNATURE_INVALID, f"{where}: receipt bytes are not canonical")
        validate_receipt(receipt, public_key)
        signature = base64.b64decode(receipt["signature_b64"], validate=True)
        if not verify_record(receipt["record"], signature, public_key).ok:
            raise ExportError(SIGNATURE_INVALID, f"{where}: receipt signature does not verify")
        record = receipt["record"]
        if outer["event_id"] != record["event_id"] or outer["receipt_id"] != receipt["receipt_id"]:
            raise ExportError(EXPORT_MALFORMED, f"{where}: outer fields disagree with the receipt")
        if not (outer["submitted_sha256"] == receipt["submitted_sha256"] == submitted_digest(record)):
            raise ExportError(EXPORT_MALFORMED, f"{where}: submitted_sha256 disagrees")
        if outer["record_sha256"] != receipt["record_sha256"]:
            raise ExportError(EXPORT_MALFORMED, f"{where}: record_sha256 disagrees")
        if "issued_at" not in record or "expires_at" not in record:
            raise ExportError(EXPORT_MALFORMED, f"{where}: receipt record lacks service timestamps")
    except ExportError:
        raise
    except (ReceiptValidationError, RecordValidationError) as exc:
        raise ExportError(SIGNATURE_INVALID, f"{where}: receipt invalid: {exc}") from exc
    except (CanonicalizationError, UnicodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise ExportError(EXPORT_MALFORMED, f"{where}: {type(exc).__name__}: {exc}") from exc
    return MeteringLine(
        record["event_id"], receipt["receipt_id"], int(record["amount"]), record["subject"],
        record["issued_at"], receipt, data, raw,
    )


def read_metering_store(root: Path, public_key: Ed25519PublicKey) -> list[MeteringLine]:
    """Read and fully re-verify a Task 2 store without opening it for writing. Refuses crash residue."""
    ledger_path = root / LEDGER_FILE
    data = ledger_path.read_bytes() if ledger_path.exists() else b""
    complete_len = data.rfind(b"\n") + 1
    if complete_len != len(data):
        raise ExportError(STORE_UNRECOVERED, "metering ledger has a torn trailing line; open the ledger for recovery first")
    lines: list[MeteringLine] = []
    seen: set[str] = set()
    for number, raw in enumerate(data[:complete_len].split(b"\n")[:-1] if complete_len else [], start=1):
        line = decode_ledger_line(raw, public_key, f"ledger line {number}")
        if line.event_id in seen:
            raise ExportError(EXPORT_DUPLICATE_ENTRY, f"ledger line {number}: event_id recorded twice")
        seen.add(line.event_id)
        lines.append(line)
    receipts_dir = root / RECEIPTS_DIR
    by_id = {ln.receipt_id: ln for ln in lines}
    if receipts_dir.exists():
        for child in sorted(receipts_dir.iterdir()):
            if child.name.startswith(_TMP_PREFIX):
                raise ExportError(STORE_UNRECOVERED, f"metering store holds crash debris {child.name}; open the ledger for recovery first")
            if child.suffix != ".json" or child.stem not in by_id:
                raise ExportError(EXPORT_MALFORMED, f"receipt file {child.name} has no ledger line")
            if child.read_bytes() != by_id[child.stem].receipt_bytes:
                raise ExportError(EXPORT_MALFORMED, f"receipt file {child.name} differs from its ledger line")
    for ln in lines:
        if not (receipts_dir / f"{ln.receipt_id}.json").exists():
            raise ExportError(STORE_UNRECOVERED, f"receipt file for {ln.receipt_id[:12]}… is missing; open the ledger for recovery first")
    return lines


def open_credit_store_read_only(root: Path, anchor: AnchorStore) -> AnchoredCreditLedger:
    """Open the anchored journal only when opening cannot mutate anything."""
    journal_path = root / JOURNAL_FILE
    raw = journal_path.read_bytes() if journal_path.exists() else b""
    head, count, torn = journal_head_from_bytes(raw)
    if torn:
        raise ExportError(STORE_UNRECOVERED, "credit journal has a torn trailing line; open the ledger for recovery first")
    current = anchor.load()  # AnchorError propagates: missing or malformed anchor fails closed
    if current.pending_sha256 is not None:
        raise ExportError(STORE_UNRECOVERED, "anchor has a pending line; open the ledger for recovery first")
    if head != current.head_sha256 or count != current.entries:
        raise AnchorError(JOURNAL_HEAD_MISMATCH, "journal head disagrees with the independently retained anchor; nothing changed")
    return AnchoredCreditLedger(root, anchor)


# --- generation ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExportResult:
    path: Path
    manifest: dict[str, Any]
    manifest_sha256: str


def _balances_before(entries: Sequence[CreditEntry], start: str) -> dict[str, int]:
    balances: dict[str, int] = {}
    for e in entries:
        if timestamp_key(e.recorded_at) < timestamp_key(start):
            balances[e.account] = e.balance_after
    return balances


def _check_generated_at(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("generated_at must be an RFC 3339 UTC string")
    timestamp_key(value)  # raises if not RFC 3339 UTC Z
    return value


def build_export(
    *,
    metering_lines: Sequence[MeteringLine],
    credit_entries: Sequence[CreditEntry],
    journal_head_sha256: str,
    anchor_head_sha256: str,
    anchor_entries: int,
    anchor_file_sha256: str,
    ledger_file_sha256: str,
    public_key: Ed25519PublicKey,
    year: int,
    month: int,
    generated_at: str,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Pure function: the export's files as ``{relative path: bytes}`` plus the manifest object."""
    start, end = month_bounds(year, month)
    generated_at = _check_generated_at(generated_at)

    metering = [ln for ln in metering_lines if in_period(ln.issued_at, start, end)]
    credits = [e for e in credit_entries if in_period(e.recorded_at, start, end)]

    by_subject: dict[str, int] = {}
    for ln in metering:
        by_subject[ln.subject] = by_subject.get(ln.subject, 0) + ln.amount
    metering_total = sum(ln.amount for ln in metering)

    totals = {k: 0 for k in _KINDS}
    counts = {k: 0 for k in _KINDS}
    for e in credits:
        totals[e.kind] += e.amount
        counts[e.kind] += 1
    start_balances = _balances_before(credit_entries, start)
    end_balances = _balances_before(credit_entries, end)
    accounts = sorted(set(start_balances) | set(end_balances) | {e.account for e in credits})
    start_b = {a: start_balances.get(a, 0) for a in accounts}
    end_b = {a: end_balances.get(a, 0) for a in accounts}
    residual = (
        totals[KIND_PURCHASE] - totals[KIND_DEBIT] - totals[KIND_USAGE_DEBIT] + totals[KIND_REFUND]
        - sum(end_b[a] - start_b[a] for a in accounts)
    )

    # Usage debits against metering, over the whole journal (a receipt may be debited in a later month).
    debited_event_ids = {e.event_id for e in credit_entries if e.kind == KIND_USAGE_DEBIT}
    exported_events = {ln.event_id: ln for ln in metering}
    debited_here = sorted(e.event_id for e in credits if e.kind == KIND_USAGE_DEBIT and e.event_id in exported_events)
    debited_other_period = sorted(ev for ev in exported_events if ev in debited_event_ids and ev not in set(debited_here))
    unbilled = sorted(ev for ev in exported_events if ev not in debited_event_ids)
    usage_for_other_periods = sorted(
        e.event_id for e in credits if e.kind == KIND_USAGE_DEBIT and e.event_id not in exported_events
    )
    for e in credits:
        if e.kind == KIND_USAGE_DEBIT and e.event_id in exported_events:
            ln = exported_events[e.event_id]
            if ln.receipt_id != e.receipt_id or ln.amount != e.amount:
                raise ExportError(EXPORT_TOTALS_MISMATCH, f"usage debit {e.op_id} does not match its exported receipt")

    files: dict[str, bytes] = {}
    files[METERING_FILE] = b"".join(ln.line_bytes + b"\n" for ln in metering)
    for ln in metering:
        files[f"{RECEIPTS_SUBDIR}/{ln.receipt_id}.json"] = ln.receipt_bytes
    files[CREDITS_FILE] = b"".join(e.line_bytes + b"\n" for e in credits)

    manifest: dict[str, Any] = {
        "version": EXPORT_VERSION,
        "period": {"year": year, "month": month, "start": start, "end": end},
        "generated_at": generated_at,
        "signer_fingerprint": key_fingerprint(public_key),
        "metering": {
            "entries": len(metering),
            "total_amount_cents": str(metering_total),
            "by_subject_cents": {k: str(v) for k, v in sorted(by_subject.items())},
            "event_ids_sha256": sha256_hex(canonical_bytes([ln.event_id for ln in metering])),
            "store_ledger_entries": len(metering_lines),
            "store_ledger_file_sha256": ledger_file_sha256,
        },
        "credits": {
            "entries": len(credits),
            "first_seq": credits[0].seq if credits else None,
            "chain_start_prev_sha256": credits[0].prev_sha256 if credits else None,
            "chain_end_sha256": sha256_hex(credits[-1].line_bytes) if credits else None,
            "counts": counts,
            "total_purchased_cents": str(totals[KIND_PURCHASE]),
            "total_debited_cents": str(totals[KIND_DEBIT]),
            "total_usage_debited_cents": str(totals[KIND_USAGE_DEBIT]),
            "total_refunded_cents": str(totals[KIND_REFUND]),
            "start_balances_cents": {a: str(start_b[a]) for a in accounts},
            "end_balances_cents": {a: str(end_b[a]) for a in accounts},
            "residual_cents": str(residual),
            "store_journal_entries": len(credit_entries),
            "store_journal_head_sha256": journal_head_sha256,
            "anchor": {"head_sha256": anchor_head_sha256, "entries": anchor_entries, "file_sha256": anchor_file_sha256},
        },
        "reconciliation": {
            "usage_debits_matched_in_period": len(debited_here),
            "exported_events_debited_in_other_periods": debited_other_period,
            "exported_events_unbilled": unbilled,
            "usage_debits_for_events_outside_period": usage_for_other_periods,
        },
        "disclaimer": DISCLAIMER,
    }
    if residual != 0:
        raise ExportError(EXPORT_TOTALS_MISMATCH, f"accounting residual is {residual} cents, not zero")

    files[SUMMARY_FILE] = render_summary(manifest).encode("utf-8")
    manifest["files"] = {name: sha256_hex(files[name]) for name in sorted(files)}
    return manifest, files


def render_summary(m: dict[str, Any]) -> str:
    p, me, cr, rc = m["period"], m["metering"], m["credits"], m["reconciliation"]
    lines = [
        f"Singulant Proof metering export, {p['year']:04d}-{p['month']:02d} (UTC), generated {m['generated_at']}",
        f"Signer fingerprint: {m['signer_fingerprint']}",
        "",
        f"Metering receipts issued in period: {me['entries']}; total {me['total_amount_cents']} cents",
    ]
    for subject, cents in me["by_subject_cents"].items():
        lines.append(f"  {subject}: {cents} cents")
    lines += [
        "",
        f"Credit journal lines recorded in period: {cr['entries']}",
        f"  purchases      {cr['total_purchased_cents']:>14} cents ({cr['counts'][KIND_PURCHASE]})",
        f"  debits         {cr['total_debited_cents']:>14} cents ({cr['counts'][KIND_DEBIT]})",
        f"  usage debits   {cr['total_usage_debited_cents']:>14} cents ({cr['counts'][KIND_USAGE_DEBIT]})",
        f"  refunds        {cr['total_refunded_cents']:>14} cents ({cr['counts'][KIND_REFUND]})",
        f"  residual       {cr['residual_cents']:>14} cents (purchases - debits - usage debits + refunds - balance change)",
        "",
        "Account balances (cents), start of period -> end of period:",
    ]
    for acct in cr["end_balances_cents"]:
        lines.append(f"  {acct}: {cr['start_balances_cents'][acct]} -> {cr['end_balances_cents'][acct]}")
    lines += [
        "",
        f"Usage debits matched to exported receipts: {rc['usage_debits_matched_in_period']}",
        f"Exported receipts debited in another period: {len(rc['exported_events_debited_in_other_periods'])}",
        f"Exported receipts not yet debited: {len(rc['exported_events_unbilled'])}",
        f"Usage debits in period for receipts of another period: {len(rc['usage_debits_for_events_outside_period'])}",
        "",
        f"Credit journal head at generation: {cr['store_journal_head_sha256']}",
        f"Anchor head: {cr['anchor']['head_sha256']} ({cr['anchor']['entries']} entries); anchor file sha256 {cr['anchor']['file_sha256']}",
        "",
        m["disclaimer"],
        "",
    ]
    return "\n".join(lines)


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def export_dir_name(year: int, month: int) -> str:
    return f"export-{year:04d}-{month:02d}"


def generate_export(
    *,
    metering_root: str | os.PathLike[str],
    credits_root: str | os.PathLike[str],
    anchor_path: str | os.PathLike[str],
    public_key: Ed25519PublicKey,
    year: int,
    month: int,
    out_dir: str | os.PathLike[str],
    generated_at: str,
    hooks: dict[str, Callable[[], None]] | None = None,
) -> ExportResult:
    """Build ``out_dir/export-YYYY-MM`` from the stores. Read-only on the stores; atomic on the output."""
    hooks = dict(hooks or {})
    start, end = month_bounds(year, month)
    _check_generated_at(generated_at)
    out = Path(out_dir)
    final = out / export_dir_name(year, month)
    if final.exists():
        raise ExportError(EXPORT_EXISTS, f"{final.name} already exists; exports are never overwritten")

    metering_root_p, credits_root_p = Path(metering_root), Path(credits_root)
    anchor = AnchorStore(anchor_path)
    metering_lines = read_metering_store(metering_root_p, public_key)
    ledger_path = metering_root_p / LEDGER_FILE
    ledger_file_sha256 = sha256_hex(ledger_path.read_bytes() if ledger_path.exists() else b"")
    credits = open_credit_store_read_only(credits_root_p, anchor)
    current = anchor.load()

    manifest, files = build_export(
        metering_lines=metering_lines,
        credit_entries=credits.entries(),
        journal_head_sha256=credits.head_sha256,
        anchor_head_sha256=current.head_sha256,
        anchor_entries=current.entries,
        anchor_file_sha256=current.file_sha256,
        ledger_file_sha256=ledger_file_sha256,
        public_key=public_key,
        year=year,
        month=month,
        generated_at=generated_at,
    )
    manifest_bytes = canonical_bytes(manifest) + b"\n"

    out.mkdir(parents=True, exist_ok=True)
    tmp = out / f"{_TMP_PREFIX}{final.name}"
    if tmp.exists():
        shutil.rmtree(tmp)  # debris of an earlier interrupted generation; never evidence
    tmp.mkdir()
    for name in sorted(files):
        _write_file(tmp / name, files[name])
    (tmp / RECEIPTS_SUBDIR).mkdir(exist_ok=True)
    _fsync_dir(tmp / RECEIPTS_SUBDIR)
    _hook(hooks, EX1_AFTER_RECORDS_BEFORE_MANIFEST)
    _write_file(tmp / MANIFEST_FILE, manifest_bytes)
    _fsync_dir(tmp)
    _hook(hooks, EX2_AFTER_MANIFEST_BEFORE_RENAME)
    os.rename(tmp, final)
    _fsync_dir(out)
    return ExportResult(final, manifest, sha256_hex(manifest_bytes))


def _hook(hooks: dict[str, Callable[[], None]], name: str) -> None:
    hook = hooks.get(name)
    if hook is not None:
        hook()


# --- verification --------------------------------------------------------------------------


@dataclass
class Verification:
    ok: bool
    reason: str | None
    message: str
    manifest_sha256: str | None = None
    checks: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "reason": self.reason, "message": self.message, "manifest_sha256": self.manifest_sha256, "checks": list(self.checks)}


def _read_limited(path: Path) -> bytes:
    size = path.stat().st_size
    if size > _MAX_FILE_BYTES:
        raise ExportError(EXPORT_MALFORMED, f"{path.name} exceeds {_MAX_FILE_BYTES} bytes")
    return path.read_bytes()


def _decode_journal_line(raw: bytes, where: str) -> CreditEntry:
    """Decode one Task 3 journal line structurally (policy is checked by the balance continuity below)."""
    obj = _parse_json(raw, where)
    if not isinstance(obj, dict) or set(obj) != _JOURNAL_LINE_FIELDS:
        raise ExportError(EXPORT_MALFORMED, f"{where}: unexpected journal line fields")
    try:
        if canonical_bytes(obj) != raw:
            raise ExportError(EXPORT_MALFORMED, f"{where}: journal line is not canonical")
    except (CanonicalizationError, RecursionError) as exc:
        raise ExportError(EXPORT_MALFORMED, f"{where}: {type(exc).__name__}") from exc
    seq = obj["seq"]
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise ExportError(EXPORT_MALFORMED, f"{where}: bad seq")
    if obj["kind"] not in _KINDS:
        raise ExportError(EXPORT_MALFORMED, f"{where}: unknown kind")
    for name in ("op_id", "account", "recorded_at", "prev_sha256"):
        if not isinstance(obj[name], str) or not obj[name]:
            raise ExportError(EXPORT_MALFORMED, f"{where}: {name} must be a non-empty string")
    if not is_money_string(obj["amount"]) or int(obj["amount"]) <= 0:
        raise ExportError(EXPORT_MALFORMED, f"{where}: amount must be a positive money string")
    if not is_money_string(obj["balance_after"]) or int(obj["balance_after"]) < 0:
        raise ExportError(EXPORT_MALFORMED, f"{where}: balance_after must be a non-negative money string")
    if len(obj["prev_sha256"]) != 64 or any(c not in _HEX for c in obj["prev_sha256"]):
        raise ExportError(EXPORT_MALFORMED, f"{where}: prev_sha256 malformed")
    usage = obj["kind"] == KIND_USAGE_DEBIT
    if usage != obj["op_id"].startswith(METERING_PREFIX):
        raise ExportError(EXPORT_MALFORMED, f"{where}: op_id prefix does not match kind")
    if usage and (not isinstance(obj["event_id"], str) or obj["op_id"] != METERING_PREFIX + obj["event_id"]
                  or not isinstance(obj["receipt_id"], str)):
        raise ExportError(EXPORT_MALFORMED, f"{where}: usage_debit event/receipt fields malformed")
    if not usage and (obj["event_id"] is not None or obj["receipt_id"] is not None):
        raise ExportError(EXPORT_MALFORMED, f"{where}: event_id/receipt_id only on usage_debit")
    if (obj["kind"] == KIND_REFUND) != (obj["refers_to"] is not None):
        raise ExportError(EXPORT_MALFORMED, f"{where}: refers_to only on refund")
    timestamp_key(obj["recorded_at"])
    return CreditEntry(
        seq=seq, op_id=obj["op_id"], kind=obj["kind"], account=obj["account"], amount=int(obj["amount"]),
        refers_to=obj["refers_to"], event_id=obj["event_id"], receipt_id=obj["receipt_id"],
        balance_after=int(obj["balance_after"]), recorded_at=obj["recorded_at"], prev_sha256=obj["prev_sha256"],
        line_bytes=raw,
    )


def _load_manifest(export_dir: Path) -> tuple[dict[str, Any], bytes]:
    path = export_dir / MANIFEST_FILE
    if not export_dir.is_dir():
        raise ExportError(EXPORT_FILE_MISSING, f"export directory {export_dir.name} does not exist")
    if not path.is_file():
        raise ExportError(EXPORT_FILE_MISSING, "manifest.json is missing: the export is incomplete or not an export")
    if path.is_symlink():
        raise ExportError(EXPORT_MALFORMED, "manifest.json is a symbolic link")
    data = _read_limited(path)
    manifest = _parse_json(data, "manifest.json")
    try:
        if canonical_bytes(manifest) + b"\n" != data:
            raise ExportError(EXPORT_MALFORMED, "manifest.json is not canonical")
    except (CanonicalizationError, RecursionError, ValueError, TypeError) as exc:
        raise ExportError(EXPORT_MALFORMED, f"manifest.json cannot be canonicalized: {type(exc).__name__}") from exc
    required = {"version", "period", "generated_at", "signer_fingerprint", "metering", "credits", "reconciliation", "disclaimer", "files"}
    if (not isinstance(manifest, dict) or set(manifest) != required or isinstance(manifest["version"], bool)
            or manifest["version"] != EXPORT_VERSION):
        raise ExportError(EXPORT_MALFORMED, "manifest.json has an unexpected shape or version")
    if manifest["disclaimer"] != DISCLAIMER:
        raise ExportError(EXPORT_MALFORMED, "manifest disclaimer altered")
    check_manifest_shape(manifest)
    return manifest, data


# --- manifest schema: every nested value is checked before anything indexes or iterates it -----------


def _is_int(value: Any, minimum: int = 0) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and minimum <= value <= 2**53 - 1


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in _HEX for c in value)


def _is_cents(value: Any, allow_negative: bool = False) -> bool:
    return is_money_string(value) and (allow_negative or int(value) >= 0)


def _expect_object(value: Any, keys: frozenset[str], where: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise ExportError(EXPORT_MALFORMED, f"manifest {where}: expected an object with exactly {sorted(keys)}")
    return value


def _expect(condition: bool, where: str, what: str) -> None:
    if not condition:
        raise ExportError(EXPORT_MALFORMED, f"manifest {where}: {what}")


def _expect_cents_map(value: Any, where: str) -> None:
    _expect(isinstance(value, dict), where, "expected an object of account or subject to cents")
    for key, cents in value.items():
        _expect(isinstance(key, str) and key != "", where, "keys must be non-empty strings")
        _expect(_is_cents(cents), where, f"{key!r}: expected a non-negative cents string")


def _expect_str_list(value: Any, where: str) -> None:
    _expect(isinstance(value, list), where, "expected a list of strings")
    for item in value:
        _expect(isinstance(item, str) and item != "", where, "list members must be non-empty strings")
    _expect(len(set(value)) == len(value), where, "list members must be distinct")


_PERIOD_KEYS = frozenset({"year", "month", "start", "end"})
_METERING_KEYS = frozenset({"entries", "total_amount_cents", "by_subject_cents", "event_ids_sha256", "store_ledger_entries", "store_ledger_file_sha256"})
_CREDITS_KEYS = frozenset({
    "entries", "first_seq", "chain_start_prev_sha256", "chain_end_sha256", "counts", "total_purchased_cents",
    "total_debited_cents", "total_usage_debited_cents", "total_refunded_cents", "start_balances_cents",
    "end_balances_cents", "residual_cents", "store_journal_entries", "store_journal_head_sha256", "anchor",
})
_ANCHOR_KEYS = frozenset({"head_sha256", "entries", "file_sha256"})
_RECONCILIATION_KEYS = frozenset({
    "usage_debits_matched_in_period", "exported_events_debited_in_other_periods", "exported_events_unbilled",
    "usage_debits_for_events_outside_period",
})


def check_manifest_shape(manifest: dict[str, Any]) -> None:
    """Refuse any manifest whose nested values are not exactly the documented shapes.

    Called by the loader before verification, so verification never indexes a
    value of the wrong type. Every refusal is ``EXPORT_MALFORMED``.
    """
    period = _expect_object(manifest["period"], _PERIOD_KEYS, "period")
    _expect(_is_int(period["year"], 1) and period["year"] <= 9999, "period.year", "expected an integer 1..9999")
    _expect(_is_int(period["month"], 1) and period["month"] <= 12, "period.month", "expected an integer 1..12")
    _expect(isinstance(period["start"], str) and isinstance(period["end"], str), "period", "start and end must be strings")
    _expect(isinstance(manifest["generated_at"], str), "generated_at", "expected a string")
    _expect(_is_hex64(manifest["signer_fingerprint"]), "signer_fingerprint", "expected 64 lowercase hex characters")

    me = _expect_object(manifest["metering"], _METERING_KEYS, "metering")
    _expect(_is_int(me["entries"]), "metering.entries", "expected a non-negative integer")
    _expect(_is_cents(me["total_amount_cents"]), "metering.total_amount_cents", "expected a non-negative cents string")
    _expect_cents_map(me["by_subject_cents"], "metering.by_subject_cents")
    _expect(_is_hex64(me["event_ids_sha256"]), "metering.event_ids_sha256", "expected 64 lowercase hex characters")
    _expect(_is_int(me["store_ledger_entries"]), "metering.store_ledger_entries", "expected a non-negative integer")
    _expect(_is_hex64(me["store_ledger_file_sha256"]), "metering.store_ledger_file_sha256", "expected 64 lowercase hex characters")

    cr = _expect_object(manifest["credits"], _CREDITS_KEYS, "credits")
    _expect(_is_int(cr["entries"]), "credits.entries", "expected a non-negative integer")
    chain = (cr["first_seq"], cr["chain_start_prev_sha256"], cr["chain_end_sha256"])
    if cr["entries"] == 0:
        _expect(chain == (None, None, None), "credits", "an empty export has null chain fields")
    else:
        _expect(_is_int(cr["first_seq"], 1), "credits.first_seq", "expected a positive integer")
        _expect(_is_hex64(cr["chain_start_prev_sha256"]), "credits.chain_start_prev_sha256", "expected 64 lowercase hex characters")
        _expect(_is_hex64(cr["chain_end_sha256"]), "credits.chain_end_sha256", "expected 64 lowercase hex characters")
    counts = _expect_object(cr["counts"], frozenset(_KINDS), "credits.counts")
    for kind in _KINDS:
        _expect(_is_int(counts[kind]), f"credits.counts.{kind}", "expected a non-negative integer")
    for name in ("total_purchased_cents", "total_debited_cents", "total_usage_debited_cents", "total_refunded_cents"):
        _expect(_is_cents(cr[name]), f"credits.{name}", "expected a non-negative cents string")
    _expect(_is_cents(cr["residual_cents"], allow_negative=True), "credits.residual_cents", "expected a cents string")
    _expect_cents_map(cr["start_balances_cents"], "credits.start_balances_cents")
    _expect_cents_map(cr["end_balances_cents"], "credits.end_balances_cents")
    _expect(_is_int(cr["store_journal_entries"]), "credits.store_journal_entries", "expected a non-negative integer")
    _expect(_is_hex64(cr["store_journal_head_sha256"]), "credits.store_journal_head_sha256", "expected 64 lowercase hex characters")
    anchor = _expect_object(cr["anchor"], _ANCHOR_KEYS, "credits.anchor")
    _expect(_is_hex64(anchor["head_sha256"]), "credits.anchor.head_sha256", "expected 64 lowercase hex characters")
    _expect(_is_int(anchor["entries"]), "credits.anchor.entries", "expected a non-negative integer")
    _expect(_is_hex64(anchor["file_sha256"]), "credits.anchor.file_sha256", "expected 64 lowercase hex characters")

    rc = _expect_object(manifest["reconciliation"], _RECONCILIATION_KEYS, "reconciliation")
    _expect(_is_int(rc["usage_debits_matched_in_period"]), "reconciliation.usage_debits_matched_in_period", "expected a non-negative integer")
    for name in ("exported_events_debited_in_other_periods", "exported_events_unbilled", "usage_debits_for_events_outside_period"):
        _expect_str_list(rc[name], f"reconciliation.{name}")

    files = manifest["files"]
    _expect(isinstance(files, dict), "files", "expected an object of path to digest")
    for name, digest in files.items():
        _expect(isinstance(name, str) and isinstance(digest, str), "files", "paths and digests must be strings")


def verify_export(
    export_dir: str | os.PathLike[str],
    public_key: Ed25519PublicKey,
    *,
    expected_manifest_sha256: str | None = None,
    expected_journal_head: str | None = None,
) -> Verification:
    """Verify an export with the public key alone; never raises for export defects."""
    checks: list[str] = []
    try:
        result = _verify(Path(export_dir), public_key, expected_manifest_sha256, expected_journal_head, checks)
    except ExportError as exc:
        return Verification(False, exc.reason, str(exc), checks=checks)
    except RecursionError:  # defence in depth: every parse boundary already converts this
        return Verification(False, EXPORT_MALFORMED, f"{EXPORT_MALFORMED}: export data nested too deeply", checks=checks)
    return result


def _verify(export_dir: Path, public_key: Ed25519PublicKey, expected_manifest: str | None, expected_head: str | None, checks: list[str]) -> Verification:
    manifest, manifest_bytes = _load_manifest(export_dir)
    manifest_sha = sha256_hex(manifest_bytes)
    if expected_manifest is not None and manifest_sha != expected_manifest:
        raise ExportError(EXPORT_MANIFEST_MISMATCH, "manifest digest differs from the independently retained value")
    checks.append("manifest canonical" + (", digest matches retained value" if expected_manifest else ""))

    try:
        period = manifest["period"]
        start, end = month_bounds(period["year"], period["month"])
        if (period["start"], period["end"]) != (start, end):
            raise ExportError(EXPORT_MALFORMED, "period bounds do not match year/month")
        _check_generated_at(manifest["generated_at"])
    except (KeyError, TypeError, ValueError, ReceiptValidationError) as exc:
        raise ExportError(EXPORT_MALFORMED, f"manifest period malformed: {exc}") from exc
    if manifest["signer_fingerprint"] != key_fingerprint(public_key):
        raise ExportError(SIGNATURE_INVALID, "the supplied key is not the export's signer")
    checks.append("period well-formed; signer fingerprint matches supplied key")

    # Files: names validated and confined before anything is opened; every listed file present with
    # its digest; nothing unlisted; no symbolic links anywhere in the export.
    listed = manifest["files"]
    if not isinstance(listed, dict) or not _ROOT_FILES <= set(listed):
        raise ExportError(EXPORT_MALFORMED, "manifest file list malformed")
    for name, digest in listed.items():
        if not listed_path_is_allowed(name):
            raise ExportError(EXPORT_MALFORMED, f"manifest lists a path that is not an export file: {name!r}")
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in _HEX for c in digest):
            raise ExportError(EXPORT_MALFORMED, f"{name}: digest malformed")
    contents: dict[str, bytes] = {}
    for name, digest in listed.items():
        path = _confined_file(export_dir, name)
        if not path.is_file():
            raise ExportError(EXPORT_FILE_MISSING, f"{name} listed in manifest is missing")
        data = _read_limited(path)
        if sha256_hex(data) != digest:
            raise ExportError(EXPORT_DIGEST_MISMATCH, f"{name} differs from its manifest digest")
        contents[name] = data
    for dirpath, dirnames, filenames in os.walk(export_dir, followlinks=False):
        for entry in sorted(dirnames) + sorted(filenames):
            full = Path(dirpath) / entry
            rel = full.relative_to(export_dir).as_posix()
            if full.is_symlink():
                raise ExportError(EXPORT_MALFORMED, f"{rel}: symbolic links are not permitted inside an export")
            if entry in dirnames:
                if rel != RECEIPTS_SUBDIR:
                    raise ExportError(EXPORT_UNLISTED_FILE, f"{rel}/ is not part of an export")
                continue
            if rel != MANIFEST_FILE and rel not in listed:
                raise ExportError(EXPORT_UNLISTED_FILE, f"{rel} is not listed in the manifest")
    checks.append(f"{len(listed)} files present with matching digests; no unlisted files")

    # Metering lines and receipts.
    metering: list[MeteringLine] = []
    seen_events: set[str] = set()
    raw_lines = contents[METERING_FILE].split(b"\n")
    if contents[METERING_FILE] and raw_lines[-1] != b"":
        raise ExportError(EXPORT_MALFORMED, "metering.jsonl does not end with a newline")
    for number, raw in enumerate(raw_lines[:-1] if contents[METERING_FILE] else [], start=1):
        ln = decode_ledger_line(raw, public_key, f"metering line {number}")
        if ln.event_id in seen_events:
            raise ExportError(EXPORT_DUPLICATE_ENTRY, f"metering line {number}: event {ln.event_id!r} exported twice")
        seen_events.add(ln.event_id)
        if not in_period(ln.issued_at, start, end):
            raise ExportError(EXPORT_RECORD_OUTSIDE_PERIOD, f"metering line {number}: issued_at {ln.issued_at} outside the period")
        rpath = f"{RECEIPTS_SUBDIR}/{ln.receipt_id}.json"
        if rpath not in contents:
            raise ExportError(EXPORT_FILE_MISSING, f"receipt file for metering line {number} missing")
        if contents[rpath] != ln.receipt_bytes:
            raise ExportError(EXPORT_DIGEST_MISMATCH, f"receipt file for metering line {number} differs from the ledger line")
        metering.append(ln)
    receipt_files = {n for n in contents if n.startswith(RECEIPTS_SUBDIR + "/")}
    if receipt_files != {f"{RECEIPTS_SUBDIR}/{ln.receipt_id}.json" for ln in metering}:
        raise ExportError(EXPORT_UNLISTED_FILE, "receipt files do not correspond one-to-one with metering lines")
    me = manifest["metering"]
    by_subject: dict[str, int] = {}
    for ln in metering:
        by_subject[ln.subject] = by_subject.get(ln.subject, 0) + ln.amount
    if (me["entries"], me["total_amount_cents"], me["by_subject_cents"]) != (
        len(metering), str(sum(ln.amount for ln in metering)), {k: str(v) for k, v in sorted(by_subject.items())}
    ):
        raise ExportError(EXPORT_TOTALS_MISMATCH, "metering totals do not equal the exported receipts")
    if me["event_ids_sha256"] != sha256_hex(canonical_bytes([ln.event_id for ln in metering])):
        raise ExportError(EXPORT_TOTALS_MISMATCH, "metering event list digest differs")
    checks.append(f"{len(metering)} receipts verified against the key, inside the period, no duplicates; metering totals recomputed")

    # Credit lines: chain, period, per-account balance continuity, totals, identity.
    cr = manifest["credits"]
    credits: list[CreditEntry] = []
    raw_lines = contents[CREDITS_FILE].split(b"\n")
    if contents[CREDITS_FILE] and raw_lines[-1] != b"":
        raise ExportError(EXPORT_MALFORMED, "credits.jsonl does not end with a newline")
    prev_hash: str | None = None
    seen_ops: set[str] = set()
    for number, raw in enumerate(raw_lines[:-1] if contents[CREDITS_FILE] else [], start=1):
        e = _decode_journal_line(raw, f"credit line {number}")
        if e.op_id in seen_ops:
            raise ExportError(EXPORT_DUPLICATE_ENTRY, f"credit line {number}: op_id {e.op_id!r} exported twice")
        seen_ops.add(e.op_id)
        if credits:
            if e.seq != credits[-1].seq + 1:
                raise ExportError(EXPORT_CHAIN_BROKEN, f"credit line {number}: seq {e.seq} not consecutive")
            if e.prev_sha256 != prev_hash:
                raise ExportError(EXPORT_CHAIN_BROKEN, f"credit line {number}: prev_sha256 does not match the previous exported line")
        else:
            if e.seq != cr["first_seq"] or e.prev_sha256 != cr["chain_start_prev_sha256"]:
                raise ExportError(EXPORT_CHAIN_BROKEN, "first credit line does not match the manifest's chain start")
        if not in_period(e.recorded_at, start, end):
            raise ExportError(EXPORT_RECORD_OUTSIDE_PERIOD, f"credit line {number}: recorded_at {e.recorded_at} outside the period")
        prev_hash = sha256_hex(raw)
        credits.append(e)
    if credits:
        if cr["chain_end_sha256"] != prev_hash:
            raise ExportError(EXPORT_CHAIN_BROKEN, "last credit line does not hash to the manifest's chain end")
    elif cr["first_seq"] is not None or cr["chain_start_prev_sha256"] is not None or cr["chain_end_sha256"] is not None:
        raise ExportError(EXPORT_MALFORMED, "manifest claims a credit chain but no credit lines are exported")

    totals = {k: 0 for k in _KINDS}
    counts = {k: 0 for k in _KINDS}
    running: dict[str, int] = {}
    try:
        start_b = {a: int(v) for a, v in cr["start_balances_cents"].items()}
        end_b = {a: int(v) for a, v in cr["end_balances_cents"].items()}
    except (AttributeError, TypeError, ValueError) as exc:
        raise ExportError(EXPORT_MALFORMED, f"balances malformed: {exc}") from exc
    if set(start_b) != set(end_b):
        raise ExportError(EXPORT_MALFORMED, "start and end balance account sets differ")
    for number, e in enumerate(credits, start=1):
        totals[e.kind] += e.amount
        counts[e.kind] += 1
        if e.account not in start_b:
            raise ExportError(EXPORT_TOTALS_MISMATCH, f"credit line {number}: account not in the manifest balances")
        before = running.get(e.account, start_b[e.account])
        expected_after = before + e.amount if e.kind in (KIND_PURCHASE, KIND_REFUND) else before - e.amount
        if expected_after != e.balance_after or expected_after < 0:
            raise ExportError(EXPORT_TOTALS_MISMATCH, f"credit line {number}: balance_after does not follow from the previous balance")
        running[e.account] = e.balance_after
    for acct in start_b:
        if running.get(acct, start_b[acct]) != end_b[acct]:
            raise ExportError(EXPORT_TOTALS_MISMATCH, f"end balance of {acct!r} does not follow from the exported lines")
    residual = (totals[KIND_PURCHASE] - totals[KIND_DEBIT] - totals[KIND_USAGE_DEBIT] + totals[KIND_REFUND]
                - sum(end_b[a] - start_b[a] for a in start_b))
    manifest_totals = (cr["entries"], cr["counts"], cr["total_purchased_cents"], cr["total_debited_cents"],
                       cr["total_usage_debited_cents"], cr["total_refunded_cents"], cr["residual_cents"])
    if manifest_totals != (len(credits), counts, str(totals[KIND_PURCHASE]), str(totals[KIND_DEBIT]),
                           str(totals[KIND_USAGE_DEBIT]), str(totals[KIND_REFUND]), "0") or residual != 0:
        raise ExportError(EXPORT_TOTALS_MISMATCH, f"credit totals or residual ({residual}) do not reconcile")
    checks.append(f"{len(credits)} credit lines chained, inside the period, balances continuous; residual 0")

    # Usage debits against exported receipts, and the reconciliation lists.
    exported = {ln.event_id: ln for ln in metering}
    rc = manifest["reconciliation"]
    matched = 0
    outside = []
    for e in credits:
        if e.kind != KIND_USAGE_DEBIT:
            continue
        assert e.event_id is not None
        ln = exported.get(e.event_id)
        if ln is None:
            outside.append(e.event_id)
            continue
        if ln.receipt_id != e.receipt_id or ln.amount != e.amount:
            raise ExportError(EXPORT_TOTALS_MISMATCH, f"usage debit {e.op_id} disagrees with its exported receipt")
        matched += 1
    debited_here = {e.event_id for e in credits if e.kind == KIND_USAGE_DEBIT and e.event_id in exported}
    other = set(rc["exported_events_debited_in_other_periods"])
    unbilled = set(rc["exported_events_unbilled"])
    if (rc["usage_debits_matched_in_period"] != matched or sorted(outside) != rc["usage_debits_for_events_outside_period"]
            or (debited_here | other | unbilled) != set(exported) or (debited_here & other) or (debited_here & unbilled) or (other & unbilled)
            or len(other) + len(unbilled) + len(debited_here) != len(exported)):
        raise ExportError(EXPORT_TOTALS_MISMATCH, "reconciliation lists do not partition the exported receipts")
    checks.append(f"{matched} usage debits match exported receipts; {len(unbilled)} unbilled; {len(other)} debited in other periods")

    if expected_head is not None:
        if cr["store_journal_head_sha256"] != expected_head:
            raise ExportError(EXPORT_ANCHOR_MISMATCH, "journal head in the manifest differs from the independently retained head")
        checks.append("journal head matches retained value")
    a = cr["anchor"]
    if a["head_sha256"] != cr["store_journal_head_sha256"] or a["entries"] != cr["store_journal_entries"]:
        raise ExportError(EXPORT_ANCHOR_MISMATCH, "anchor recorded in the manifest disagrees with the journal head recorded in it")
    if credits and cr["store_journal_entries"] == credits[-1].seq and cr["chain_end_sha256"] != cr["store_journal_head_sha256"]:
        raise ExportError(EXPORT_ANCHOR_MISMATCH, "export ends at the journal head but its chain end differs from the head")
    if contents[SUMMARY_FILE] != render_summary(manifest).encode("utf-8"):
        raise ExportError(EXPORT_DIGEST_MISMATCH, "summary.txt does not render from the manifest")
    checks.append("anchor consistent with journal head; summary renders from manifest")
    return Verification(True, None, "export verified", manifest_sha256=manifest_sha, checks=checks)


# --- CLI ---------------------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m singulant_proof.metering.export", description="Monthly synthetic usage export (generate, verify). " + DISCLAIMER)
    sub = parser.add_subparsers(dest="command", required=True)
    g = sub.add_parser("generate", help="build export-YYYY-MM from the stores")
    g.add_argument("--metering", required=True, help="Task 2 ledger directory")
    g.add_argument("--credits", required=True, help="Task 3 journal directory")
    g.add_argument("--anchor", required=True, help="Task 7 anchor file (outside the journal directory)")
    g.add_argument("--key", required=True, help="signer public key PEM")
    g.add_argument("--year", type=int, required=True)
    g.add_argument("--month", type=int, required=True)
    g.add_argument("--out", required=True, help="directory that will contain export-YYYY-MM")
    g.add_argument("--generated-at", required=True, help="RFC 3339 UTC, recorded in the manifest")
    v = sub.add_parser("verify", help="verify an export with the public key alone")
    v.add_argument("export_dir")
    v.add_argument("--key", required=True)
    v.add_argument("--expected-manifest-sha256")
    v.add_argument("--expected-journal-head")
    v.add_argument("--json", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None, out=None, err=None) -> int:
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    args = build_parser().parse_args(argv)
    try:
        pem = Path(args.key).read_bytes()
        public_key = load_public_key_pem(pem)
    except (OSError, ValueError) as exc:
        print(f"usage error: public key: {exc}", file=err)
        return 3
    if args.command == "generate":
        try:
            result = generate_export(
                metering_root=args.metering, credits_root=args.credits, anchor_path=args.anchor,
                public_key=public_key, year=args.year, month=args.month, out_dir=args.out,
                generated_at=args.generated_at,
            )
        except (ExportError, AnchorError, CreditIntegrityError, ValueError) as exc:
            print(f"refused: {exc}", file=err)
            return 1
        print(f"export: {result.path}", file=out)
        print(f"manifest sha256: {result.manifest_sha256}", file=out)
        print(f"journal head: {result.manifest['credits']['store_journal_head_sha256']}", file=out)
        print("retain the manifest sha256 and the journal head independently of the export.", file=out)
        return 0
    verification = verify_export(
        args.export_dir, public_key,
        expected_manifest_sha256=args.expected_manifest_sha256, expected_journal_head=args.expected_journal_head,
    )
    if args.json:
        print(json.dumps(verification.as_dict(), indent=2, sort_keys=True), file=out)
    else:
        print(("VERIFIED" if verification.ok else f"REFUSED {verification.reason}") + f": {verification.message}", file=out)
        for c in verification.checks:
            print(f"  - {c}", file=out)
        if verification.manifest_sha256:
            print(f"  manifest sha256: {verification.manifest_sha256}", file=out)
    return 0 if verification.ok else 1


__all__ = ["generate_export", "verify_export", "build_export", "month_bounds", "ExportError", "Verification"]

if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
